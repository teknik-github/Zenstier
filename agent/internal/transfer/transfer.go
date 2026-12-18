// Package transfer moves file contents between the host and the dashboard.
//
// The MQTT command only carries a one-time token and the expected digest; the
// bytes travel over HTTP to the server the agent enrolled with. Integrity does
// not depend on that HTTP leg: the SHA-256 arrives (file_get) or is reported
// (file_put) over the broker's TLS connection.
package transfer

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/zenstier/agent/internal/buildinfo"
	"github.com/zenstier/agent/internal/protocol"
)

// DefaultMaxBytes is the transfer size limit when none is configured.
const DefaultMaxBytes = 1 << 30

// Client performs transfers against one dashboard.
type Client struct {
	serverURL string
	http      *http.Client
	maxBytes  int64
}

func New(serverURL string) *Client {
	return &Client{
		maxBytes:  DefaultMaxBytes,
		serverURL: strings.TrimRight(serverURL, "/"),
		// No client-level timeout: a large file on a slow link legitimately
		// takes a while. The command's context bounds it instead.
		http: &http.Client{
			// A redirect could carry the bearer token to another host.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// WithHTTPClient replaces the HTTP client, e.g. with one that enforces the
// server's TLS pins. It must not follow redirects.
func (c *Client) WithHTTPClient(h *http.Client) *Client {
	c.http = h
	return c
}

// WithMaxBytes sets the local size limit for both directions
// (transfer.max_bytes). A command can lower it, never raise it.
func (c *Client) WithMaxBytes(n int64) *Client {
	if n > 0 {
		c.maxBytes = n
	}
	return c
}

// limit is the effective size limit for a command asking for asked bytes
// (zero or less: no ask of its own).
func (c *Client) limit(asked int64) int64 {
	if asked > 0 && asked < c.maxBytes {
		return asked
	}
	return c.maxBytes
}

// Result describes what was written or sent.
type Result struct {
	Bytes  int64
	SHA256 string
}

// endpoint resolves the server-relative URL from the command. Absolute URLs
// are refused so the token can only ever be presented to the server this
// agent enrolled with.
func (c *Client) endpoint(spec *protocol.Transfer) (string, error) {
	if !strings.HasPrefix(spec.URL, "/") || strings.HasPrefix(spec.URL, "//") {
		return "", fmt.Errorf("transfer url must be server-relative, got %q", spec.URL)
	}
	if c.serverURL == "" {
		return "", errors.New("agent config has no server_url; re-enroll to enable transfers")
	}
	return c.serverURL + spec.URL, nil
}

// CleanPath requires an absolute path and normalises it.
func CleanPath(p string) (string, error) {
	if p == "" || strings.ContainsRune(p, 0) {
		return "", errors.New("invalid path")
	}
	if !filepath.IsAbs(p) {
		return "", fmt.Errorf("path must be absolute: %q", p)
	}
	return filepath.Clean(p), nil
}

// Get downloads a staged file and writes it to spec.Path atomically: into a
// temporary file in the same directory, verified, then renamed over the
// destination. A failed or tampered download never leaves a partial file.
func (c *Client) Get(ctx context.Context, spec *protocol.Transfer) (*Result, error) {
	dest, err := CleanPath(spec.Path)
	if err != nil {
		return nil, err
	}
	if spec.SHA256 == "" {
		return nil, errors.New("file_get without an expected sha256")
	}
	if spec.Size > c.maxBytes {
		return nil, fmt.Errorf("file is %d bytes, over this host's %d byte limit (transfer.max_bytes)", spec.Size, c.maxBytes)
	}
	dir, name, err := resolveEntry(dest)
	if err != nil {
		return nil, fmt.Errorf("destination %s: %w", dest, err)
	}
	defer dir.Close()
	if info, err := os.Lstat(fdPath(dir, name)); err == nil && !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s exists and is not a regular file", dest)
	}

	url, err := c.endpoint(spec)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	c.authorize(req, spec)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("download: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download: server answered %s", resp.Status)
	}

	tmp, tmpName, err := createTemp(dir)
	if err != nil {
		return nil, fmt.Errorf("create temp file: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			tmp.Close()
			os.Remove(fdPath(dir, tmpName))
		}
	}()

	hash := sha256.New()
	// Read one byte past the limit so an oversized body is detected rather
	// than silently truncated. Without a size of its own the command gets
	// the local limit, never an unbounded download.
	limit := c.limit(spec.Size)
	n, err := io.Copy(io.MultiWriter(tmp, hash), io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("download: %w", err)
	}
	if n > limit {
		if spec.Size > 0 {
			return nil, fmt.Errorf("size mismatch: expected %d bytes, got more", spec.Size)
		}
		return nil, fmt.Errorf("download is larger than this host's %d byte limit (transfer.max_bytes)", limit)
	}
	if spec.Size > 0 && n != spec.Size {
		return nil, fmt.Errorf("size mismatch: expected %d bytes, got %d", spec.Size, n)
	}
	sum := hex.EncodeToString(hash.Sum(nil))
	if !strings.EqualFold(sum, spec.SHA256) {
		return nil, fmt.Errorf("checksum mismatch: expected %s, got %s", spec.SHA256, sum)
	}

	mode := os.FileMode(0o644)
	if spec.Mode != 0 {
		mode = os.FileMode(spec.Mode) & os.ModePerm
	}
	if err := tmp.Chmod(mode); err != nil {
		return nil, fmt.Errorf("chmod: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return nil, fmt.Errorf("sync: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	// Both names go through the held directory, so the file lands in the
	// directory that was checked even if its path changed meanwhile.
	if err := os.Rename(fdPath(dir, tmpName), fdPath(dir, name)); err != nil {
		return nil, fmt.Errorf("rename into place: %w", err)
	}
	committed = true
	return &Result{Bytes: n, SHA256: sum}, nil
}

// Put uploads a regular file from the host.
func (c *Client) Put(ctx context.Context, spec *protocol.Transfer) (*Result, error) {
	src, err := CleanPath(spec.Path)
	if err != nil {
		return nil, err
	}
	dir, name, err := resolveEntry(src)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", src, err)
	}
	// O_NOFOLLOW: a symlink swapped in after resolution is refused, and
	// O_NONBLOCK: a FIFO cannot hang the open waiting for a writer.
	f, err := os.OpenFile(fdPath(dir, name), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	dir.Close()
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	// Devices, FIFOs and /proc entries either never end or lie about their
	// size; only regular files are transferable.
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", src)
	}
	if limit := c.limit(spec.MaxBytes); info.Size() > limit {
		return nil, fmt.Errorf("%s is %d bytes, over the %d byte limit", src, info.Size(), limit)
	}

	url, err := c.endpoint(spec)
	if err != nil {
		return nil, err
	}
	hash := sha256.New()
	// Exactly the size that passed the limit: a file growing mid-read sends
	// (and hashes) its first info.Size() bytes, never more.
	counter := &countingReader{r: io.TeeReader(io.LimitReader(f, info.Size()), hash)}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, url, counter)
	if err != nil {
		return nil, err
	}
	// The size is a hint for the server; a file growing mid-read is caught by
	// the server's own limit and by the digest reported afterwards.
	req.ContentLength = info.Size()
	req.Header.Set("Content-Type", "application/octet-stream")
	c.authorize(req, spec)

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("upload: %w", err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("upload: server answered %s", resp.Status)
	}
	return &Result{Bytes: counter.n, SHA256: hex.EncodeToString(hash.Sum(nil))}, nil
}

func (c *Client) authorize(req *http.Request, spec *protocol.Transfer) {
	req.Header.Set("Authorization", "Bearer "+spec.Token)
	req.Header.Set("User-Agent", "zenstier-agent/"+buildinfo.Version)
}

// createTemp makes a new 0600 file in dir for a download.
func createTemp(dir *os.File) (*os.File, string, error) {
	for i := 0; i < 10; i++ {
		var b [8]byte
		if _, err := rand.Read(b[:]); err != nil {
			return nil, "", err
		}
		name := ".zenstier-" + hex.EncodeToString(b[:]) + ".part"
		f, err := os.OpenFile(fdPath(dir, name), os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
		if err == nil {
			return f, name, nil
		}
		if !os.IsExist(err) {
			return nil, "", err
		}
	}
	return nil, "", errors.New("could not pick a temp file name")
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}
