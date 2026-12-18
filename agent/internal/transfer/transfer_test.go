package transfer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/zenstier/agent/internal/protocol"
)

func digest(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func serve(t *testing.T, body []byte, gotAuth *string, uploaded *[]byte) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if gotAuth != nil {
			*gotAuth = r.Header.Get("Authorization")
		}
		switch r.Method {
		case http.MethodGet:
			w.Write(body)
		case http.MethodPut:
			b, _ := io.ReadAll(r.Body)
			if uploaded != nil {
				*uploaded = b
			}
			w.WriteHeader(http.StatusNoContent)
		}
	}))
}

func TestGetWritesAtomicallyWithMode(t *testing.T) {
	body := []byte("hello from the dashboard\n")
	var auth string
	srv := serve(t, body, &auth, nil)
	defer srv.Close()

	dest := filepath.Join(t.TempDir(), "motd")
	res, err := New(srv.URL).Get(context.Background(), &protocol.Transfer{
		URL: "/api/v1/agent/transfers/t1", Token: "tok", Path: dest,
		Size: int64(len(body)), SHA256: digest(body), Mode: 0o600,
	})
	if err != nil {
		t.Fatal(err)
	}
	if auth != "Bearer tok" {
		t.Fatalf("auth header %q", auth)
	}
	got, _ := os.ReadFile(dest)
	if !bytes.Equal(got, body) || res.Bytes != int64(len(body)) || res.SHA256 != digest(body) {
		t.Fatalf("wrote %q, result %+v", got, res)
	}
	info, _ := os.Stat(dest)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o", info.Mode().Perm())
	}
}

func TestGetRejectsTamperedBodyAndLeavesNothing(t *testing.T) {
	srv := serve(t, []byte("tampered"), nil, nil)
	defer srv.Close()

	dir := t.TempDir()
	dest := filepath.Join(dir, "file")
	os.WriteFile(dest, []byte("original"), 0o644)

	_, err := New(srv.URL).Get(context.Background(), &protocol.Transfer{
		URL: "/x", Token: "t", Path: dest, Size: 8, SHA256: digest([]byte("expected")),
	})
	if err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("want checksum error, got %v", err)
	}
	if got, _ := os.ReadFile(dest); string(got) != "original" {
		t.Fatalf("destination was modified: %q", got)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("temp file left behind: %v", entries)
	}
}

func TestGetRejectsOversizedBody(t *testing.T) {
	srv := serve(t, []byte("0123456789"), nil, nil)
	defer srv.Close()
	_, err := New(srv.URL).Get(context.Background(), &protocol.Transfer{
		URL: "/x", Token: "t", Path: filepath.Join(t.TempDir(), "f"), Size: 4, SHA256: digest([]byte("0123")),
	})
	if err == nil || !strings.Contains(err.Error(), "size mismatch") {
		t.Fatalf("want size error, got %v", err)
	}
}

func TestEndpointRefusesAbsoluteURLs(t *testing.T) {
	c := New("https://dashboard.example")
	for _, u := range []string{"https://evil.example/x", "//evil.example/x", "x"} {
		if _, err := c.endpoint(&protocol.Transfer{URL: u}); err == nil {
			t.Fatalf("%q was accepted", u)
		}
	}
	if got, err := c.endpoint(&protocol.Transfer{URL: "/api/v1/agent/transfers/a"}); err != nil ||
		got != "https://dashboard.example/api/v1/agent/transfers/a" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestPathsMustBeAbsolute(t *testing.T) {
	for _, p := range []string{"", "etc/passwd", "./x", "a\x00b"} {
		if _, err := CleanPath(p); err == nil {
			t.Fatalf("%q was accepted", p)
		}
	}
	if p, _ := CleanPath("/etc/../etc/hosts"); p != "/etc/hosts" {
		t.Fatalf("not cleaned: %q", p)
	}
}

func TestPutUploadsAndReportsDigest(t *testing.T) {
	var uploaded []byte
	srv := serve(t, nil, nil, &uploaded)
	defer srv.Close()

	src := filepath.Join(t.TempDir(), "log")
	content := []byte(strings.Repeat("line\n", 1000))
	os.WriteFile(src, content, 0o644)

	res, err := New(srv.URL).Put(context.Background(), &protocol.Transfer{
		URL: "/x", Token: "t", Path: src, MaxBytes: 1 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(uploaded, content) || res.SHA256 != digest(content) || res.Bytes != int64(len(content)) {
		t.Fatalf("result %+v, uploaded %d bytes", res, len(uploaded))
	}
}

func TestPutRefusesDirectoriesAndOversizedFiles(t *testing.T) {
	srv := serve(t, nil, nil, nil)
	defer srv.Close()
	c := New(srv.URL)

	if _, err := c.Put(context.Background(), &protocol.Transfer{URL: "/x", Token: "t", Path: t.TempDir()}); err == nil {
		t.Fatal("directory accepted")
	}
	big := filepath.Join(t.TempDir(), "big")
	os.WriteFile(big, make([]byte, 2048), 0o644)
	if _, err := c.Put(context.Background(), &protocol.Transfer{URL: "/x", Token: "t", Path: big, MaxBytes: 1024}); err == nil {
		t.Fatal("oversized file accepted")
	}
}

// A command without a size gets the local limit, never an unbounded download.
func TestGetWithoutSizeIsBoundedByLocalLimit(t *testing.T) {
	body := []byte(strings.Repeat("x", 4096))
	srv := serve(t, body, nil, nil)
	defer srv.Close()
	dir := t.TempDir()
	c := New(srv.URL).WithMaxBytes(1024)
	_, err := c.Get(context.Background(), &protocol.Transfer{
		URL: "/x", Token: "t", Path: filepath.Join(dir, "f"), SHA256: digest(body),
	})
	if err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("want limit error, got %v", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("left behind: %v", entries)
	}
	// A declared size over the limit is refused before downloading.
	_, err = c.Get(context.Background(), &protocol.Transfer{
		URL: "/x", Token: "t", Path: filepath.Join(dir, "f"), Size: 4096, SHA256: digest(body),
	})
	if err == nil || !strings.Contains(err.Error(), "transfer.max_bytes") {
		t.Fatalf("want limit error, got %v", err)
	}
	// Within the limit it works.
	if _, err := New(srv.URL).WithMaxBytes(8192).Get(context.Background(), &protocol.Transfer{
		URL: "/x", Token: "t", Path: filepath.Join(dir, "f"), SHA256: digest(body),
	}); err != nil {
		t.Fatal(err)
	}
}

func TestPutWithoutMaxBytesIsBoundedByLocalLimit(t *testing.T) {
	srv := serve(t, nil, nil, nil)
	defer srv.Close()
	big := filepath.Join(t.TempDir(), "big")
	os.WriteFile(big, make([]byte, 2048), 0o644)
	if _, err := New(srv.URL).WithMaxBytes(1024).Put(context.Background(), &protocol.Transfer{URL: "/x", Token: "t", Path: big}); err == nil {
		t.Fatal("file over the local limit accepted")
	}
	// The command may lower the limit but not raise it.
	if _, err := New(srv.URL).WithMaxBytes(1024).Put(context.Background(), &protocol.Transfer{URL: "/x", Token: "t", Path: big, MaxBytes: 1 << 20}); err == nil {
		t.Fatal("command raised the local limit")
	}
}

func TestPutRefusesFIFOWithoutHanging(t *testing.T) {
	srv := serve(t, nil, nil, nil)
	defer srv.Close()
	fifo := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skip(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := New(srv.URL).Put(context.Background(), &protocol.Transfer{URL: "/x", Token: "t", Path: fifo})
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("FIFO accepted")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("open of a FIFO blocked")
	}
}

func requireRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root to own files as another uid")
	}
}

// A symlink another account controls must not redirect a write or a read.
func TestTransfersRefuseUntrustedSymlinks(t *testing.T) {
	requireRoot(t)
	body := []byte("payload")
	var uploaded []byte
	srv := serve(t, body, nil, &uploaded)
	defer srv.Close()
	c := New(srv.URL)

	base := t.TempDir()
	os.Chmod(base, 0o755)
	victim := filepath.Join(base, "victim")
	os.Mkdir(victim, 0o755)
	os.WriteFile(filepath.Join(victim, "secret"), []byte("root only"), 0o600)
	home := filepath.Join(base, "home")
	os.Mkdir(home, 0o755)
	os.Chown(home, 1000, 1000)

	// Directory component: /home/link -> victim, made by uid 1000.
	link := filepath.Join(home, "link")
	os.Symlink(victim, link)
	os.Lchown(link, 1000, 1000)
	_, err := c.Get(context.Background(), &protocol.Transfer{URL: "/x", Token: "t", Path: filepath.Join(link, "planted"), SHA256: digest(body)})
	if err == nil || !strings.Contains(err.Error(), "untrusted symlink") {
		t.Fatalf("write through a foreign directory link: %v", err)
	}
	if _, err := os.Stat(filepath.Join(victim, "planted")); err == nil {
		t.Fatal("file written through the link")
	}

	// Final component: /home/file -> victim/secret, made by uid 1000.
	flink := filepath.Join(home, "file")
	os.Symlink(filepath.Join(victim, "secret"), flink)
	os.Lchown(flink, 1000, 1000)
	if _, err := c.Put(context.Background(), &protocol.Transfer{URL: "/x", Token: "t", Path: flink}); err == nil {
		t.Fatal("read through a foreign file link")
	}
	if _, err := c.Get(context.Background(), &protocol.Transfer{URL: "/x", Token: "t", Path: flink, SHA256: digest(body)}); err == nil {
		t.Fatal("write through a foreign file link")
	}
	if got, _ := os.ReadFile(filepath.Join(victim, "secret")); string(got) != "root only" {
		t.Fatalf("victim overwritten: %q", got)
	}

	// A root-owned link in a directory only root can write is followed,
	// like /var/run -> /run.
	rlink := filepath.Join(base, "rootlink")
	os.Symlink(victim, rlink)
	if _, err := c.Get(context.Background(), &protocol.Transfer{URL: "/x", Token: "t", Path: filepath.Join(rlink, "ok"), SHA256: digest(body)}); err != nil {
		t.Fatalf("trusted link refused: %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(victim, "ok")); string(got) != "payload" {
		t.Fatalf("trusted link target: %q", got)
	}
	// A relative trusted link at the final component is followed too.
	os.Symlink("victim/secret", filepath.Join(base, "rel"))
	if _, err := c.Put(context.Background(), &protocol.Transfer{URL: "/x", Token: "t", Path: filepath.Join(base, "rel")}); err != nil {
		t.Fatalf("trusted relative link refused: %v", err)
	}
	if string(uploaded) != "root only" {
		t.Fatalf("uploaded %q", uploaded)
	}

	// Even a root-owned link is refused in a directory others can write.
	open := filepath.Join(base, "open")
	os.Mkdir(open, 0o777)
	os.Chmod(open, 0o1777)
	os.Symlink(victim, filepath.Join(open, "l"))
	if _, err := c.Get(context.Background(), &protocol.Transfer{URL: "/x", Token: "t", Path: filepath.Join(open, "l", "x"), SHA256: digest(body)}); err == nil {
		t.Fatal("link in a world-writable directory followed")
	}
}
