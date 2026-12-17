package logs

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"github.com/zenstier/agent/internal/protocol"
)

// Compressed rotations are refused rather than shown as binary noise.
var compressedSuffixes = []string{".gz", ".xz", ".bz2", ".zst", ".lz4", ".zip", ".Z"}

const (
	maxListedFiles = 500
	maxListDepth   = 4
	// A file line longer than this is cut.
	maxFileLine = MaxMessageBytes
)

// resolveConfined returns the real path of p if it is under root once every
// symlink is resolved, and an error otherwise. p must already be clean: a
// path with "..", "." or doubled separators is refused rather than
// normalised, so what is audited is what is read.
func resolveConfined(root, p string) (string, error) {
	if err := checkPath(p); err != nil {
		return "", err
	}
	if filepath.Clean(p) != p {
		return "", invalid("path must be clean (no .., . or //)")
	}
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", &UnavailableError{msg: fmt.Sprintf("%s does not exist on this host", root)}
	}
	cleanRoot := filepath.Clean(root)
	if p != cleanRoot && !strings.HasPrefix(p, cleanRoot+"/") &&
		p != realRoot && !strings.HasPrefix(p, realRoot+"/") {
		return "", invalid("only files under %s can be read", cleanRoot)
	}
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", &UnavailableError{msg: fmt.Sprintf("%s does not exist", p)}
		}
		return "", &UnavailableError{msg: fmt.Sprintf("%s cannot be read", p)}
	}
	if !within(realRoot, real) {
		return "", invalid("%s resolves outside %s", p, cleanRoot)
	}
	return real, nil
}

func within(root, p string) bool {
	rel, err := filepath.Rel(root, p)
	return err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, "../")
}

// openConfined opens a regular file under root for reading. The final
// component is opened with O_NOFOLLOW and O_NONBLOCK (a FIFO cannot block
// the agent), and the opened descriptor is checked again through
// /proc/self/fd, so a directory swapped for a symlink between the check and
// the open is still caught.
func openConfined(root, p string) (*os.File, os.FileInfo, error) {
	real, err := resolveConfined(root, p)
	if err != nil {
		return nil, nil, err
	}
	for _, s := range compressedSuffixes {
		if strings.HasSuffix(real, s) {
			return nil, nil, invalid("compressed log files are not supported")
		}
	}
	f, err := os.OpenFile(real, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, &UnavailableError{msg: fmt.Sprintf("%s cannot be opened", p)}
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		f.Close()
		return nil, nil, invalid("%s is not a regular file", p)
	}
	if opened, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(int(f.Fd()))); err == nil {
		realRoot, rerr := filepath.EvalSymlinks(root)
		if rerr != nil || !within(realRoot, opened) {
			f.Close()
			return nil, nil, invalid("%s resolves outside %s", p, filepath.Clean(root))
		}
	}
	return f, info, nil
}

// tailFile returns the last q.Lines matching lines of a file.
func (r *Runner) tailFile(q *Query) (*protocol.LogResult, error) {
	f, info, err := openConfined(r.logRoot(), q.Path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	lines, scanned, limited, err := tailLines(f, info.Size(), r.maxFileScan())
	if err != nil {
		return nil, err
	}
	res := &protocol.LogResult{Source: protocol.LogSourceFile, Scanned: scanned, ScanLimited: limited}
	c := newCollector(q.Lines)
	for i := len(lines) - 1; i >= 0; i-- {
		if q.Match != nil && !q.Match(lines[i]) {
			continue
		}
		if !c.add(protocol.LogEntry{Message: lines[i]}) {
			break
		}
	}
	res.Entries, res.Truncated = c.result()
	return res, nil
}

// tailLines reads up to window bytes from the end of f and splits them into
// lines, oldest first. A partial first line is dropped unless the window
// starts at the beginning of the file.
func tailLines(f *os.File, size, window int64) ([]string, int, bool, error) {
	start := int64(0)
	if size > window {
		start = size - window
	}
	buf := make([]byte, size-start)
	n, err := f.ReadAt(buf, start)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, 0, false, fmt.Errorf("read: %w", err)
	}
	buf = buf[:n]
	if looksBinary(buf) {
		return nil, 0, false, invalid("this looks like a binary file, not a text log")
	}
	limited := false
	if start > 0 {
		limited = true
		if i := bytes.IndexByte(buf, '\n'); i >= 0 {
			buf = buf[i+1:]
		} else {
			buf = nil
		}
	}
	lines := splitLines(buf)
	return lines, len(lines), limited, nil
}

// splitLines splits text into cleaned lines. A trailing line without a
// newline is kept (it may still be being written).
func splitLines(buf []byte) []string {
	var out []string
	for len(buf) > 0 {
		i := bytes.IndexByte(buf, '\n')
		var line []byte
		if i < 0 {
			line, buf = buf, nil
		} else {
			line, buf = buf[:i], buf[i+1:]
		}
		out = append(out, cleanLine(line))
	}
	return out
}

func cleanLine(line []byte) string {
	line = bytes.TrimRight(line, "\r")
	line = bytes.ReplaceAll(line, []byte{0}, nil)
	return clipMessage(string(line))
}

// looksBinary: more than a tenth NUL or other non-text control bytes. A few
// NULs are normal in a log after a crash, so they alone do not count.
func looksBinary(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	sample := b
	if len(sample) > 64<<10 {
		sample = sample[len(sample)-64<<10:]
	}
	bad := 0
	for _, c := range sample {
		if c == 0 || (c < 0x20 && c != '\n' && c != '\r' && c != '\t' && c != 0x1b) {
			bad++
		}
	}
	return bad*10 > len(sample)
}

// listFiles lists the regular, uncompressed files under the log root.
// Symlinks are not followed.
func (r *Runner) listFiles() (*protocol.LogResult, error) {
	root := filepath.Clean(r.logRoot())
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, &UnavailableError{msg: fmt.Sprintf("%s does not exist on this host", root)}
	}
	res := &protocol.LogResult{Source: protocol.LogSourceFiles}
	var files []protocol.LogFile
	_ = filepath.WalkDir(realRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		rel, _ := filepath.Rel(realRoot, path)
		if d.IsDir() {
			if rel != "." && strings.Count(rel, "/")+1 >= maxListDepth {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		for _, s := range compressedSuffixes {
			if strings.HasSuffix(path, s) {
				return nil
			}
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		res.Scanned++
		if len(files) >= maxListedFiles {
			res.Truncated = true
			return fs.SkipAll
		}
		files = append(files, protocol.LogFile{
			Path:     filepath.Join(root, rel),
			Size:     info.Size(),
			Modified: info.ModTime().UTC(),
		})
		return nil
	})
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	res.Files = files
	return res, nil
}
