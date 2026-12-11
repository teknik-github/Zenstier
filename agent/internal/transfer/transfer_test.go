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
	"testing"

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
