package spool

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func result(id string) []byte {
	return []byte(fmt.Sprintf(`{"id":%q,"kind":"result","status":"completed"}`, id))
}

func open(t *testing.T, dir string, lim Limits) *Spool {
	t.Helper()
	s, err := Open(dir, lim, quiet)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	// fsync makes no difference to these assertions and is slow on CI
	// disks; TestPutWritesPrivateFilesAtomically keeps it on.
	s.sync = false
	return s
}

func ids(entries []Entry) string {
	out := make([]string, len(entries))
	for i, e := range entries {
		out[i] = e.ID
	}
	return strings.Join(out, ",")
}

func TestPutWritesPrivateFilesAtomically(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	s := open(t, dir, Limits{})
	s.sync = true

	if _, err := s.Put("a", result("a")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	info, err := os.Stat(dir)
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode = %v, %v; want 0700", info.Mode().Perm(), err)
	}
	des, _ := os.ReadDir(dir)
	if len(des) != 1 {
		t.Fatalf("want exactly one file (no temp left), got %d", len(des))
	}
	fi, _ := des[0].Info()
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("file mode = %v, want 0600", fi.Mode().Perm())
	}

	e := s.Entries()[0]
	got, err := s.Read(e)
	if err != nil || string(got) != string(result("a")) {
		t.Fatalf("Read = %s, %v", got, err)
	}
}

func TestReopenReplaysInOrderAndRemoveIsDurable(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, Limits{})
	for _, id := range []string{"a", "b", "c"} {
		if _, err := s.Put(id, result(id)); err != nil {
			t.Fatal(err)
		}
	}
	s.Remove(s.Entries()[1])

	again := open(t, dir, Limits{})
	if got := ids(again.Entries()); got != "a,c" {
		t.Fatalf("after reopen = %q, want a,c", got)
	}
	// New entries sort after the reloaded ones even if the clock went back.
	again.now = func() time.Time { return time.Unix(0, 0) }
	if _, err := again.Put("d", result("d")); err != nil {
		t.Fatal(err)
	}
	if got := ids(again.Entries()); got != "a,c,d" {
		t.Fatalf("order = %q, want a,c,d", got)
	}
}

func TestOpenSkipsAndRemovesCorruptEntries(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, Limits{})
	if _, err := s.Put("good", result("good")); err != nil {
		t.Fatal(err)
	}
	bad := map[string]string{
		"00000000000000000001.json": `{"v":1,"id":"trunc","created":"2026-01-01T00:00:00Z","result":{"id"`,
		"00000000000000000002.json": `not json at all`,
		"00000000000000000003.json": `{"v":1,"id":"","result":{}}`,
		"00000000000000000004.json": `{"v":1,"id":"x","created":"2026-01-01T00:00:00Z","result":"string"}`,
		"garbage-name.json":         `{}`,
		".tmp-123":                  `half written`,
	}
	for name, body := range bad {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Unrelated files are left alone.
	if err := os.WriteFile(filepath.Join(dir, "README"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	again := open(t, dir, Limits{})
	if got := ids(again.Entries()); got != "good" {
		t.Fatalf("entries = %q, want good", got)
	}
	for name := range bad {
		if _, err := os.Stat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s should have been removed", name)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "README")); err != nil {
		t.Errorf("unrelated file removed: %v", err)
	}
}

func TestReadRemovesEntryCorruptedAfterLoad(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, Limits{})
	e, err := s.Put("a", result("a"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, e.Name), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Read(e); err == nil {
		t.Fatal("Read of a corrupt entry should fail")
	}
	if s.Len() != 0 {
		t.Fatal("corrupt entry should be dropped from the index")
	}
	if _, err := os.Stat(filepath.Join(dir, e.Name)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("corrupt entry should be removed from disk")
	}
}

func TestMaxEntriesDropsOldest(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, Limits{MaxEntries: 3})
	for _, id := range []string{"a", "b", "c", "d", "e"} {
		if _, err := s.Put(id, result(id)); err != nil {
			t.Fatal(err)
		}
	}
	if got := ids(s.Entries()); got != "c,d,e" {
		t.Fatalf("entries = %q, want c,d,e", got)
	}
	des, _ := os.ReadDir(dir)
	if len(des) != 3 {
		t.Fatalf("files on disk = %d, want 3", len(des))
	}
}

func TestMaxBytesDropsOldestAndRefusesOversized(t *testing.T) {
	dir := t.TempDir()
	probe := open(t, t.TempDir(), Limits{})
	e, _ := probe.Put("a", result("a"))
	size := e.Size

	s := open(t, dir, Limits{MaxBytes: size*2 + size/2})
	for _, id := range []string{"a", "b", "c"} {
		if _, err := s.Put(id, result(id)); err != nil {
			t.Fatal(err)
		}
	}
	if got := ids(s.Entries()); got != "b,c" {
		t.Fatalf("entries = %q, want b,c", got)
	}

	huge := []byte(`{"stdout":"` + strings.Repeat("x", int(size*3)) + `"}`)
	if _, err := s.Put("huge", huge); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversized Put err = %v, want ErrTooLarge", err)
	}
	if got := ids(s.Entries()); got != "b,c" {
		t.Fatalf("an oversized result must not evict others: %q", got)
	}
}

func TestMaxAgeExpiresEntries(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, Limits{MaxAge: time.Hour})
	start := time.Now().Add(-3 * time.Hour)
	s.now = func() time.Time { return start }
	if _, err := s.Put("old", result("old")); err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return start.Add(50 * time.Minute) }
	if _, err := s.Put("new", result("new")); err != nil {
		t.Fatal(err)
	}

	s.now = func() time.Time { return start.Add(61 * time.Minute) }
	if got := ids(s.Entries()); got != "new" {
		t.Fatalf("entries = %q, want new", got)
	}

	// Expiry also applies to what a previous run left behind.
	s.now = func() time.Time { return start }
	if _, err := s.Put("stale", result("stale")); err != nil {
		t.Fatal(err)
	}
	later := open(t, dir, Limits{MaxAge: time.Hour})
	if got := ids(later.Entries()); got != "" {
		t.Fatalf("after reopen = %q, want nothing", got)
	}
}

func TestPutRejectsInvalidJSON(t *testing.T) {
	s := open(t, t.TempDir(), Limits{})
	if _, err := s.Put("a", []byte("{not json")); err == nil {
		t.Fatal("invalid payload should be refused")
	}
	if s.Len() != 0 {
		t.Fatal("nothing should be stored")
	}
}
