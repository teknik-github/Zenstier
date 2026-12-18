package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func noEnv(string) string { return "" }

func TestTokenSources(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "token")
	os.WriteFile(file, []byte("zst_ent_fromfile\nignored second line\n"), 0o600)
	loose := filepath.Join(dir, "loose")
	os.WriteFile(loose, []byte("zst_ent_loose"), 0o644)
	os.Chmod(loose, 0o644)
	env := func(k string) string {
		if k == TokenEnv {
			return " zst_ent_fromenv\n"
		}
		return ""
	}

	cases := []struct {
		name     string
		src      tokenSource
		want     string
		wantErr  string
		wantWarn string
	}{
		{name: "file", src: tokenSource{file: file, getenv: env}, want: "zst_ent_fromfile"},
		{name: "stdin", src: tokenSource{flag: "-", stdin: strings.NewReader("zst_ent_stdin\n"), getenv: env}, want: "zst_ent_stdin"},
		{name: "env", src: tokenSource{getenv: env}, want: "zst_ent_fromenv"},
		{name: "literal warns", src: tokenSource{flag: "zst_ent_argv", getenv: noEnv}, want: "zst_ent_argv", wantWarn: "visible to other users"},
		{name: "flag beats env", src: tokenSource{flag: "-", stdin: strings.NewReader("zst_ent_stdin"), getenv: env}, want: "zst_ent_stdin"},
		{name: "loose file warns", src: tokenSource{file: loose, getenv: noEnv}, want: "zst_ent_loose", wantWarn: "readable by other users"},
		{name: "both", src: tokenSource{flag: "x", file: file, getenv: noEnv}, wantErr: "not both"},
		{name: "empty stdin", src: tokenSource{flag: "-", stdin: strings.NewReader("\n"), getenv: noEnv}, wantErr: "no token"},
		{name: "space inside", src: tokenSource{flag: "-", stdin: strings.NewReader("a b\n"), getenv: noEnv}, wantErr: "whitespace"},
		{name: "too long", src: tokenSource{flag: "-", stdin: strings.NewReader(strings.Repeat("a", 5000)), getenv: noEnv}, wantErr: "longer"},
		{name: "missing file", src: tokenSource{file: filepath.Join(dir, "nope"), getenv: noEnv}, wantErr: "--token-file"},
		{name: "directory", src: tokenSource{file: dir, getenv: noEnv}, wantErr: "not a regular file"},
		{name: "none", src: tokenSource{getenv: noEnv}, want: ""},
	}
	for _, c := range cases {
		var warn bytes.Buffer
		c.src.warn = &warn
		got, err := c.src.read()
		if c.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Errorf("%s: err %v, want %q", c.name, err, c.wantErr)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("%s: got %q, %v; want %q", c.name, got, err, c.want)
		}
		if c.wantWarn != "" && !strings.Contains(warn.String(), c.wantWarn) {
			t.Errorf("%s: warning %q lacks %q", c.name, warn.String(), c.wantWarn)
		}
		if c.wantWarn == "" && warn.Len() > 0 {
			t.Errorf("%s: unexpected warning %q", c.name, warn.String())
		}
	}
}
