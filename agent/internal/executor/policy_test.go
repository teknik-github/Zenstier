package executor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zenstier/agent/internal/config"
	"github.com/zenstier/agent/internal/protocol"
)

func isPolicy(err error) bool {
	var pe *PolicyError
	return errors.As(err, &pe)
}

func TestEnvPolicy(t *testing.T) {
	allowed := []map[string]string{
		{"ZENSTIER_ARG": "x", "LANG": "C.UTF-8", "LC_ALL": "en_US.UTF-8", "TZ": "Europe/Berlin"},
		{"DEBIAN_FRONTEND": "noninteractive", "NEEDRESTART_MODE": "a"},
		{"TERM": "xterm", "COLUMNS": "120"},
	}
	for _, env := range allowed {
		if err := CheckEnv(env, nil); err != nil {
			t.Errorf("%v refused: %v", env, err)
		}
	}
	refusedEnv := []map[string]string{
		{"LD_PRELOAD": "/tmp/x.so"}, {"ld_preload": "/tmp/x.so"}, {"LD_AUDIT": "x"},
		{"DYLD_INSERT_LIBRARIES": "x"}, {"GCONV_PATH": "/tmp"}, {"GLIBC_TUNABLES": "x"},
		{"MALLOC_TRACE": "/etc/passwd"}, {"LOCPATH": "/tmp"}, {"NLSPATH": "/tmp/%N"},
		{"HOSTALIASES": "/tmp/h"}, {"RES_OPTIONS": "x"}, {"TMPDIR": "/home/bob"},
		{"BASH_ENV": "/tmp/x"}, {"ENV": "/tmp/x"}, {"BASH_FUNC_ls%%": "() { id; }"},
		{"SHELLOPTS": "xtrace"}, {"BASHOPTS": "x"}, {"PS4": "$(id)"}, {"IFS": "/"},
		{"PATH": "/tmp:/usr/bin"}, {"HOME": "/tmp"}, {"ZENSTIER_COMMAND_ID": "x"},
		{"PYTHONPATH": "/tmp"}, {"PYTHONSTARTUP": "/tmp/x"}, {"PERL5OPT": "-Mx"}, {"PERL5LIB": "/tmp"},
		{"RUBYOPT": "-rx"}, {"NODE_OPTIONS": "--require /tmp/x"}, {"OPENSSL_CONF": "/tmp/x"},
		{"LESSOPEN": "|id"}, {"GIT_SSH_COMMAND": "id"},
		{"FOO": "bar"},              // not on the allow list
		{"LANG": "../../tmp/x"},     // locale as a path
		{"TZ": "/etc/shadow"},       // tz as a file
		{"TZ": "../../tmp/x"},       // tz as a relative file
		{"1BAD": "x"}, {"A=B": "x"}, // not variable names
		{"ZENSTIER_X": "a\x00b"}, // NUL
		{"ZENSTIER_X": strings.Repeat("a", MaxEnvValueBytes+1)},
	}
	for _, env := range refusedEnv {
		if err := CheckEnv(env, nil); err == nil || !isPolicy(err) {
			t.Errorf("%q accepted (%v)", env, err)
		}
	}
	many := map[string]string{}
	for i := 0; i <= MaxEnvVars; i++ {
		many["ZENSTIER_"+strings.Repeat("A", i+1)] = "x"
	}
	if err := CheckEnv(many, nil); err == nil {
		t.Error("too many variables accepted")
	}

	// exec.allowed_env widens the allow list but never past the deny list.
	if err := CheckEnv(map[string]string{"MYAPP_MODE": "x", "FOO": "y"}, []string{"MYAPP_*", "FOO"}); err != nil {
		t.Errorf("configured names refused: %v", err)
	}
	for _, name := range []string{"LD_PRELOAD", "PATH", "PYTHONPATH"} {
		if err := CheckEnv(map[string]string{name: "x"}, []string{"*"}); err == nil {
			t.Errorf("%s accepted through allowed_env *", name)
		}
	}
}

func TestShellPolicy(t *testing.T) {
	dir := t.TempDir()
	shells := filepath.Join(dir, "shells")
	os.WriteFile(shells, []byte("# comment\n/bin/sh\n/bin/bash\n/usr/bin/tmux\n"), 0o644)
	old := shellsFile
	shellsFile = shells
	defer func() { shellsFile = old }()

	cfg := config.Defaults().Exec
	if err := CheckShell("/bin/sh", cfg); err != nil {
		t.Errorf("configured shell refused: %v", err)
	}
	if _, err := os.Stat("/bin/bash"); err == nil {
		if err := CheckShell("/bin/bash", cfg); err != nil {
			t.Errorf("/bin/bash refused: %v", err)
		}
	}
	for _, sh := range []string{
		"/usr/bin/python3", // not a shell
		"/usr/bin/tmux",    // listed, but not a POSIX shell
		"/bin/zsh",         // a shell, but not listed in this /etc/shells
		"bash",             // relative
		"/bin/../bin/bash", // not clean
		"/tmp/bash",        // right name, unlisted path
	} {
		if err := CheckShell(sh, cfg); err == nil || !isPolicy(err) {
			t.Errorf("shell %s accepted (%v)", sh, err)
		}
	}

	// exec.allowed_shells replaces the default rule entirely.
	cfg.AllowedShells = []string{"/usr/bin/tmux"}
	if err := CheckShell("/usr/bin/tmux", cfg); err != nil {
		t.Errorf("configured shell refused: %v", err)
	}
	if err := CheckShell("/bin/bash", cfg); err == nil {
		t.Error("shell outside allowed_shells accepted")
	}
}

func TestRunAsPolicy(t *testing.T) {
	if _, err := CheckRunAs("", []string{"nobody"}); err != nil {
		t.Errorf("no run_as refused: %v", err)
	}
	if u, err := CheckRunAs("root", nil); err != nil || u.Uid != "0" {
		t.Errorf("root (no allow list): %v %v", u, err)
	}
	var re *RunAsError
	if _, err := CheckRunAs("no-such-user-zz", nil); !errors.As(err, &re) {
		t.Errorf("missing account: %v", err)
	}
	for _, bad := range []string{"0", "1000", "root:root", "../x", "a b", ""} {
		if bad == "" {
			continue
		}
		if _, err := CheckRunAs(bad, nil); err == nil {
			t.Errorf("run_as %q accepted", bad)
		}
	}
	// With allow.run_as, only listed accounts; root only if listed.
	if _, err := CheckRunAs("root", []string{"nobody"}); err == nil || !isPolicy(err) {
		t.Errorf("root accepted outside allow.run_as: %v", err)
	}
	if _, err := CheckRunAs("root", []string{"nobody", "root"}); err != nil {
		t.Errorf("listed root refused: %v", err)
	}
}

// Run applies the policy itself, not only the dispatcher's pre-check.
func TestRunRefusesPolicyViolations(t *testing.T) {
	e := New(config.Defaults().Exec)
	for _, cmd := range []protocol.Command{
		{ID: "1", Command: "id", Env: map[string]string{"LD_PRELOAD": "/tmp/x.so"}},
		{ID: "2", Command: "id", Shell: "/usr/bin/env"},
	} {
		if _, err := e.Run(context.Background(), cmd, nil); err == nil || !isPolicy(err) {
			t.Errorf("%+v ran (%v)", cmd, err)
		}
	}
	e.SetRunAsAllow([]string{"nobody"})
	if _, err := e.Run(context.Background(), protocol.Command{ID: "3", Command: "id", RunAs: "root"}, nil); err == nil || !isPolicy(err) {
		t.Errorf("run_as root outside the allow list ran (%v)", err)
	}
	res, err := e.Run(context.Background(), protocol.Command{ID: "4", Command: `printf '%s' "$ZENSTIER_ARG"`, Env: map[string]string{"ZENSTIER_ARG": "ok"}}, nil)
	if err != nil {
		t.Fatalf("allowed env refused: %v", err)
	}
	if string(res.Stdout) != "ok" {
		t.Errorf("allowed env not passed: stdout %q", res.Stdout)
	}
}
