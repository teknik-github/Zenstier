package executor

import (
	"bufio"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/zenstier/agent/internal/config"
	"github.com/zenstier/agent/internal/protocol"
)

// The shell, environment and account of a command come from the signed
// message, so a compromised or buggy dashboard picks them. The policy below
// is what this host lets it pick, whatever the message says.

// PolicyError is a command the local policy refuses. It is reported as
// not_allowed, never as a spawn failure.
type PolicyError struct{ msg string }

func (e *PolicyError) Error() string { return e.msg }

func refused(format string, args ...any) error {
	return &PolicyError{msg: fmt.Sprintf(format, args...)}
}

// RunAsError is a run_as naming an account that does not exist (run_as_failed).
type RunAsError struct{ msg string }

func (e *RunAsError) Error() string { return e.msg }

// Bounds on what a command may carry in env.
const (
	MaxEnvVars       = 32
	MaxEnvValueBytes = 4096
)

var envNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

// defaultEnvAllow is what a command may set without local configuration:
// its own ZENSTIER_* parameters, locale and time zone, terminal size and the
// switches that keep package managers non-interactive. Anything else needs
// exec.allowed_env.
var defaultEnvAllow = []string{
	"ZENSTIER_*",
	"LANG", "LANGUAGE", "LC_*", "TZ",
	"TERM", "COLUMNS", "LINES", "NO_COLOR",
	"DEBIAN_FRONTEND", "DEBIAN_PRIORITY", "APT_LISTCHANGES_FRONTEND",
	"NEEDRESTART_MODE", "NEEDRESTART_SUSPEND",
}

// envDeny wins over every allow pattern, including the local config's: these
// make a process load code or configuration from somewhere the command chose,
// or redirect what an unqualified name means. Grouped by what they subvert.
var envDeny = []string{
	// The dynamic loader (glibc, musl, macOS): library injection.
	"LD_*", "DYLD_*",
	// glibc: iconv modules (code), tunables (CVE-2023-4911), malloc debug
	// files, locale/message catalogue paths, resolver behaviour, temp files
	// created by root in a directory the command picked. This is glibc's own
	// list of variables it drops for setuid programs.
	"GCONV_PATH", "GETCONF_DIR", "GLIBC_TUNABLES", "MALLOC_*", "LOCPATH", "NLSPATH",
	"HOSTALIASES", "LOCALDOMAIN", "RES_OPTIONS", "RESOLV_HOST_CONF", "NIS_PATH",
	"TMPDIR", "TZDIR",
	// Shell start-up: files sourced, options set, function overrides and the
	// field splitting every word goes through.
	"BASH_ENV", "ENV", "BASH_FUNC_*", "SHELLOPTS", "BASHOPTS", "PS4", "IFS",
	"CDPATH", "GLOBIGNORE", "PROMPT_COMMAND", "BASH_XTRACEFD",
	// Set by the agent; the command may not override them. PATH decides what
	// every unqualified command name in the script runs.
	"PATH", "HOME", "SHELL", "USER", "LOGNAME", "ZENSTIER_COMMAND_ID",
	// Interpreters that load code named by the environment.
	"PYTHON*", "PERL5*", "PERLLIB", "RUBYOPT", "RUBYLIB", "NODE_OPTIONS", "NODE_PATH",
	"JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "CLASSPATH",
	"PHPRC", "PHP_INI_SCAN_DIR", "LUA_INIT*", "LUA_PATH*", "LUA_CPATH*",
	"OPENSSL_CONF", "OPENSSL_ENGINES",
	// Programs commands commonly spawn on the user's behalf.
	"LESSOPEN", "LESSCLOSE", "PAGER", "MANPAGER", "SYSTEMD_PAGER", "EDITOR", "VISUAL",
	"SYSTEMD_EDITOR", "GIT_*", "SSH_ASKPASS", "SUDO_ASKPASS",
}

func matchesAny(name string, patterns []string) bool {
	for _, p := range patterns {
		if strings.HasSuffix(p, "*") {
			if strings.HasPrefix(name, strings.TrimSuffix(p, "*")) {
				return true
			}
		} else if name == p {
			return true
		}
	}
	return false
}

// Locale names are looked up as paths: one with a slash loads files from
// wherever it points.
var localeValuePattern = regexp.MustCompile(`^[A-Za-z0-9_.@:,+-]*$`)

// CheckEnv applies the environment policy. extra is exec.allowed_env.
func CheckEnv(env map[string]string, extra []string) error {
	if len(env) > MaxEnvVars {
		return refused("env has %d variables; at most %d are accepted", len(env), MaxEnvVars)
	}
	for name, value := range env {
		if !envNamePattern.MatchString(name) {
			return refused("env name %q is not a valid variable name", name)
		}
		upper := strings.ToUpper(name)
		if matchesAny(upper, envDeny) {
			return refused("env %s is never accepted from the server", name)
		}
		if !matchesAny(name, defaultEnvAllow) && !matchesAny(name, extra) {
			return refused("env %s is not in this host's allow list (exec.allowed_env in the agent config)", name)
		}
		if len(value) > MaxEnvValueBytes || strings.ContainsRune(value, 0) {
			return refused("env %s: value too long or contains NUL", name)
		}
		switch {
		case upper == "LANG" || upper == "LANGUAGE" || strings.HasPrefix(upper, "LC_"):
			if !localeValuePattern.MatchString(value) {
				return refused("env %s: %q is not a locale name", name, value)
			}
		case upper == "TZ":
			// "Area/City" is fine; a path or a parent reference is a file.
			if strings.HasPrefix(value, "/") || strings.HasPrefix(value, ":") || strings.Contains(value, "..") {
				return refused("env TZ: %q names a file", value)
			}
		}
	}
	return nil
}

// Shells a command may ask for by default, by file name. Each runs "-c".
var defaultShellNames = map[string]bool{
	"sh": true, "bash": true, "dash": true, "ash": true, "zsh": true, "ksh": true, "mksh": true, "yash": true,
}

// shellsFile is a variable for tests.
var shellsFile = "/etc/shells"

func listedShells() map[string]bool {
	f, err := os.Open(shellsFile)
	if err != nil {
		return nil
	}
	defer f.Close()
	out := map[string]bool{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out[line] = true
	}
	return out
}

// CheckShell decides whether a command may run under shell (already defaulted
// from the config). The configured exec.shell is always allowed.
func CheckShell(shell string, cfg config.ExecConfig) error {
	if shell == cfg.Shell {
		return nil
	}
	if !filepath.IsAbs(shell) || filepath.Clean(shell) != shell {
		return refused("shell %q is not a clean absolute path", shell)
	}
	if len(cfg.AllowedShells) > 0 {
		for _, s := range cfg.AllowedShells {
			if s == shell {
				return nil
			}
		}
		return refused("shell %s is not in exec.allowed_shells", shell)
	}
	if !defaultShellNames[filepath.Base(shell)] {
		return refused("shell %s is not a POSIX shell this agent accepts (set exec.allowed_shells to widen it)", shell)
	}
	// /etc/shells is the host's own statement of which shells are real. A
	// host without one (some minimal images) accepts the standard locations.
	if listed := listedShells(); listed != nil {
		if !listed[shell] {
			return refused("shell %s is not listed in %s", shell, shellsFile)
		}
	} else if d := filepath.Dir(shell); d != "/bin" && d != "/usr/bin" && d != "/usr/local/bin" {
		return refused("shell %s is outside /bin, /usr/bin and /usr/local/bin", shell)
	}
	info, err := os.Stat(shell)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return refused("shell %s is not an executable file", shell)
	}
	return nil
}

var accountNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,31}\$?$`)

// CheckRunAs decides whether a command may run as account. allowed is
// allow.run_as from the config; nil allows every existing account.
func CheckRunAs(account string, allowed []string) (*user.User, error) {
	if account == "" {
		return nil, nil
	}
	if !accountNamePattern.MatchString(account) {
		return nil, refused("run_as %q is not an account name", account)
	}
	if len(allowed) > 0 {
		ok := false
		for _, a := range allowed {
			if a == account {
				ok = true
				break
			}
		}
		if !ok {
			return nil, refused("run_as %s is not in this host's allow list (allow.run_as in the agent config)", account)
		}
	}
	u, err := user.Lookup(account)
	if err != nil {
		return nil, &RunAsError{msg: fmt.Sprintf("run_as %s: no such account", account)}
	}
	// Lookup by name only, so a listed name cannot be a numeric uid in
	// disguise; and the name must round-trip, so "root" written differently
	// does not slip past the list.
	if u.Username != account {
		return nil, refused("run_as %s resolves to account %s", account, u.Username)
	}
	return u, nil
}

// Check applies the whole policy to an exec command. runAs is allow.run_as.
func Check(cmd protocol.Command, cfg config.ExecConfig, runAs []string) error {
	shell := firstNonEmpty(cmd.Shell, cfg.Shell, "/bin/sh")
	if err := CheckShell(shell, cfg); err != nil {
		return err
	}
	if err := CheckEnv(cmd.Env, cfg.AllowedEnv); err != nil {
		return err
	}
	if _, err := CheckRunAs(cmd.RunAs, runAs); err != nil {
		return err
	}
	return nil
}
