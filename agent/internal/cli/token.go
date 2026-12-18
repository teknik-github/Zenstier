package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

// TokenEnv carries the enrollment token without putting it in argv, where
// every local user can read it (ps, /proc/<pid>/cmdline) and where it lands
// in shell history and sudo's log.
const TokenEnv = "ZENSTIER_ENROLL_TOKEN"

const maxTokenLen = 1024

// tokenSource is where enroll reads its token from.
type tokenSource struct {
	flag   string // --token: a value, "-" for stdin, or empty
	file   string // --token-file
	stdin  io.Reader
	isTTY  bool
	getenv func(string) string
	warn   io.Writer
}

// read returns the token from exactly one source. --token VALUE still works
// but warns: it is the one source other users can see.
func (s tokenSource) read() (string, error) {
	switch {
	case s.flag != "" && s.file != "":
		return "", errors.New("give the token once: --token or --token-file, not both")
	case s.file != "":
		return readTokenFile(s.file, s.warn)
	case s.flag == "-":
		if s.isTTY {
			fmt.Fprint(s.warn, "Enrollment token: ")
			defer fmt.Fprintln(s.warn)
		}
		return readTokenLine(s.stdin, "standard input")
	case s.flag != "":
		fmt.Fprintf(s.warn, "warning: --token on the command line is visible to other users (ps) and kept in shell history; "+
			"prefer --token-file, --token - (stdin) or %s\n", TokenEnv)
		return checkToken(s.flag, "--token")
	}
	if v := s.getenv(TokenEnv); v != "" {
		return checkToken(strings.TrimSpace(v), TokenEnv)
	}
	return "", nil
}

func readTokenFile(path string, warn io.Writer) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("--token-file: %w", err)
	}
	defer f.Close()
	if info, err := f.Stat(); err == nil {
		if !info.Mode().IsRegular() {
			return "", fmt.Errorf("--token-file: %s is not a regular file", path)
		}
		if info.Mode().Perm()&0o077 != 0 {
			fmt.Fprintf(warn, "warning: %s is readable by other users (%04o); keep tokens in a 0600 file\n", path, info.Mode().Perm())
		}
	}
	return readTokenLine(f, path)
}

// readTokenLine takes the first line, bounded.
func readTokenLine(r io.Reader, what string) (string, error) {
	line, err := bufio.NewReader(io.LimitReader(r, maxTokenLen+2)).ReadString('\n')
	if err != nil && err != io.EOF {
		return "", fmt.Errorf("read token from %s: %w", what, err)
	}
	return checkToken(strings.TrimSpace(line), what)
}

func checkToken(tok, what string) (string, error) {
	if tok == "" {
		return "", fmt.Errorf("no token in %s", what)
	}
	if len(tok) > maxTokenLen {
		return "", fmt.Errorf("token in %s is longer than %d characters", what, maxTokenLen)
	}
	for _, r := range tok {
		if r <= ' ' || r == 0x7f {
			return "", fmt.Errorf("token in %s contains whitespace or control characters", what)
		}
	}
	return tok, nil
}

// stdinTerminal reports whether fd 0 is a terminal and, if so, turns echo
// off so a typed or pasted token is not shown. restore puts it back.
func stdinTerminal() (isTTY bool, restore func()) {
	var t syscall.Termios
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, 0, syscall.TCGETS, uintptr(unsafe.Pointer(&t))); errno != 0 {
		return false, func() {}
	}
	saved := t
	t.Lflag &^= syscall.ECHO
	syscall.Syscall(syscall.SYS_IOCTL, 0, syscall.TCSETS, uintptr(unsafe.Pointer(&t)))
	return true, func() {
		syscall.Syscall(syscall.SYS_IOCTL, 0, syscall.TCSETS, uintptr(unsafe.Pointer(&saved)))
	}
}
