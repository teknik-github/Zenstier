package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/zenstier/agent/internal/config"
)

// agentDirName is the only directory name uninstall will remove wholesale:
// the dedicated directory enrollment creates (/etc/zenstier by default).
const agentDirName = "zenstier"

// maxConfigBytes bounds how much of a file uninstall reads to decide whether
// it is an agent config at all. Real configs are a few KB.
const maxConfigBytes = 1 << 20

// protectedDirs are never removed, whatever the config path says. Mostly
// belt and braces: a directory has to be named "zenstier" before uninstall
// considers removing it at all.
var protectedDirs = map[string]bool{
	"/": true, "/bin": true, "/boot": true, "/dev": true, "/etc": true,
	"/home": true, "/lib": true, "/lib32": true, "/lib64": true, "/libx32": true,
	"/media": true, "/mnt": true, "/opt": true, "/proc": true, "/root": true,
	"/run": true, "/sbin": true, "/snap": true, "/srv": true, "/sys": true,
	"/tmp": true, "/usr": true, "/usr/bin": true, "/usr/lib": true,
	"/usr/local": true, "/usr/local/bin": true, "/usr/sbin": true,
	"/usr/share": true, "/var": true, "/var/lib": true, "/var/log": true,
	"/var/tmp": true, "/etc/systemd": true, "/etc/systemd/system": true,
}

// configRemover removes what enrollment wrote, and nothing else. passwdPath
// is where home directories are looked up (a test seam).
type configRemover struct {
	passwdPath string
}

type removal struct {
	Removed []string // paths deleted
	Kept    string   // non-empty: the directory was left in place, and why
}

// remove deletes the agent config at cfgPath. The containing directory goes
// as a whole only when it is the agent's own: named "zenstier", not a
// protected or home directory, owned by us, and holding nothing but regular
// files. Anywhere else (`--config /etc/x.yaml`) only the config file, its
// temp file and the CA file the config itself names in that directory are
// removed, and only after the file has parsed as an agent config, so a
// mistyped path cannot delete /etc or /etc/passwd.
func (r configRemover) remove(cfgPath string) (removal, error) {
	var res removal
	abs, err := filepath.Abs(cfgPath)
	if err != nil {
		return res, err
	}
	dir, err := filepath.EvalSymlinks(filepath.Dir(abs))
	if errors.Is(err, fs.ErrNotExist) {
		return res, nil // nothing installed
	}
	if err != nil {
		return res, fmt.Errorf("resolve %s: %w", filepath.Dir(abs), err)
	}
	cfgFile := filepath.Join(dir, filepath.Base(abs))

	info, err := os.Lstat(cfgFile)
	if errors.Is(err, fs.ErrNotExist) {
		return res, nil // nothing installed at this path; touch nothing else
	}
	if err != nil {
		return res, err
	}
	if !info.Mode().IsRegular() {
		return res, fmt.Errorf("refusing to remove %s: not a regular file", cfgFile)
	}

	// The dedicated directory goes even when the config inside is corrupt:
	// everything in it is the agent's.
	ok, why := r.dedicatedDir(dir)
	if ok {
		if err := os.RemoveAll(dir); err != nil {
			return res, fmt.Errorf("remove %s: %w", dir, err)
		}
		res.Removed = append(res.Removed, dir)
		return res, nil
	}
	res.Kept = why

	cfg, err := readAgentConfig(cfgFile)
	if err != nil {
		return res, fmt.Errorf("refusing to remove %s: not a zenstier agent config (%v)", cfgFile, err)
	}

	targets := []string{cfgFile, cfgFile + ".tmp"}
	if ca := cfg.MQTT.CAFile; ca != "" && filepath.IsAbs(ca) {
		// Only a CA file the config names in its own directory: it was
		// written by enrollment next to the config. A CA elsewhere may be
		// shared with other software.
		if caDir, err := filepath.EvalSymlinks(filepath.Dir(ca)); err == nil && caDir == dir {
			targets = append(targets, filepath.Join(dir, filepath.Base(ca)))
		}
	}
	for _, p := range targets {
		info, err := os.Lstat(p)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return res, err
		}
		if !info.Mode().IsRegular() {
			return res, fmt.Errorf("refusing to remove %s: not a regular file", p)
		}
		if err := os.Remove(p); err != nil {
			return res, fmt.Errorf("remove %s: %w", p, err)
		}
		res.Removed = append(res.Removed, p)
	}
	return res, nil
}

// dedicatedDir reports whether dir is the agent's own directory, safe to
// remove as a whole, or else why not.
func (r configRemover) dedicatedDir(dir string) (bool, string) {
	if filepath.Base(dir) != agentDirName {
		return false, fmt.Sprintf("%s is not a dedicated %q directory", dir, agentDirName)
	}
	if protectedDirs[dir] {
		return false, dir + " is a system directory"
	}
	if r.isHome(dir) {
		return false, dir + " is a home directory"
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return false, dir + " is not a directory"
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return false, fmt.Sprintf("%s is owned by uid %d, not by us", dir, st.Uid)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false, fmt.Sprintf("cannot list %s: %v", dir, err)
	}
	for _, e := range entries {
		if !e.Type().IsRegular() {
			return false, fmt.Sprintf("%s holds %s, which enrollment never creates", dir, e.Name())
		}
	}
	return true, ""
}

// isHome reports whether dir is, or contains, a home directory in passwd.
func (r configRemover) isHome(dir string) bool {
	f, err := os.Open(r.passwdPath)
	if err != nil {
		return false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Split(sc.Text(), ":")
		if len(fields) < 6 || fields[5] == "" {
			continue
		}
		home := filepath.Clean(fields[5])
		if home == dir || strings.HasPrefix(home, dir+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// readAgentConfig parses path as an agent config without following a
// symlink.
func readAgentConfig(path string) (*config.Config, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxConfigBytes {
		return nil, fmt.Errorf("%s is larger than any agent config", path)
	}
	return config.Parse(raw)
}
