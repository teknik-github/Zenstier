package transfer

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
)

// Path resolution for transfers. The agent runs as root and the path comes
// from a message, so a symlink another account planted anywhere along it
// (/home/bob/dir -> /etc) must not redirect a write or a read. Directories
// are opened one component at a time with O_NOFOLLOW, each relative to the
// one before, through the held descriptor (/proc/self/fd/N/name): a
// directory swapped for a symlink after it was checked is never followed.
// A symlink is followed only when nobody but root (or the agent's own uid)
// could have made or changed it: owned by root, in a directory root owns
// that no group or other may write. That keeps /var/run -> /run, merged-usr
// links and /etc/resolv.conf working.

const maxSymlinkHops = 40

var errUntrustedLink = errors.New("untrusted symlink")

func fdPath(dir *os.File, name string) string {
	return fmt.Sprintf("/proc/self/fd/%d/%s", dir.Fd(), name)
}

func trustedUID(uid uint32) bool {
	return uid == 0 || uid == uint32(os.Geteuid())
}

// linkTrusted reports whether a symlink in dir may be followed.
func linkTrusted(dir *os.File, link os.FileInfo) bool {
	ls, ok := link.Sys().(*syscall.Stat_t)
	if !ok || !trustedUID(ls.Uid) {
		return false
	}
	di, err := dir.Stat()
	if err != nil {
		return false
	}
	ds, ok := di.Sys().(*syscall.Stat_t)
	if !ok || !trustedUID(ds.Uid) {
		return false
	}
	return di.Mode().Perm()&0o022 == 0
}

func openDirAt(dir *os.File, name string) (*os.File, error) {
	return os.OpenFile(fdPath(dir, name), os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
}

func splitPath(p string) []string {
	var out []string
	for _, c := range strings.Split(p, "/") {
		if c != "" && c != "." {
			out = append(out, c)
		}
	}
	return out
}

// resolver walks a path, counting symlink hops across the whole walk.
type resolver struct{ hops int }

// openDir opens the directory at absolute path p.
func (r *resolver) openDir(p string) (*os.File, error) {
	cur, err := os.OpenFile("/", os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	comps := splitPath(p)
	for len(comps) > 0 {
		name := comps[0]
		comps = comps[1:]
		next, err := openDirAt(cur, name)
		if err == nil {
			cur.Close()
			cur = next
			continue
		}
		info, lerr := os.Lstat(fdPath(cur, name))
		if lerr != nil || info.Mode()&os.ModeSymlink == 0 {
			cur.Close()
			if lerr == nil && !info.IsDir() {
				return nil, fmt.Errorf("%s: not a directory", name)
			}
			return nil, fmt.Errorf("open %s: %w", name, err)
		}
		target, err := r.follow(cur, name, info)
		if err != nil {
			cur.Close()
			return nil, err
		}
		if strings.HasPrefix(target, "/") {
			cur.Close()
			if cur, err = os.OpenFile("/", os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0); err != nil {
				return nil, err
			}
		}
		comps = append(splitPath(target), comps...)
	}
	return cur, nil
}

// follow reads a symlink that may be followed.
func (r *resolver) follow(dir *os.File, name string, info os.FileInfo) (string, error) {
	if !linkTrusted(dir, info) {
		uid := -1
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			uid = int(st.Uid)
		}
		return "", fmt.Errorf("%w: %s (owner uid %d, or in a directory others can write)", errUntrustedLink, name, uid)
	}
	r.hops++
	if r.hops > maxSymlinkHops {
		return "", fmt.Errorf("too many levels of symbolic links at %s", name)
	}
	return os.Readlink(fdPath(dir, name))
}

// resolveEntry opens the directory holding absolute path p and returns it
// with the entry's name, after following trusted symlinks at the entry
// itself. The entry need not exist.
func resolveEntry(p string) (*os.File, string, error) {
	r := &resolver{}
	for {
		dirPath, name := splitLast(p)
		if name == "" || name == ".." {
			return nil, "", fmt.Errorf("%s names a directory", p)
		}
		dir, err := r.openDir(dirPath)
		if err != nil {
			return nil, "", err
		}
		info, err := os.Lstat(fdPath(dir, name))
		if err != nil || info.Mode()&os.ModeSymlink == 0 {
			return dir, name, nil
		}
		target, err := r.follow(dir, name, info)
		if err != nil {
			dir.Close()
			return nil, "", err
		}
		if !strings.HasPrefix(target, "/") {
			// Relative to the directory as reached, which may itself have been
			// a symlink: resolve against its real path.
			real, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", dir.Fd()))
			if err != nil {
				dir.Close()
				return nil, "", err
			}
			target = real + "/" + target
		}
		dir.Close()
		p = cleanJoin(target)
	}
}

// cleanJoin normalises an absolute path lexically. The directories in it
// were reached by resolution already except for ".." after a symlink, which
// openDir handles by opening ".." through the held descriptor.
func cleanJoin(p string) string {
	return "/" + strings.Join(splitPath(p), "/")
}

func splitLast(p string) (string, string) {
	comps := splitPath(p)
	if len(comps) == 0 {
		return "/", ""
	}
	return "/" + strings.Join(comps[:len(comps)-1], "/"), comps[len(comps)-1]
}
