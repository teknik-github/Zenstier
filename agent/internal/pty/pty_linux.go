// Package pty runs interactive shells on a pseudo-terminal for the
// dashboard's terminal.
package pty

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

func ioctl(fd, req, arg uintptr) error {
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, req, arg); errno != 0 {
		return errno
	}
	return nil
}

// openPTY returns the master side and the slave's path, the same steps as
// posix_openpt + grantpt + unlockpt + ptsname.
func openPTY() (*os.File, string, error) {
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, "", err
	}
	// Not Fd(): that would switch the master to blocking mode, and a Read
	// blocked in the kernel is not woken by Close.
	rc, err := master.SyscallConn()
	if err != nil {
		master.Close()
		return nil, "", err
	}
	var unlock int32
	var n uint32
	var ioErr error
	if err := rc.Control(func(fd uintptr) {
		if ioErr = ioctl(fd, syscall.TIOCSPTLCK, uintptr(unsafe.Pointer(&unlock))); ioErr != nil {
			ioErr = fmt.Errorf("unlockpt: %w", ioErr)
			return
		}
		if ioErr = ioctl(fd, syscall.TIOCGPTN, uintptr(unsafe.Pointer(&n))); ioErr != nil {
			ioErr = fmt.Errorf("ptsname: %w", ioErr)
		}
	}); err != nil {
		ioErr = err
	}
	if ioErr != nil {
		master.Close()
		return nil, "", ioErr
	}
	return master, fmt.Sprintf("/dev/pts/%d", n), nil
}

type winsize struct {
	Rows, Cols, X, Y uint16
}

// setSize applies a window size, clamped to MaxCols x MaxRows. It goes
// through SyscallConn rather than Fd(): the session's exit path may close the
// master concurrently, and a raw fd number read before that Close could by
// then name some other file. Control holds the descriptor open meanwhile.
func setSize(f *os.File, cols, rows uint16) error {
	if cols == 0 || rows == 0 {
		return nil
	}
	cols, rows = clampSize(cols, rows)
	ws := winsize{Rows: rows, Cols: cols}
	rc, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var ioErr error
	if err := rc.Control(func(fd uintptr) {
		ioErr = ioctl(fd, syscall.TIOCSWINSZ, uintptr(unsafe.Pointer(&ws)))
	}); err != nil {
		return err
	}
	return ioErr
}
