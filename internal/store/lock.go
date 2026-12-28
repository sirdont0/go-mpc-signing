package store

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// LockParticipantDir prevents two cooperating CLI participants from loading or
// modifying the same private state. Keep the returned file open for the entire
// process lifetime; never unlink the lock file. Not a defense against root or
// an administrator copying/rolling back the complete data directory.
func LockParticipantDir(dir string) (*os.File, error) {
	if dir == "" {
		return nil, fmt.Errorf("private data directory is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("participant data-dir must be a real directory with permissions 0700 or stricter")
	}
	path := filepath.Join(dir, ".participant.lock")
	fd, err := unix.Open(path, unix.O_CREAT|unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open participant lock: %w", err)
	}
	f := os.NewFile(uintptr(fd), path)
	keep := false
	defer func() {
		if !keep {
			_ = f.Close()
		}
	}()
	info, err = f.Stat()
	if err != nil {
		return nil, err
	}
	mode := info.Mode()
	if !mode.IsRegular() || mode.Perm()&^0o600 != 0 || mode&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return nil, fmt.Errorf("participant lock must be a private regular file")
	}
	if err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return nil, fmt.Errorf("participant data directory is already locked or lock failed: %w", err)
	}
	keep = true
	return f, nil
}
