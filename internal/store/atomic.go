package store

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	return writeAtomicMode(path, data, mode, false)
}

func writeAtomicMode(path string, data []byte, mode os.FileMode, exclusive bool) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create storage directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".mpc-write-*")
	if err != nil {
		return fmt.Errorf("create temporary storage file: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err = tmp.Chmod(mode); err == nil {
		_, err = tmp.Write(data)
	}
	if err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if err != nil {
		return fmt.Errorf("write temporary storage file: %w", err)
	}
	if closeErr != nil {
		return fmt.Errorf("close temporary storage file: %w", closeErr)
	}
	if exclusive {
		// A hard link publishes a fully written file atomically and never
		// replaces an existing pathname, including a concurrent writer's file.
		err = os.Link(tmpName, path)
	} else {
		err = os.Rename(tmpName, path)
	}
	if err != nil {
		return fmt.Errorf("publish storage file: %w", err)
	}
	if exclusive {
		if err = os.Remove(tmpName); err != nil {
			return fmt.Errorf("unlink temporary storage file: %w", err)
		}
	}
	// A successful rename/link does not imply the directory entry is durable.
	// Return errors even after publication; callers must fail closed on ambiguity.
	// #nosec G304 -- storage directory is local participant configuration, not a network request path.
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open storage directory for sync: %w", err)
	}
	syncErr := d.Sync()
	closeErr = d.Close()
	if syncErr != nil {
		return fmt.Errorf("sync storage directory: %w", syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close storage directory: %w", closeErr)
	}

	return nil
}

func writeJSONAtomic(path string, value any, mode os.FileMode) error {
	b, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(path, b, mode)
}

// WriteJSONAtomic writes a JSON value using the same fsync + atomic rename
// discipline as the participant keystore and replay journal.
func WriteJSONAtomic(path string, value any, mode os.FileMode) error {
	return writeJSONAtomic(path, value, mode)
}

// ReadPrivateFile rejects symlinks, non-regular files and permissions broader
// than 0600 before returning the file contents.
func ReadPrivateFile(path string) ([]byte, error) { return readPrivateFile(path) }

func readPrivateFile(path string) ([]byte, error) {
	// Open and validate the same inode, rather than Lstat followed by
	// ReadFile (which could follow a substituted final-component symlink).
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open private file", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	mode := info.Mode()
	if !mode.IsRegular() || mode.Perm()&^0o600 != 0 || mode&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return nil, fmt.Errorf("%s must be a regular file with permissions no broader than 0600", path)
	}
	return io.ReadAll(f)
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
