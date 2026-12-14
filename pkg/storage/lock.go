package storage

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/paulchum/conduit/pkg/model"
)

// dirLock holds an advisory exclusive non-blocking flock(2) on <DataDir>/LOCK
// to prevent concurrent Store instances from corrupting the same data directory.
type dirLock struct {
	file *os.File
}

func acquireDirLock(dataDir string) (*dirLock, error) {
	lockPath := filepath.Join(dataDir, "LOCK")
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("opening lock file %s: %w", lockPath, err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, fmt.Errorf("%w: data directory %s is locked by another process", model.ErrAlreadyLocked, dataDir)
		}
		return nil, fmt.Errorf("acquiring flock on %s: %w", lockPath, err)
	}
	_ = f.Truncate(0)
	_, _ = f.Seek(0, 0)
	_, _ = fmt.Fprintf(f, "%d\n", os.Getpid())
	return &dirLock{file: f}, nil
}

func (l *dirLock) Release() error {
	if l == nil || l.file == nil {
		return nil
	}
	_ = syscall.Flock(int(l.file.Fd()), syscall.LOCK_UN)
	err := l.file.Close()
	l.file = nil
	return err
}
