package statefile

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

type Lease struct {
	mu   sync.Mutex
	dir  string
	file *os.File
}

func Acquire(dir string) (*Lease, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	file, err := Lock(abs)
	if err != nil {
		return nil, err
	}
	return &Lease{dir: abs, file: file}, nil
}

func (lease *Lease) With(dir string, operation func() error) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	lease.mu.Lock()
	defer lease.mu.Unlock()
	if lease.file == nil || lease.dir != abs {
		return fmt.Errorf("state directory lease is not held")
	}
	return operation()
}

func (lease *Lease) Close() error {
	lease.mu.Lock()
	defer lease.mu.Unlock()
	if lease.file == nil {
		return os.ErrClosed
	}
	err := lease.file.Close()
	lease.file = nil
	return err
}

func Lock(dir string) (*os.File, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(filepath.Join(dir, ".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		file.Close()
		return nil, fmt.Errorf("lock state directory %s (is YingShield already running?): %w", dir, err)
	}
	return file, nil
}

func Replace(path string, write func(io.Writer) error) error {
	dir := filepath.Dir(path)
	file, err := os.CreateTemp(dir, ".state-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	err = write(file)
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return err
	}
	return SyncDir(dir)
}

func SyncDir(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
