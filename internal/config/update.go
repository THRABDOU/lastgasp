package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Update validates the exact bytes to install and preserves the previous
// working file. A failed write or rename leaves the original in place.
func Update(path string, data []byte) error {
	return update(path, data, nil)
}

func update(path string, data []byte, expected []byte) error {
	if len(bytes.TrimSpace(data)) == 0 {
		return errors.New("config: refusing to install an empty file")
	}
	if len(data) > maxSize {
		return errors.New("config: file exceeds 1 MiB")
	}
	s, err := Parse(data)
	if err != nil {
		return err
	}
	if _, err := s.DaemonOptions(); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("config: acquire update lock: %w", err)
	}
	defer os.Remove(lock.Name())
	if err := lock.Close(); err != nil {
		return err
	}

	mode := os.FileMode(0600)
	if filepath.Clean(path) == DefaultPath() {
		// The installed service runs as a DynamicUser.
		mode = 0644
	}
	old, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) && len(expected) > 0 {
		return errors.New("config: settings changed during review")
	}
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return err
	case !old.Mode().IsRegular():
		return errors.New("config: destination must be a regular file")
	default:
		mode = old.Mode().Perm()
		previous, err := readExisting(path)
		if err != nil {
			return err
		}
		if expected != nil && !bytes.Equal(expected, previous) {
			return errors.New("config: settings changed during review")
		}
		if bytes.Equal(previous, data) {
			return nil
		}
		backup := path + ".bak"
		if _, err := readExisting(backup); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("config: existing backup: %w", err)
		}
		if err := replace(backup, previous, 0600); err != nil {
			return fmt.Errorf("config: save backup: %w", err)
		}
	}
	if err := replace(path, data, mode); err != nil {
		return fmt.Errorf("config: replace: %w", err)
	}
	return nil
}

// A destination or backup that already exists must be a working config.
// A mistyped path must not overwrite an export, database or other file.
func readExisting(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("destination must be a regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := Read(file)
	if err != nil {
		return nil, err
	}
	s, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("config: existing file is invalid: %w", err)
	}
	if _, err := s.DaemonOptions(); err != nil {
		return nil, fmt.Errorf("config: existing file is invalid: %w", err)
	}
	return data, nil
}

func replace(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".lastgasp-config-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
