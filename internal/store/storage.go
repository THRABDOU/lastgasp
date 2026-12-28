package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// FreeSpace measures the volume containing an existing directory.
func FreeSpace(dir string) (uint64, error) {
	return freeBytes(dir)
}

// StorageStatus distinguishes SQLite's live pages from the space occupied by
// its files. Deleted pages can be reused even if the file does not shrink.
type StorageStatus struct {
	UsedBytes      int64  `json:"used_bytes"`
	FileBytes      int64  `json:"file_bytes"`
	FreeBytes      uint64 `json:"free_bytes"`
	DiskBytes      int64  `json:"disk_bytes"`
	ReserveBytes   int64  `json:"reserve_bytes"`
	Paused         bool   `json:"paused"`
	Reason         string `json:"reason,omitempty"`
	DeletedSamples int64  `json:"deleted_samples"`
	DeletedEvents  int64  `json:"deleted_events"`
	DeletedRollups int64  `json:"deleted_rollups"`
	CleanupError   string `json:"cleanup_error,omitempty"`
}

// SetRetention is called once, before the recorder starts its workers.
func (s *Store) SetRetention(policy RetentionPolicy) {
	s.policy = &policy
	s.freeBytes = freeBytes
	s.storage.DiskBytes = policy.DiskBytes
	s.storage.ReserveBytes = policy.ReserveBytes
}

// Space measures the database and its sidecars without checkpointing the WAL.
func (s *Store) Space(ctx context.Context) (StorageStatus, error) {
	var result StorageStatus
	if err := s.db.QueryRowContext(ctx, `SELECT (page_count - freelist_count) * page_size
		FROM pragma_page_count, pragma_freelist_count, pragma_page_size`).Scan(&result.UsedBytes); err != nil {
		return result, err
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		info, err := os.Stat(s.path + suffix)
		if suffix != "" && errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return result, err
		}
		result.FileBytes += info.Size()
	}
	measure := s.freeBytes
	if measure == nil {
		measure = freeBytes
	}
	var err error
	result.FreeBytes, err = measure(filepath.Dir(s.path))
	return result, err
}

// CheckEvidenceSpace also checks the capture volume, which can be different
// from the database volume. The recorder keeps probing if a freeze is skipped.
func (s *Store) CheckEvidenceSpace(dir string, size int64) error {
	if s.policy == nil {
		return nil
	}
	return s.checkCaptureSpace(dir, size)
}

// A rolling capture has its own reserve even when history cleanup is disabled.
func (s *Store) CheckRollingSpace(dir string, size int64) error {
	return s.checkCaptureSpace(dir, size)
}

func (s *Store) checkCaptureSpace(dir string, size int64) error {
	measure := freeBytes
	reserve := uint64(256 << 20)
	if s.policy != nil {
		measure = s.freeBytes
		reserve = uint64(s.policy.ReserveBytes)
	}
	available, err := measure(dir)
	if err != nil {
		return err
	}
	if available < reserve || available-reserve < uint64(size) {
		return errors.New("capture: insufficient space above the filesystem reserve")
	}
	return nil
}

func (s *Store) checkSpace(ctx context.Context) error {
	space, err := s.Space(ctx)
	if err == nil {
		switch {
		case space.FreeBytes <= uint64(s.policy.ReserveBytes):
			err = errors.New("filesystem free space at or below reserve")
		case space.UsedBytes >= s.policy.DiskBytes:
			err = errors.New("database quota reached")
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.storage.UsedBytes = space.UsedBytes
	s.storage.FileBytes = space.FileBytes
	s.storage.FreeBytes = space.FreeBytes
	s.storage.Paused = err != nil
	s.storage.Reason = ""
	if err != nil {
		s.storage.Reason = err.Error()
		return fmt.Errorf("store: history writes paused: %w", err)
	}
	return nil
}

// Maintain runs one batch. A delete can itself grow the WAL, so it is
// deferred when the filesystem is at its reserve, even if the DB is full.
func (s *Store) Maintain(ctx context.Context, now time.Time) {
	if s.policy == nil {
		return
	}
	available, err := s.freeBytes(filepath.Dir(s.path))
	if err == nil && available <= uint64(s.policy.ReserveBytes) {
		err = errors.New("cleanup deferred at filesystem reserve")
	}
	var removed RetentionPreview
	if err == nil {
		removed, err = s.Cleanup(ctx, now, s.policy.RawAge, s.policy.RollupAge)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.storage.CleanupError = ""
	if err != nil {
		s.storage.CleanupError = err.Error()
		return
	}
	s.storage.DeletedSamples += removed.Samples
	s.storage.DeletedEvents += removed.Events
	s.storage.DeletedRollups += removed.Rollups
}
