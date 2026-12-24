// Package checkpoint provides a thread-safe, TTL-pruned in-memory + atomic
// JSON file state store implementing ingest.StateStore for RDS rotation
// tracking as well as processed-object deduplication for GCS/Azure sources.
package checkpoint

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/bored-engineer/dblog/ingest"
)

type persistedState struct {
	// RDS tracks files per instanceKey -> sortKey -> TrackedFile.
	RDS map[string]map[string]ingest.TrackedFile `json:"rds"`
	// ProcessedObjects tracks processed object keys (e.g. GCS/Azure) -> expiry Unix seconds.
	ProcessedObjects map[string]int64 `json:"processed_objects"`
	// StreamCursors stores opaque stream checkpoints (Kinesis shard sequence
	// numbers, Event Hubs partition sequence numbers).
	StreamCursors map[string]string `json:"stream_cursors,omitempty"`
}

// Store persists daemon state in memory and optionally flushes it atomically
// to a JSON file on disk (e.g. mounted on a Kubernetes PVC).
type Store struct {
	path string
	ttl  time.Duration
	now  func() time.Time

	mu    sync.RWMutex
	state persistedState
}

// Open loads existing state from path (if non-empty and present) or creates a
// fresh Store.
func Open(path string, ttl time.Duration) (*Store, error) {
	if ttl <= 0 {
		ttl = 30 * 24 * time.Hour
	}
	s := &Store{
		path: path,
		ttl:  ttl,
		now:  time.Now,
		state: persistedState{
			RDS:              make(map[string]map[string]ingest.TrackedFile),
			ProcessedObjects: make(map[string]int64),
			StreamCursors:    make(map[string]string),
		},
	}
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("read checkpoint %s: %w", path, err)
		}
		if len(b) > 0 {
			if err := json.Unmarshal(b, &s.state); err != nil {
				return nil, fmt.Errorf("parse checkpoint %s: %w", path, err)
			}
			if s.state.RDS == nil {
				s.state.RDS = make(map[string]map[string]ingest.TrackedFile)
			}
			if s.state.ProcessedObjects == nil {
				s.state.ProcessedObjects = make(map[string]int64)
			}
			if s.state.StreamCursors == nil {
				s.state.StreamCursors = make(map[string]string)
			}
		}
	}
	return s, nil
}

// ListTracked implements ingest.StateStore.
func (s *Store) ListTracked(_ context.Context, inst ingest.Instance) ([]ingest.TrackedFile, error) {
	pk := ingest.InstanceKey(inst)
	nowEpoch := s.now().UTC().Unix()

	s.mu.RLock()
	defer s.mu.RUnlock()

	m := s.state.RDS[pk]
	out := make([]ingest.TrackedFile, 0, len(m))
	for _, rec := range m {
		if rec.TTL > 0 && rec.TTL < nowEpoch {
			continue
		}
		out = append(out, rec)
	}
	return out, nil
}

// UpsertTracking implements ingest.StateStore.
func (s *Store) UpsertTracking(_ context.Context, rec ingest.TrackedFile) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	m := s.ensureRDS(rec.InstanceKey)
	if prev, ok := m[rec.SortKey]; ok && prev.Status != ingest.StatusTracking {
		return nil
	}
	rec.Status = ingest.StatusTracking
	rec.TTL = s.now().UTC().Add(s.ttl).Unix()
	m[rec.SortKey] = rec
	return nil
}

// MarkPending implements ingest.StateStore.
func (s *Store) MarkPending(_ context.Context, rec ingest.TrackedFile) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	m := s.ensureRDS(rec.InstanceKey)
	if prev, ok := m[rec.SortKey]; ok && prev.Status != ingest.StatusTracking {
		return false, nil
	}
	rec.Status = ingest.StatusPending
	rec.TTL = s.now().UTC().Add(s.ttl).Unix()
	m[rec.SortKey] = rec
	return true, nil
}

// MarkCompleted implements ingest.StateStore.
func (s *Store) MarkCompleted(_ context.Context, rec ingest.TrackedFile) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	m := s.ensureRDS(rec.InstanceKey)
	rec.UpdatedAt = s.now().UTC()
	rec.TTL = s.now().UTC().Add(s.ttl).Unix()
	m[rec.SortKey] = rec
	return nil
}

// IsProcessed reports whether an arbitrary object key (such as a GCS object +
// generation) has already been processed and has not expired.
func (s *Store) IsProcessed(key string) bool {
	nowEpoch := s.now().UTC().Unix()
	s.mu.RLock()
	exp, ok := s.state.ProcessedObjects[key]
	s.mu.RUnlock()
	return ok && exp >= nowEpoch
}

// MarkProcessed records an object key as processed with TTL expiration.
func (s *Store) MarkProcessed(key string) {
	exp := s.now().UTC().Add(s.ttl).Unix()
	s.mu.Lock()
	s.state.ProcessedObjects[key] = exp
	s.mu.Unlock()
}

// GetCursor returns the last persisted stream cursor for key (or "").
func (s *Store) GetCursor(key string) string {
	s.mu.RLock()
	v := s.state.StreamCursors[key]
	s.mu.RUnlock()
	return v
}

// SetCursor updates the persisted stream cursor for key.
func (s *Store) SetCursor(key, value string) {
	s.mu.Lock()
	if s.state.StreamCursors == nil {
		s.state.StreamCursors = make(map[string]string)
	}
	s.state.StreamCursors[key] = value
	s.mu.Unlock()
}

// Flush prunes expired records and atomically writes the checkpoint file to
// disk if a path was configured.
func (s *Store) Flush() error {
	s.mu.Lock()
	nowEpoch := s.now().UTC().Unix()
	for pk, m := range s.state.RDS {
		for sk, rec := range m {
			if rec.TTL > 0 && rec.TTL < nowEpoch {
				delete(m, sk)
			}
		}
		if len(m) == 0 {
			delete(s.state.RDS, pk)
		}
	}
	for k, exp := range s.state.ProcessedObjects {
		if exp < nowEpoch {
			delete(s.state.ProcessedObjects, k)
		}
	}
	if s.path == "" {
		s.mu.Unlock()
		return nil
	}
	data, err := json.MarshalIndent(s.state, "", "  ")
	s.mu.Unlock()
	if err != nil {
		return fmt.Errorf("marshal checkpoint: %w", err)
	}

	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("mkdir checkpoint dir %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".dblog-state-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp checkpoint: %w", err)
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("rename checkpoint: %w", err)
	}
	return nil
}

func (s *Store) ensureRDS(pk string) map[string]ingest.TrackedFile {
	m, ok := s.state.RDS[pk]
	if !ok {
		m = make(map[string]ingest.TrackedFile)
		s.state.RDS[pk] = m
	}
	return m
}
