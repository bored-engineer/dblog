package ingest

import (
	"fmt"
	"sort"
	"time"
)

// RotationConfig controls heuristics for deciding when an observed log file
// has finished rotating and is ready for ingestion.
type RotationConfig struct {
	// QuietPeriod is how long a timestamped stream's latest file must remain
	// unchanged (same Size and LastWritten) before being treated as rotated
	// anyway (e.g. on an idle database where no new file has been created yet).
	// Zero disables the quiet-period fallback.
	QuietPeriod time.Duration
}

// DefaultRotationConfig returns sensible defaults for RDS log polling.
func DefaultRotationConfig() RotationConfig {
	return RotationConfig{
		QuietPeriod: 65 * time.Minute,
	}
}

// PlanResult holds the state updates computed by PlanPoll for a single instance.
type PlanResult struct {
	// Tracking contains active files whose metadata should be upserted as TRACKING.
	Tracking []TrackedFile
	// Pending contains newly rotated files that should be marked PENDING to
	// trigger ingestion.
	Pending []TrackedFile
}

// PlanPoll compares the current log file listing from an instance against its
// previously tracked files and returns which records should be upserted as
// TRACKING and which rotated files should transition to PENDING.
//
// PlanPoll is pure and deterministic so it can be reused identically across
// AWS Lambda, GCP/Azure functions, and long-running Kubernetes workers.
func PlanPoll(inst Instance, current []LogFile, tracked []TrackedFile, now time.Time, cfg RotationConfig) PlanResult {
	trackedBySK := make(map[string]TrackedFile, len(tracked))
	// For rolling files (e.g. log/ERROR.1 shifting to log/ERROR.2), also index
	// by (streamKey, size, lastWritten) so a slot shift does not re-ingest the
	// exact same log contents.
	type rollingFingerprint struct {
		streamKey   string
		size        int64
		lastWritten int64
	}
	seenRolling := make(map[rollingFingerprint]bool)

	for _, t := range tracked {
		trackedBySK[t.SortKey] = t
		if t.Rotation == RotationRolling && t.Status != StatusTracking {
			cls := ClassifyFile(inst.EngineFamily, t.LogFileName)
			seenRolling[rollingFingerprint{
				streamKey:   cls.StreamKey,
				size:        t.Size,
				lastWritten: t.LastWritten,
			}] = true
		}
	}

	type classifiedFile struct {
		file LogFile
		cls  Classification
	}

	// Group supported, non-empty files by StreamKey to identify the active
	// (newest) file in timestamped streams.
	byStream := make(map[string][]classifiedFile)
	var supported []classifiedFile

	for _, f := range current {
		if f.Size <= 0 {
			continue
		}
		cls := ClassifyFile(inst.EngineFamily, f.Path)
		if !cls.Supported || cls.RotationStyle == RotationActiveOnly {
			continue
		}
		cf := classifiedFile{file: f, cls: cls}
		supported = append(supported, cf)
		if !cls.AlreadyRotated {
			byStream[cls.StreamKey] = append(byStream[cls.StreamKey], cf)
		}
	}

	// For each timestamped stream where the newest file is still active, find
	// the newest filename (lexicographically, which matches YYYY-MM-DD-HH[MM]
	// and Aurora audit <ts>.<seq>, breaking ties by LastWritten).
	newestInStream := make(map[string]string, len(byStream))
	for sk, files := range byStream {
		sort.Slice(files, func(i, j int) bool {
			if files[i].file.Path != files[j].file.Path {
				return files[i].file.Path < files[j].file.Path
			}
			return files[i].file.LastWritten < files[j].file.LastWritten
		})
		newestInStream[sk] = files[len(files)-1].file.Path
	}

	instKey := InstanceKey(inst)
	var res PlanResult

	for _, cf := range supported {
		sk := SortKey(cf.file, cf.cls)
		prev, hasPrev := trackedBySK[sk]

		// Already queued, ingested, skipped, or expired — nothing to do.
		if hasPrev && prev.Status != StatusTracking {
			continue
		}

		// Deduplicate rolling files that shifted slots (e.g. ERROR.1 -> ERROR.2).
		if cf.cls.RotationStyle == RotationRolling {
			fp := rollingFingerprint{
				streamKey:   cf.cls.StreamKey,
				size:        cf.file.Size,
				lastWritten: cf.file.LastWritten,
			}
			if seenRolling[fp] {
				continue
			}
			seenRolling[fp] = true
		}

		rotated := false
		switch {
		case cf.cls.AlreadyRotated:
			rotated = true
		case newestInStream[cf.cls.StreamKey] != cf.file.Path:
			// A newer file exists in the same stream; this one has rotated.
			rotated = true
		case cfg.QuietPeriod > 0 && hasPrev && prev.Size == cf.file.Size && prev.LastWritten == cf.file.LastWritten:
			// Idle DB fallback: unchanged for longer than QuietPeriod.
			if now.Sub(prev.UpdatedAt) >= cfg.QuietPeriod {
				rotated = true
			}
		}

		firstSeen := now
		if hasPrev && !prev.FirstSeenAt.IsZero() {
			firstSeen = prev.FirstSeenAt
		}

		rec := TrackedFile{
			InstanceKey:  instKey,
			SortKey:      sk,
			Account:      inst.Account,
			Region:       inst.Region,
			InstanceID:   inst.ID,
			InstanceARN:  inst.ARN,
			Engine:       inst.Engine,
			EngineFamily: inst.EngineFamily,
			LogFileName:  cf.file.Path,
			Format:       cf.cls.Format,
			Rotation:     cf.cls.RotationStyle,
			Size:         cf.file.Size,
			LastWritten:  cf.file.LastWritten,
			FirstSeenAt:  firstSeen,
			UpdatedAt:    now,
		}

		if rotated {
			rec.Status = StatusPending
			res.Pending = append(res.Pending, rec)
		} else {
			rec.Status = StatusTracking
			// Only update UpdatedAt if Size or LastWritten actually changed so
			// QuietPeriod measures true inactivity.
			if hasPrev && prev.Size == cf.file.Size && prev.LastWritten == cf.file.LastWritten {
				rec.UpdatedAt = prev.UpdatedAt
			}
			res.Tracking = append(res.Tracking, rec)
		}
	}

	return res
}

// InstanceKey returns the canonical partition key for an instance:
// "<account>#<region>#<instanceID>".
func InstanceKey(inst Instance) string {
	return fmt.Sprintf("%s#%s#%s", inst.Account, inst.Region, inst.ID)
}

// SortKey returns the canonical sort key for a log file within an instance.
// Rolling files include LastWritten so reused names (e.g. log/ERROR.1) get a
// distinct state record on each rotation.
func SortKey(file LogFile, cls Classification) string {
	if cls.RotationStyle == RotationRolling {
		return fmt.Sprintf("%s#%d", file.Path, file.LastWritten)
	}
	return file.Path
}
