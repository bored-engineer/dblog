// Package handler implements the Cloud Run v2 HTTP handler receiving Eventarc
// CloudEvents for Cloud Storage object finalization.
package cloudrun

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/bored-engineer/dblog/ingest"
	"github.com/bored-engineer/dblog/cloud/gcp/gcs"
)

const (
	eventTypeObjectFinalized = "google.cloud.storage.object.v1.finalized"
	maxEventBodyBytes        = 1 << 20 // 1 MiB
)

// StorageObjectData is the CloudEvent data payload for
// google.cloud.storage.object.v1.finalized delivered by Eventarc.
type StorageObjectData struct {
	Bucket      string `json:"bucket"`
	Name        string `json:"name"`
	ContentType string `json:"contentType"`
	Size        string `json:"size"`
	Generation  string `json:"generation"`
}

// Config configures the Cloud Run v2 Eventarc cloudrun.
type Config struct {
	// OutputBucket is the destination GCS bucket for Parquet files.
	// If empty, defaults to the source event's bucket.
	OutputBucket string
	// OutputPrefix is an optional prefix prepended before the rendered partition key.
	OutputPrefix string
	// Partition controls destination partitioning (preset or custom template).
	Partition ingest.PartitionTemplate
	// Org is an optional organization/tenant label used when Partition contains {org}.
	Org string
	// SkipInvalid skips malformed log entries instead of failing the object.
	SkipInvalid bool
	// KeepRaw retains the raw log text column where supported.
	KeepRaw bool
	// DeleteSource deletes the raw JSON sink object from the source bucket
	// after all Parquet outputs have been durably written.
	DeleteSource bool
}

// Handler serves Eventarc CloudEvents over HTTP for Cloud Run v2.
type Handler struct {
	Config Config
	Store  gcs.ObjectStore
	Logger *slog.Logger
}

// Routes returns an http.Handler with /healthz and / (Eventarc CloudEvent receiver).
func (h *Handler) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok\n")
	})
	mux.HandleFunc("POST /", h.ServeCloudEvent)
	return mux
}

// ServeCloudEvent handles both binary-mode and structured-mode CloudEvents 1.0
// requests sent by Eventarc.
func (h *Handler) ServeCloudEvent(w http.ResponseWriter, r *http.Request) {
	logger := h.logger()
	body, err := io.ReadAll(io.LimitReader(r.Body, maxEventBodyBytes))
	if err != nil {
		logger.Error("read request body", "err", err)
		http.Error(w, "failed to read request body", http.StatusBadRequest)
		return
	}

	evType, evID, obj, err := parseCloudEvent(r.Header, body)
	if err != nil {
		logger.Warn("malformed cloudevent", "err", err)
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	if evType != eventTypeObjectFinalized {
		logger.Info("ignoring unrelated cloudevent", "ce_type", evType, "ce_id", evID)
		w.WriteHeader(http.StatusNoContent)
		return
	}

	res, skippedReason, err := h.ProcessObject(r.Context(), obj)
	if err != nil {
		logger.Error("process gcs object failed",
			"ce_id", evID,
			"bucket", obj.Bucket,
			"object", obj.Name,
			"err", err,
		)
		// 500 signals Eventarc / Pub/Sub to retry with exponential backoff.
		http.Error(w, "processing failed", http.StatusInternalServerError)
		return
	}

	if skippedReason != "" {
		logger.Info("skipped gcs object",
			"ce_id", evID,
			"bucket", obj.Bucket,
			"object", obj.Name,
			"reason", skippedReason,
		)
		w.WriteHeader(http.StatusNoContent)
		return
	}

	logger.Info("ingested gcs cloud logging object",
		"ce_id", evID,
		"source_bucket", obj.Bucket,
		"source_object", obj.Name,
		"output_bucket", h.outputBucket(obj.Bucket),
		"partitions", len(res.Outputs),
		"skipped_entries", res.Skipped,
	)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(res)
}

// ProcessObject downloads, demultiplexes, and converts a single GCS Cloud
// Logging sink object into Parquet files partitioned by
// [prefix/]<project>/<region>/<instance>/<object>.parquet.
func (h *Handler) ProcessObject(ctx context.Context, obj StorageObjectData) (ingest.CloudLoggingResult, string, error) {
	if obj.Bucket == "" || obj.Name == "" {
		return ingest.CloudLoggingResult{}, "missing bucket or object name", nil
	}
	if size, err := strconv.ParseInt(obj.Size, 10, 64); err == nil && size == 0 {
		return ingest.CloudLoggingResult{}, "empty object", nil
	}

	kind := ingest.ClassifyCloudLoggingPath(obj.Name)
	if !kind.Supported {
		return ingest.CloudLoggingResult{}, "unsupported log path", nil
	}

	rc, err := h.Store.Open(ctx, obj.Bucket, obj.Name)
	if err != nil {
		if errors.Is(err, ingest.ErrLogNotFound) {
			return ingest.CloudLoggingResult{}, "object not found", nil
		}
		return ingest.CloudLoggingResult{}, "", err
	}
	defer rc.Close()

	dstBucket := h.outputBucket(obj.Bucket)
	writeCtx, cancelWrites := context.WithCancel(ctx)
	defer cancelWrites()

	res, err := ingest.ConvertCloudLogging(writeCtx, rc, ingest.CloudLoggingOptions{
		ObjectPath:   obj.Name,
		OutputPrefix: h.Config.OutputPrefix,
		Partition:    h.Config.Partition,
		Org:          h.Config.Org,
		Kind:         kind,
		SkipInvalid:  h.Config.SkipInvalid,
		KeepRaw:      h.Config.KeepRaw,
	}, func(pCtx context.Context, key string) (io.WriteCloser, error) {
		return h.Store.OpenWriter(pCtx, dstBucket, key)
	})
	if err != nil {
		// Cancel writeCtx so any open GCS resumable writers abort without committing.
		cancelWrites()
		return ingest.CloudLoggingResult{}, "", fmt.Errorf("convert gs://%s/%s: %w", obj.Bucket, obj.Name, err)
	}

	if h.Config.DeleteSource {
		if err := h.Store.Delete(ctx, obj.Bucket, obj.Name); err != nil {
			return res, "", err
		}
	}

	return res, "", nil
}

func (h *Handler) outputBucket(sourceBucket string) string {
	if b := strings.TrimSpace(h.Config.OutputBucket); b != "" {
		return b
	}
	return sourceBucket
}

func (h *Handler) logger() *slog.Logger {
	if h.Logger != nil {
		return h.Logger
	}
	return slog.Default()
}

func parseCloudEvent(headers http.Header, body []byte) (evType, evID string, obj StorageObjectData, err error) {
	ct := strings.ToLower(headers.Get("Content-Type"))
	if strings.HasPrefix(ct, "application/cloudevents+json") {
		var envelope struct {
			Type string            `json:"type"`
			ID   string            `json:"id"`
			Data StorageObjectData `json:"data"`
		}
		if err := json.Unmarshal(body, &envelope); err != nil {
			return "", "", StorageObjectData{}, fmt.Errorf("decode structured cloudevent: %w", err)
		}
		if envelope.Type == "" {
			return "", "", StorageObjectData{}, errors.New("missing cloudevent type")
		}
		return envelope.Type, envelope.ID, envelope.Data, nil
	}

	// Binary content mode (default for Eventarc -> Cloud Run v2).
	evType = headers.Get("Ce-Type")
	evID = headers.Get("Ce-Id")
	if evType == "" {
		return "", "", StorageObjectData{}, errors.New("missing Ce-Type header")
	}
	if err := json.Unmarshal(body, &obj); err != nil {
		return "", "", StorageObjectData{}, fmt.Errorf("decode storage object data: %w", err)
	}
	return evType, evID, obj, nil
}
