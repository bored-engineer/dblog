// Command dblog-gcp runs the Google Cloud Run v2 HTTP service that receives
// Eventarc google.cloud.storage.object.v1.finalized CloudEvents for Cloud
// Logging GCS sink objects, demultiplexes them by project/region/instance,
// and streams Zstandard-compressed Parquet files to GCS.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"cloud.google.com/go/storage"
	"github.com/bored-engineer/dblog/ingest"
	"github.com/bored-engineer/dblog/cloud/gcp/gcs"
	"github.com/bored-engineer/dblog/cloud/gcp/cloudrun"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	storageClient, err := storage.NewClient(ctx)
	if err != nil {
		logger.Error("failed to create gcs client", "err", err)
		os.Exit(1)
	}
	defer storageClient.Close()

	partTmpl, err := ingest.ParsePartitionTemplate(os.Getenv("DBLOG_OUTPUT_PARTITION"))
	if err != nil {
		logger.Error("invalid DBLOG_OUTPUT_PARTITION", "err", err)
		os.Exit(2)
	}

	h := &cloudrun.Handler{
		Config: cloudrun.Config{
			OutputBucket: os.Getenv("DBLOG_OUTPUT_BUCKET"),
			OutputPrefix: os.Getenv("DBLOG_OUTPUT_PREFIX"),
			Partition:    partTmpl,
			Org:          os.Getenv("DBLOG_ORG_NAME"),
			SkipInvalid:  envBool("DBLOG_SKIP_INVALID", true),
			KeepRaw:      envBool("DBLOG_KEEP_RAW", false),
			DeleteSource: envBool("DBLOG_DELETE_SOURCE", false),
		},
		Store:  gcs.NewStore(storageClient),
		Logger: logger,
	}

	port := strings.TrimSpace(os.Getenv("PORT"))
	if port == "" {
		port = "8080"
	}

	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           h.Routes(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("starting dblog-gcp cloud run server",
			"addr", srv.Addr,
			"output_bucket", h.Config.OutputBucket,
			"output_prefix", h.Config.OutputPrefix,
			"delete_source", h.Config.DeleteSource,
		)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		if err != nil {
			logger.Error("http server failed", "err", err)
			os.Exit(1)
		}
	case <-ctx.Done():
		logger.Info("shutting down dblog-gcp server")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			logger.Error("graceful shutdown error", "err", err)
			os.Exit(1)
		}
	}
}

func envBool(k string, def bool) bool {
	v := strings.TrimSpace(os.Getenv(k))
	if v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return def
	}
	return b
}
