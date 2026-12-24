// Command dblog-azure runs the Azure Container Apps Job that sweeps completed
// Azure Monitor PT1H.json diagnostic blobs from a Storage Account and streams
// Zstandard-compressed Parquet files to an output Blob container.
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob"
	"github.com/bored-engineer/dblog/ingest"
	"github.com/bored-engineer/dblog/cloud/azure/blob"
	"github.com/bored-engineer/dblog/cloud/azure/sweeper"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	sourceURL := strings.TrimSpace(os.Getenv("DBLOG_SOURCE_ACCOUNT_URL"))
	if sourceURL == "" {
		logger.Error("DBLOG_SOURCE_ACCOUNT_URL is required (e.g. https://<account>.blob.core.windows.net)")
		os.Exit(2)
	}
	outputURL := strings.TrimSpace(os.Getenv("DBLOG_OUTPUT_ACCOUNT_URL"))
	if outputURL == "" {
		outputURL = sourceURL
	}
	outputContainer := envOrDefault("DBLOG_OUTPUT_CONTAINER", "dblog-parquet")

	cred, err := azidentity.NewDefaultAzureCredential(nil)
	if err != nil {
		logger.Error("failed to initialize azure credential", "err", err)
		os.Exit(1)
	}

	srcClient, err := azblob.NewClient(sourceURL, cred, nil)
	if err != nil {
		logger.Error("failed to create source azblob client", "url", sourceURL, "err", err)
		os.Exit(1)
	}

	outClient := srcClient
	if outputURL != sourceURL {
		outClient, err = azblob.NewClient(outputURL, cred, nil)
		if err != nil {
			logger.Error("failed to create output azblob client", "url", outputURL, "err", err)
			os.Exit(1)
		}
	}

	partTmpl, err := ingest.ParsePartitionTemplate(os.Getenv("DBLOG_OUTPUT_PARTITION"))
	if err != nil {
		logger.Error("invalid DBLOG_OUTPUT_PARTITION", "err", err)
		os.Exit(2)
	}

	sw := &sweeper.Sweeper{
		Config: sweeper.Config{
			OutputContainer: outputContainer,
			OutputPrefix:    os.Getenv("DBLOG_OUTPUT_PREFIX"),
			Partition:       partTmpl,
			Org:             os.Getenv("DBLOG_ORG_NAME"),
			Containers:      splitCSV(os.Getenv("DBLOG_SOURCE_CONTAINERS")),
			GracePeriod:     time.Duration(envInt("DBLOG_GRACE_PERIOD_MINUTES", 10)) * time.Minute,
			Lookback:        time.Duration(envInt("DBLOG_LOOKBACK_HOURS", 0)) * time.Hour,
			Concurrency:     envInt("DBLOG_CONCURRENCY", 4),
			SkipInvalid:     envBool("DBLOG_SKIP_INVALID", true),
			KeepRaw:         envBool("DBLOG_KEEP_RAW", false),
			DeleteSource:    envBool("DBLOG_DELETE_SOURCE", false),
		},
		Store:  blob.NewAzureStore(srcClient, outClient),
		Logger: logger,
	}

	if _, err := sw.Run(ctx); err != nil {
		logger.Error("azure monitor sweep failed", "err", err)
		os.Exit(1)
	}
}

func envOrDefault(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func envInt(k string, def int) int {
	v := strings.TrimSpace(os.Getenv(k))
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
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

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
