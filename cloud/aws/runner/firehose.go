package runner

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/bored-engineer/dblog/cloud/sink"
	"github.com/bored-engineer/dblog/cloud/stream"
)

// FirehoseHTTPConfig configures an AWS Kinesis Data Firehose HTTP Endpoint
// destination receiving batched CloudWatch Logs subscription records.
type FirehoseHTTPConfig struct {
	Name        string
	Path        string
	AccessKey   string
	Region      string
	EngineHint  string
	Accumulator stream.AccumulatorConfig
}

// FirehoseHTTPRunner implements stream.Runner and stream.HTTPRegistrar.
type FirehoseHTTPRunner struct {
	cfg     FirehoseHTTPConfig
	dst     sink.Sink
	logger  *slog.Logger
	onFlush func(stream.FlushEvent)
}

// NewFirehoseHTTPRunner creates a Firehose HTTP Endpoint streaming source.
func NewFirehoseHTTPRunner(
	cfg FirehoseHTTPConfig,
	dst sink.Sink,
	logger *slog.Logger,
	onFlush func(stream.FlushEvent),
) *FirehoseHTTPRunner {
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.Path == "" {
		cfg.Path = "/firehose/" + cfg.Name
	}
	if !strings.HasPrefix(cfg.Path, "/") {
		cfg.Path = "/" + cfg.Path
	}
	return &FirehoseHTTPRunner{
		cfg:     cfg,
		dst:     dst,
		logger:  logger.With("source", cfg.Name, "type", "aws-firehose-http"),
		onFlush: onFlush,
	}
}

func (h *FirehoseHTTPRunner) Name() string { return h.cfg.Name }
func (h *FirehoseHTTPRunner) Type() string { return "aws-firehose-http" }
func (h *FirehoseHTTPRunner) Close() error { return nil }

func (h *FirehoseHTTPRunner) Run(ctx context.Context) error {
	h.logger.Info("firehose http endpoint ready", "path", h.cfg.Path)
	<-ctx.Done()
	return nil
}

func (h *FirehoseHTTPRunner) RegisterHTTP(mux *http.ServeMux) {
	mux.HandleFunc("POST "+h.cfg.Path, h.ServeHTTP)
}

type firehoseRequest struct {
	RequestID string `json:"requestId"`
	Timestamp int64  `json:"timestamp"`
	Records   []struct {
		Data string `json:"data"`
	} `json:"records"`
}

type firehoseResponse struct {
	RequestID    string `json:"requestId"`
	Timestamp    int64  `json:"timestamp"`
	ErrorMessage string `json:"errorMessage,omitempty"`
}

func (h *FirehoseHTTPRunner) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.cfg.AccessKey != "" {
		got := r.Header.Get("X-Amz-Firehose-Access-Key")
		if subtle.ConstantTimeCompare([]byte(got), []byte(h.cfg.AccessKey)) != 1 {
			writeFirehoseResp(w, http.StatusUnauthorized, "", "invalid access key")
			return
		}
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 128<<20))
	if err != nil {
		writeFirehoseResp(w, http.StatusBadRequest, "", fmt.Sprintf("read body: %v", err))
		return
	}

	var req firehoseRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeFirehoseResp(w, http.StatusBadRequest, "", fmt.Sprintf("decode firehose json: %v", err))
		return
	}

	acc := stream.NewAccumulator(h.cfg.Accumulator, h.dst, h.logger, h.onFlush)
	for _, rec := range req.Records {
		raw, err := base64.StdEncoding.DecodeString(rec.Data)
		if err != nil {
			h.logger.Warn("skipping invalid base64 firehose record", "request_id", req.RequestID, "err", err)
			continue
		}
		raw, err = stream.MaybeGunzip(raw)
		if err != nil {
			h.logger.Warn("skipping invalid gzip firehose record", "request_id", req.RequestID, "err", err)
			continue
		}
		key, ok := stream.ClassifyCloudWatchRecord(raw, h.cfg.Region, h.cfg.EngineHint)
		if !ok {
			continue
		}
		if err := acc.Add(r.Context(), key, raw, stream.CommitCallbacks{}); err != nil {
			writeFirehoseResp(w, http.StatusInternalServerError, req.RequestID, err.Error())
			return
		}
	}

	if err := acc.FlushAll(r.Context()); err != nil {
		writeFirehoseResp(w, http.StatusInternalServerError, req.RequestID, err.Error())
		return
	}

	writeFirehoseResp(w, http.StatusOK, req.RequestID, "")
}

func writeFirehoseResp(w http.ResponseWriter, status int, requestID, errMsg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(firehoseResponse{
		RequestID:    requestID,
		Timestamp:    time.Now().UTC().UnixMilli(),
		ErrorMessage: errMsg,
	})
}
