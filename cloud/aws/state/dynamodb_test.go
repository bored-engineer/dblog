package state_test

import (
	"testing"

	"github.com/aws/aws-lambda-go/events"
	"github.com/bored-engineer/dblog/ingest"
	"github.com/bored-engineer/dblog/cloud/aws/state"
)

func TestDecodeStreamImage(t *testing.T) {
	img := map[string]events.DynamoDBAttributeValue{
		"pk":            events.NewStringAttribute("123456789012#us-west-2#db-1"),
		"sk":            events.NewStringAttribute("log/ERROR.1#1798064238888"),
		"account":       events.NewStringAttribute("123456789012"),
		"region":        events.NewStringAttribute("us-west-2"),
		"instance_id":   events.NewStringAttribute("db-1"),
		"engine":        events.NewStringAttribute("sqlserver-se"),
		"engine_family": events.NewStringAttribute("sqlserver"),
		"log_file_name": events.NewStringAttribute("log/ERROR.1"),
		"format":        events.NewStringAttribute("error"),
		"rotation":      events.NewStringAttribute("rolling"),
		"size":          events.NewNumberAttribute("264900"),
		"last_written":  events.NewNumberAttribute("1798064238888"),
		"status":        events.NewStringAttribute("PENDING"),
	}
	rec, err := state.DecodeStreamImage(img)
	if err != nil {
		t.Fatalf("DecodeStreamImage failed: %v", err)
	}
	if rec.EngineFamily != ingest.EngineSQLServer || rec.Rotation != ingest.RotationRolling || rec.Status != ingest.StatusPending || rec.LastWritten != 1798064238888 {
		t.Fatalf("unexpected decoded record: %+v", rec)
	}
}
