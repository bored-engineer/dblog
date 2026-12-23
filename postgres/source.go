package postgres

import (
	"time"

	"github.com/bored-engineer/dblog/internal/cloudlog"
)

// Source holds what a log service recorded about an entry besides the fields
// the database wrote. If several events make up the entry, it describes the
// first one. Fields the service did not provide are empty.
type Source struct {
	// Service is "cloudwatch", "cloud-logging", "azure-monitor" or "cloudnativepg".
	Service string
	// Server identifies the database server as the service does: by the
	// CloudWatch log stream, the instance in Google's resource labels,
	// the Azure resource ID or the CloudNativePG pod.
	Server string
	// EventID is the service's identifier of the event.
	EventID string
	// Timestamp is the time the service gave the event, and IngestionTime when
	// it received it.
	Timestamp, IngestionTime time.Time
	// Attributes is a JSON object of the remaining fields that have a value,
	// under their original names.
	Attributes string
}

func newSource(s *cloudlog.Source) *Source { return (*Source)(s) }
