// Package sourceflag provides the flags that describe where logs came from.
package sourceflag

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/bored-engineer/dblog/internal/cloudlog"
	"github.com/spf13/pflag"
)

// MetadataKey holds the values set by flags in the metadata of an output.
const MetadataKey = "source.override"

// Values replace what the input says about its source. Empty ones are not set.
type Values struct {
	Service    string            `json:"service,omitempty"`
	Server     string            `json:"server,omitempty"`
	Attributes map[string]string `json:"attributes,omitempty"`
}

// Register adds the flags to a command. The returned function reads them once
// they have been parsed.
func Register(flags *pflag.FlagSet) func() (Values, error) {
	service := flags.String("source-service", "", "set the source.service column, replacing any value from the input")
	server := flags.String("source-server", "", "set the source.server column, replacing any value from the input")
	attributes := flags.StringArray("source-attribute", nil, "set a key=value pair in the source.attributes column, replacing any value from the input (repeatable)")
	return func() (Values, error) {
		v := Values{Service: *service, Server: *server}
		for name, value := range map[string]string{"source-service": v.Service, "source-server": v.Server} {
			// An unset shell variable should not go unnoticed.
			if flags.Changed(name) && value == "" {
				return v, fmt.Errorf("--%s must not be empty", name)
			}
			if !utf8.ValidString(value) {
				return v, fmt.Errorf("--%s is not valid UTF-8", name)
			}
		}
		for _, pair := range *attributes {
			key, value, ok := strings.Cut(pair, "=")
			if !ok || key == "" {
				return v, fmt.Errorf("invalid --source-attribute %q, want key=value", pair)
			}
			if !utf8.ValidString(pair) {
				return v, errors.New("--source-attribute is not valid UTF-8")
			}
			if v.Attributes == nil {
				v.Attributes = make(map[string]string)
			}
			v.Attributes[key] = value
		}
		return v, nil
	}
}

// Metadata identifies the values, or is empty if none are set.
func (v Values) Metadata() string {
	if v.Service == "" && v.Server == "" && len(v.Attributes) == 0 {
		return ""
	}
	b, _ := json.Marshal(v) // Strings always marshal.
	return string(b)
}

// Applier returns a function that applies the values to the source of a record,
// which can be nil, without changing it. It must not be used concurrently.
func (v Values) Applier() func(*cloudlog.Source) *cloudlog.Source {
	if v.Metadata() == "" {
		return func(s *cloudlog.Source) *cloudlog.Source { return s }
	}
	// Most records of a file have the same attributes.
	var last, merged string
	started := false
	return func(s *cloudlog.Source) *cloudlog.Source {
		var out cloudlog.Source
		if s != nil {
			out = *s
		}
		if v.Service != "" {
			out.Service = v.Service
		}
		if v.Server != "" {
			out.Server = v.Server
		}
		if len(v.Attributes) > 0 {
			if !started || out.Attributes != last {
				started, last = true, out.Attributes
				merged = cloudlog.SetAttributes(last, v.Attributes)
			}
			out.Attributes = merged
		}
		return &out
	}
}
