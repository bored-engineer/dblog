package logfile

import (
	"path/filepath"
	"regexp"
	"strings"
)

var cloudWatchObject = regexp.MustCompile(`^(?:[0-9]{6}|.+-[0-9]{4}(?:-[0-9]{2}){5}-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})$`)

// CloudWatchObject reports whether path has a name without an extension that
// CloudWatch export tasks ("000000.gz") or Amazon Data Firehose give objects
// in S3.
func CloudWatchObject(path string) bool {
	return cloudWatchObject.MatchString(strings.TrimSuffix(strings.ToLower(filepath.Base(path)), ".gz"))
}
