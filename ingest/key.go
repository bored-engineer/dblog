package ingest

import (
	"fmt"
	"path"
	"strings"
	"time"
)

// OutputKey returns the default object-storage key for a converted Parquet log file:
//
//   - Timestamped files:
//     [prefix/]<account>/<region>/<instance>/<original file path>.parquet
//   - Rolling numeric files (e.g. log/ERROR.1, audit/server_audit.log.01):
//     [prefix/]<account>/<region>/<instance>/<original file path>.<lastWritten>.parquet
func OutputKey(prefix, account, region, instanceID, logFileName string, rotation RotationStyle, lastWritten int64) string {
	return OutputKeyWithTemplate(PartitionTemplate{}, prefix, "", TrackedFile{
		Account:     account,
		Region:      region,
		InstanceID:  instanceID,
		LogFileName: logFileName,
		Rotation:    rotation,
		LastWritten: lastWritten,
	})
}

// OutputKeyWithTemplate renders the destination key for a TrackedFile using
// tmpl (or DefaultPartitionTemplate when tmpl is zero).
func OutputKeyWithTemplate(tmpl PartitionTemplate, prefix, org string, rec TrackedFile) string {
	cleanPath := strings.TrimPrefix(path.Clean("/"+rec.LogFileName), "/")
	var file string
	if rec.Rotation == RotationRolling && rec.LastWritten > 0 {
		file = fmt.Sprintf("%s.%d.parquet", cleanPath, rec.LastWritten)
	} else {
		file = cleanPath + ".parquet"
	}
	ts := time.Now().UTC()
	if rec.LastWritten > 0 {
		ts = time.UnixMilli(rec.LastWritten).UTC()
	}
	return tmpl.RenderKey(KeyContext{
		Prefix:   prefix,
		Cloud:    "aws",
		Org:      org,
		Account:  rec.Account,
		Region:   rec.Region,
		Instance: rec.InstanceID,
		Engine:   rec.EngineFamily,
		Stream:   rec.Format,
		Time:     ts,
		File:     file,
	})
}
