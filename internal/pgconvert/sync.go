package pgconvert

import "github.com/bored-engineer/dblog/internal/logfile"

// syncDir is replaced in tests to simulate a delayed write error.
var syncDir = logfile.SyncDir
