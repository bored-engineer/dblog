package postgres

import "github.com/bored-engineer/dblog/internal/cloudlog"

func hasUnpairedSurrogate(raw []byte) bool { return cloudlog.HasUnpairedSurrogate(raw) }
