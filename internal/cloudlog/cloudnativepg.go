package cloudlog

// CloudNativePG reads the JSON objects that CloudNativePG containers log.
var CloudNativePG = &Service{
	name:   "cloudnativepg",
	decode: func(*Reader, *Record) (bool, error) { return true, nil },
	describe: func(rec *Record, a attributes, s *Source) {
		a.add(rec.Fields, "record")
		s.Server = a.first("logging_pod")
		s.Timestamp = a.takeTime(parseLogTime, "ts")
	},
}
