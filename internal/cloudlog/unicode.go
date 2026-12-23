package cloudlog

import "bytes"

// HasUnpairedSurrogate reports whether a string in raw is malformed.
// encoding/json replaces unpaired UTF-16 surrogates with U+FFFD. Inspect
// the validated JSON before discarding it, since a literal U+FFFD is valid.
func HasUnpairedSurrogate(raw []byte) bool {
	for {
		i := bytes.IndexByte(raw, '\\')
		if i < 0 || len(raw)-i < 6 {
			return false
		}
		raw = raw[i:]
		if raw[1] != 'u' || (raw[2] != 'd' && raw[2] != 'D') {
			raw = raw[2:] // Includes an escaped backslash.
			continue
		}
		switch raw[3] {
		case 'c', 'C', 'd', 'D', 'e', 'E', 'f', 'F':
			return true // Low surrogate without a preceding high surrogate.
		case '8', '9', 'a', 'A', 'b', 'B':
			if len(raw) < 12 || raw[6] != '\\' || raw[7] != 'u' || (raw[8] != 'd' && raw[8] != 'D') || !bytes.ContainsAny(raw[9:10], "cdefCDEF") {
				return true
			}
			raw = raw[12:]
		default:
			raw = raw[6:]
		}
	}
}
