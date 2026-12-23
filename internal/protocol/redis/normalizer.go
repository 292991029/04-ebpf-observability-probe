package redis

import "strings"

const maxSanitizedKeyLen = 48

// SanitizeKey keeps a safe Redis key prefix and masks dynamic suffixes/IDs to prevent
// high-cardinality metrics and accidental secret leakage.
func SanitizeKey(raw string) string {
	key := strings.TrimSpace(raw)
	if key == "" {
		return ""
	}

	var out string
	if idx := strings.IndexByte(key, ':'); idx >= 0 {
		prefix := key[:idx]
		if prefix == "" {
			out = "*"
		} else {
			out = prefix + ":*"
		}
	} else if isDynamicToken(key) {
		out = "*"
	} else {
		out = key
	}

	if len(out) > maxSanitizedKeyLen {
		return out[:maxSanitizedKeyLen]
	}
	return out
}

func isDynamicToken(s string) bool {
	if len(s) == 0 {
		return false
	}
	allDigits := true
	allHex := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			allDigits = false
		}
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			allHex = false
		}
	}
	return allDigits || (len(s) >= 16 && allHex)
}
