package redis

import (
	"strings"
	"unicode/utf8"
)

const (
	maxSanitizedKeyLen = 48
	maxPlainKeyLen     = 24
)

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
		if prefix == "" || isSensitiveUnprefixedKey(prefix) {
			out = "*"
		} else {
			out = prefix + ":*"
		}
	} else if isDynamicToken(key) || isSensitiveUnprefixedKey(key) {
		out = "*"
	} else {
		out = key
	}

	if utf8.RuneCountInString(out) > maxSanitizedKeyLen {
		return string([]rune(out)[:maxSanitizedKeyLen])
	}
	return out
}

func isSensitiveUnprefixedKey(s string) bool {
	if utf8.RuneCountInString(s) > maxPlainKeyLen {
		return true
	}
	hasDash := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= '0' && c <= '9' {
			return true
		}
		switch c {
		case '@', '=', '/', '?', '&', '%', '+', '{', '}':
			return true
		case '-':
			hasDash = true
		}
	}
	return hasDash && len(s) >= 16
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
