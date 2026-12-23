package mysql

import (
	"regexp"
	"strings"
)

const maxFingerprintLen = 160

var (
	reMultiSpace = regexp.MustCompile(`\s+`)
	reInClause   = regexp.MustCompile(`(?i)\bIN\s*\(\s*\?(?:\s*,\s*\?)*\s*\)`)
)

// NormalizeSQL replaces string and numeric literals with '?' and collapses IN lists
// into IN (?) to produce a stable, low-cardinality SQL fingerprint.
func NormalizeSQL(raw string) (verb string, fingerprint string) {
	s := strings.TrimSpace(raw)
	s = strings.TrimRight(s, "; \t\r\n")
	if s == "" {
		return "QUERY", ""
	}

	var b strings.Builder
	b.Grow(len(s))

	n := len(s)
	for i := 0; i < n; {
		c := s[i]

		// String literal ('...' or "..."), handling backslash escapes and doubled quotes.
		if c == '\'' || c == '"' {
			quote := c
			b.WriteByte('?')
			i++
			for i < n {
				if s[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				if s[i] == quote {
					if i+1 < n && s[i+1] == quote {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
			continue
		}

		// Numeric literal (only when not part of an identifier such as col1 or table2).
		if isDigit(c) && (i == 0 || !isIdentChar(s[i-1])) {
			b.WriteByte('?')
			i++
			for i < n && (isDigit(s[i]) || s[i] == '.') {
				i++
			}
			continue
		}

		b.WriteByte(c)
		i++
	}

	fp := reMultiSpace.ReplaceAllString(strings.TrimSpace(b.String()), " ")
	fp = reInClause.ReplaceAllString(fp, "IN (?)")

	if len(fp) > maxFingerprintLen {
		fp = fp[:maxFingerprintLen]
	}

	fields := strings.Fields(fp)
	if len(fields) > 0 {
		verb = strings.ToUpper(fields[0])
	} else {
		verb = "QUERY"
	}
	return verb, fp
}

func isDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

func isIdentChar(c byte) bool {
	return (c >= 'a' && c <= 'z') ||
		(c >= 'A' && c <= 'Z') ||
		(c >= '0' && c <= '9') ||
		c == '_'
}
