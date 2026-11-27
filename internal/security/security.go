// Package security classifies requests and user agents by simple attack
// signatures and bot keywords.
//
// Checks run once per distinct request/user-agent string (not per log line),
// so they are cheap even for very large logs.
package security

import "strings"

// Threat bits.
const (
	SQLi uint8 = 1 << iota
	XSS
	Traversal
	Scanner
	Sensitive
)

// Kind describes one threat bit.
type Kind struct {
	Bit  uint8
	Name string
	Risk string
}

// Kinds lists all threat kinds in bit order.
var Kinds = []Kind{
	{SQLi, "SQL Injection", "High"},
	{XSS, "XSS (Cross-Site Scripting)", "High"},
	{Traversal, "Path Traversal", "High"},
	{Scanner, "Scanner/Bot", "Medium"},
	{Sensitive, "Sensitive File Access", "Medium"},
}

var (
	sqliWords      = []string{"' or '1'='1", "benchmark(", "information_schema"}
	xssWords       = []string{"<script>", "javascript:", "onerror=", "onload=", "alert("}
	traversalWords = []string{"../../", `..\..\`, "/etc/passwd", `c:\windows\system32`}
	scannerWords   = []string{"nikto", "burpsuite", "sqlmap", "nmap", "openvas", "python-requests", "curl", "wget"}
	sensitiveWords = []string{".env", ".git/", ".aws/", "wp-config.php", ".htaccess"}
	botWords       = []string{"bot", "crawl", "spider", "slurp", "mediapartners", "python-requests", "curl", "wget", "ahrefs", "semrush", "mj12bot", "check.9tb.org"}
)

// CheckRequest returns the threat bits found in a request line. The request is
// matched both as-is and URL-decoded (up to two rounds), so "%27%20OR%20..."
// and "union+select" are caught too.
func CheckRequest(req string) uint8 {
	low := strings.ToLower(req)
	mask := checkLower(low)
	dec := low
	for i := 0; i < 2 && strings.ContainsAny(dec, "%+"); i++ {
		next := strings.ToLower(urlDecode(dec))
		if next == dec {
			break
		}
		dec = next
		mask |= checkLower(dec)
	}
	return mask
}

// CheckUA returns Scanner when the user agent belongs to a known scanner or
// scripted client.
func CheckUA(ua string) uint8 {
	if containsAny(strings.ToLower(ua), scannerWords) {
		return Scanner
	}
	return 0
}

// IsBot reports whether the user agent looks like a crawler or script.
func IsBot(ua string) bool {
	if ua == "-" {
		return false
	}
	return containsAny(strings.ToLower(ua), botWords)
}

func checkLower(s string) uint8 {
	var m uint8
	if containsAny(s, sqliWords) || unionSelect(s) || sleepCall(s) {
		m |= SQLi
	}
	if containsAny(s, xssWords) {
		m |= XSS
	}
	if containsAny(s, traversalWords) {
		m |= Traversal
	}
	if containsAny(s, scannerWords) {
		m |= Scanner
	}
	if containsAny(s, sensitiveWords) {
		m |= Sensitive
	}
	return m
}

func containsAny(s string, words []string) bool {
	for _, w := range words {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}

// unionSelect matches `union\s+select`.
func unionSelect(s string) bool {
	for {
		i := strings.Index(s, "union")
		if i < 0 {
			return false
		}
		s = s[i+5:]
		j := 0
		for j < len(s) && isSpace(s[j]) {
			j++
		}
		if j > 0 && strings.HasPrefix(s[j:], "select") {
			return true
		}
	}
}

// sleepCall matches `sleep\(\d+\)`.
func sleepCall(s string) bool {
	for {
		i := strings.Index(s, "sleep(")
		if i < 0 {
			return false
		}
		s = s[i+6:]
		j := 0
		for j < len(s) && s[j] >= '0' && s[j] <= '9' {
			j++
		}
		if j > 0 && j < len(s) && s[j] == ')' {
			return true
		}
	}
}

func isSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v'
}

// urlDecode is a lenient query/path decoder: invalid escapes are kept as-is.
func urlDecode(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '+':
			b.WriteByte(' ')
		case c == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]):
			b.WriteByte(unhex(s[i+1])<<4 | unhex(s[i+2]))
			i += 2
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func unhex(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}
