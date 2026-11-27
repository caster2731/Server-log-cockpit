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
	CmdInjection
	Probe
)

// Risk levels.
const (
	High   = "High"
	Medium = "Medium"
	Low    = "Low"
)

// Kind describes one threat bit.
type Kind struct {
	Bit  uint8
	Name string
	Risk string
}

// Kinds lists all threat kinds in bit order.
var Kinds = []Kind{
	{SQLi, "SQL Injection", High},
	{XSS, "XSS (Cross-Site Scripting)", High},
	{Traversal, "Path Traversal", High},
	{Scanner, "Scanner Tool", Medium},
	{Sensitive, "Sensitive File Access", Medium},
	{CmdInjection, "Command Injection", High},
	{Probe, "Exploit Probe", Low},
}

// RiskMask returns the bits whose kind has the given risk.
func RiskMask(risk string) uint8 {
	var m uint8
	for _, k := range Kinds {
		if k.Risk == risk {
			m |= k.Bit
		}
	}
	return m
}

var (
	sqliWords      = []string{"' or '1'='1", "benchmark(", "information_schema"}
	xssWords       = []string{"<script>", "javascript:", "onerror=", "onload=", "alert("}
	traversalWords = []string{"../../", `..\..\`, "/etc/passwd", `c:\windows\system32`, "/proc/self/environ"}
	// Attack tools only: plain scripted clients (curl, wget, python-requests)
	// are treated as bots, not threats, so health checks are not flagged.
	scannerWords   = []string{"nikto", "burpsuite", "sqlmap", "nmap", "openvas", "masscan", "zgrab", "nuclei", "wpscan", "dirbuster", "gobuster", "acunetix", "netsparker", "nessus"}
	sensitiveWords = []string{".env", ".git/", ".aws/", "wp-config.php", ".htaccess", ".ds_store", ".svn/", "id_rsa", ".sql", ".bak"}
	cmdWords       = []string{"() {", ";wget", "|wget", "&wget", "$(wget", "`wget", ";curl", "|curl", "&curl", "$(curl", "`curl",
		"/bin/sh", "/bin/bash", "chmod 777", "chmod +x", "cmd.exe", "powershell -", "nc -e", "busybox", "${jndi:"}
	probeWords = []string{"wp-login.php", "xmlrpc.php", "/wp-admin", "/wp-content/plugins/", "/wp-includes/", "phpmyadmin", "/pma/",
		"/cgi-bin/", "phpunit", "eval-stdin.php", "/boaform", "/hnap1", "/actuator", "/solr/", "/manager/html", "/geoserver",
		"/owa/", "/remote/login", "/goform/", "setup.cgi", "/druid/", "/jenkins", "/console/", "/autodiscover"}
	botWords = []string{"bot", "crawl", "spider", "slurp", "mediapartners", "python-requests", "curl", "wget", "ahrefs", "semrush", "mj12bot", "check.9tb.org", "go-http-client", "zgrab", "masscan"}
)

// CheckRequest returns the threat bits found in a request line. The request is
// matched both as-is and URL-decoded (up to two rounds), so "%27%20OR%20..."
// and "union+select" are caught too.
func CheckRequest(req string) uint8 {
	return checkDecoded(req, checkAll)
}

// CheckUA returns the threat bits found in a user agent: attack tools and
// injection payloads (e.g. Shellshock).
func CheckUA(ua string) uint8 {
	m := checkDecoded(ua, checkInjection)
	if containsAny(strings.ToLower(ua), scannerWords) {
		m |= Scanner
	}
	return m
}

// CheckReferer returns injection payloads found in a referer header.
func CheckReferer(ref string) uint8 {
	if ref == "-" {
		return 0
	}
	return checkDecoded(ref, checkInjection)
}

// IsBot reports whether the user agent looks like a crawler or script.
func IsBot(ua string) bool {
	if ua == "-" {
		return false
	}
	return containsAny(strings.ToLower(ua), botWords)
}

func checkDecoded(s string, check func(string) uint8) uint8 {
	low := strings.ToLower(s)
	mask := check(low)
	dec := low
	for i := 0; i < 2 && strings.ContainsAny(dec, "%+"); i++ {
		next := strings.ToLower(urlDecode(dec))
		if next == dec {
			break
		}
		dec = next
		mask |= check(dec)
	}
	return mask
}

func checkInjection(s string) uint8 {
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
	if containsAny(s, cmdWords) {
		m |= CmdInjection
	}
	return m
}

func checkAll(s string) uint8 {
	m := checkInjection(s)
	if containsAny(s, scannerWords) {
		m |= Scanner
	}
	if containsAny(s, sensitiveWords) {
		m |= Sensitive
	}
	if containsAny(s, probeWords) {
		m |= Probe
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
