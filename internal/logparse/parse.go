// Package logparse parses nginx/Apache "combined" access log lines without
// regular expressions or allocations.
//
// Accepted format (trailing extra fields such as "$http_x_forwarded_for" are ignored):
//
//	$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"
//
// Referer and user agent are optional, so the "common" format is accepted too.
package logparse

import "bytes"

// Entry is one parsed line. Byte slices point into the input line and are
// only valid until the line buffer is reused.
type Entry struct {
	IP      []byte
	Request []byte
	Referer []byte
	UA      []byte
	Status  int
	Bytes   int64
	Time    int64 // unix seconds (UTC)
	Offset  int32 // timezone offset of the log line, in seconds east of UTC
}

var dash = []byte("-")

// Parse parses one access log line (without the trailing newline) into e.
// It reports false when the line is not in combined/common format.
func Parse(line []byte, e *Entry, tc *TimeCache) bool {
	if n := len(line); n > 0 && line[n-1] == '\r' {
		line = line[:n-1]
	}
	sp := bytes.IndexByte(line, ' ')
	if sp <= 0 {
		return false
	}
	e.IP = line[:sp]
	rest := line[sp+1:]

	// Skip "$ident $remote_user " up to the timestamp.
	lb := bytes.IndexByte(rest, '[')
	if lb < 0 {
		return false
	}
	rest = rest[lb+1:]
	rb := bytes.IndexByte(rest, ']')
	if rb < 0 {
		return false
	}
	ts, off, ok := tc.Parse(rest[:rb])
	if !ok {
		return false
	}
	e.Time, e.Offset = ts, off
	rest = skipSpaces(rest[rb+1:])

	e.Request, rest, ok = quoted(rest)
	if !ok {
		return false
	}
	rest = skipSpaces(rest)

	st, n := atoi(rest)
	if n != 3 {
		return false
	}
	e.Status = int(st)
	rest = skipSpaces(rest[n:])

	if len(rest) > 0 && rest[0] == '-' {
		e.Bytes = 0
		rest = rest[1:]
	} else {
		b, n := atoi(rest)
		if n == 0 {
			return false
		}
		e.Bytes = b
		rest = rest[n:]
	}
	rest = skipSpaces(rest)

	e.Referer, e.UA = dash, dash
	if len(rest) > 0 && rest[0] == '"' {
		if e.Referer, rest, ok = quoted(rest); !ok {
			return false
		}
		rest = skipSpaces(rest)
		if len(rest) > 0 && rest[0] == '"' {
			if e.UA, _, ok = quoted(rest); !ok {
				return false
			}
		}
	}
	return true
}

// ExtractPath returns the request target of a request line
// ("GET /index.html HTTP/1.1" -> "/index.html"). Malformed request lines are
// returned as-is.
func ExtractPath(req []byte) []byte {
	sp := bytes.IndexByte(req, ' ')
	if sp < 0 {
		return req
	}
	p := req[sp+1:]
	for len(p) > 0 && p[0] == ' ' {
		p = p[1:]
	}
	if len(p) == 0 {
		return req
	}
	if sp2 := bytes.IndexByte(p, ' '); sp2 >= 0 {
		p = p[:sp2]
	}
	return p
}

// quoted reads a double-quoted field starting at b[0]. Backslash escapes are
// skipped over (Apache writes \" inside fields) but kept in the result.
func quoted(b []byte) (field, rest []byte, ok bool) {
	if len(b) == 0 || b[0] != '"' {
		return nil, b, false
	}
	for i := 1; i < len(b); i++ {
		switch b[i] {
		case '\\':
			i++
		case '"':
			return b[1:i], b[i+1:], true
		}
	}
	return nil, b, false
}

func skipSpaces(b []byte) []byte {
	for len(b) > 0 && b[0] == ' ' {
		b = b[1:]
	}
	return b
}

// atoi parses leading decimal digits. n is the number of digits consumed.
func atoi(b []byte) (v int64, n int) {
	for n < len(b) && n < 18 && b[n] >= '0' && b[n] <= '9' {
		v = v*10 + int64(b[n]-'0')
		n++
	}
	return v, n
}

// TimeCache parses nginx $time_local values ("21/Jan/2026:13:14:04 +0900").
// Consecutive log lines usually share the same second, so the last value is
// cached. A TimeCache must not be shared between goroutines.
type TimeCache struct {
	last    [32]byte
	lastLen int
	ts      int64
	off     int32
}

// Parse returns the unix time and timezone offset (seconds) of b.
func (c *TimeCache) Parse(b []byte) (int64, int32, bool) {
	if len(b) == c.lastLen && c.lastLen > 0 && bytes.Equal(b, c.last[:c.lastLen]) {
		return c.ts, c.off, true
	}
	ts, off, ok := parseTimeLocal(b)
	if ok && len(b) <= len(c.last) {
		c.lastLen = copy(c.last[:], b)
		c.ts, c.off = ts, off
	}
	return ts, off, ok
}

func parseTimeLocal(b []byte) (int64, int32, bool) {
	// 0         1         2
	// 01234567890123456789012345
	// 21/Jan/2026:13:14:04 +0900
	if len(b) != 26 || b[2] != '/' || b[6] != '/' || b[11] != ':' || b[14] != ':' || b[17] != ':' || b[20] != ' ' {
		return 0, 0, false
	}
	day, ok1 := num(b[0:2])
	mon := month(b[3:6])
	year, ok2 := num(b[7:11])
	hh, ok3 := num(b[12:14])
	mm, ok4 := num(b[15:17])
	ss, ok5 := num(b[18:20])
	oh, ok6 := num(b[22:24])
	om, ok7 := num(b[24:26])
	if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7) || mon == 0 ||
		day < 1 || day > 31 || hh > 23 || mm > 59 || ss > 60 || om > 59 {
		return 0, 0, false
	}
	off := int32(oh*3600 + om*60)
	switch b[21] {
	case '+':
	case '-':
		off = -off
	default:
		return 0, 0, false
	}
	days := daysFromCivil(year, mon, day)
	ts := days*86400 + int64(hh*3600+mm*60+ss) - int64(off)
	return ts, off, true
}

func num(b []byte) (int, bool) {
	v := 0
	for _, c := range b {
		if c < '0' || c > '9' {
			return 0, false
		}
		v = v*10 + int(c-'0')
	}
	return v, true
}

func month(b []byte) int {
	switch string(b) {
	case "Jan":
		return 1
	case "Feb":
		return 2
	case "Mar":
		return 3
	case "Apr":
		return 4
	case "May":
		return 5
	case "Jun":
		return 6
	case "Jul":
		return 7
	case "Aug":
		return 8
	case "Sep":
		return 9
	case "Oct":
		return 10
	case "Nov":
		return 11
	case "Dec":
		return 12
	}
	return 0
}

// daysFromCivil returns days since 1970-01-01 for a proleptic Gregorian date
// (Howard Hinnant's algorithm).
func daysFromCivil(y, m, d int) int64 {
	if m <= 2 {
		y--
	}
	era := y / 400
	yoe := y - era*400
	mp := (m + 9) % 12
	doy := (153*mp+2)/5 + d - 1
	doe := yoe*365 + yoe/4 - yoe/100 + doy
	return int64(era*146097 + doe - 719468)
}
