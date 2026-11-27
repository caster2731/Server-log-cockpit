package logparse

import (
	"testing"
	"time"
)

func TestParse(t *testing.T) {
	tests := []struct {
		name    string
		line    string
		ok      bool
		ip, req string
		status  int
		bytes   int64
		ref, ua string
	}{
		{
			name: "combined",
			line: `127.0.0.1 - - [21/Jan/2026:13:14:04 +0900] "GET / HTTP/1.1" 200 612 "-" "Mozilla/5.0"`,
			ok:   true, ip: "127.0.0.1", req: "GET / HTTP/1.1", status: 200, bytes: 612, ref: "-", ua: "Mozilla/5.0",
		},
		{
			name: "basic auth user",
			line: `60.73.24.129 - jlogi [07/Jan/2026:18:48:39 +0900] "GET /shift/ HTTP/1.1" 200 12991 "-" "UA"`,
			ok:   true, ip: "60.73.24.129", req: "GET /shift/ HTTP/1.1", status: 200, bytes: 12991, ref: "-", ua: "UA",
		},
		{
			name: "ipv6 and dash bytes",
			line: `2001:db8::1 - - [21/Jan/2026:13:14:04 +0000] "HEAD /x HTTP/2.0" 304 - "https://a/" "curl/8"`,
			ok:   true, ip: "2001:db8::1", req: "HEAD /x HTTP/2.0", status: 304, bytes: 0, ref: "https://a/", ua: "curl/8",
		},
		{
			name: "common format with CRLF",
			line: "10.0.0.1 - - [21/Jan/2026:13:14:04 +0900] \"GET /a HTTP/1.0\" 404 10\r",
			ok:   true, ip: "10.0.0.1", req: "GET /a HTTP/1.0", status: 404, bytes: 10, ref: "-", ua: "-",
		},
		{
			name: "escaped quote and trailing fields",
			line: `1.2.3.4 - - [21/Jan/2026:13:14:04 +0900] "GET /\"x HTTP/1.1" 200 1 "-" "a \"b\"" "5.6.7.8" rt=0.010`,
			ok:   true, ip: "1.2.3.4", req: `GET /\"x HTTP/1.1`, status: 200, bytes: 1, ref: "-", ua: `a \"b\"`,
		},
		{name: "garbage", line: `hello world`, ok: false},
		{name: "bad time", line: `1.2.3.4 - - [21/Foo/2026:13:14:04 +0900] "GET / HTTP/1.1" 200 1 "-" "-"`, ok: false},
		{name: "bad status", line: `1.2.3.4 - - [21/Jan/2026:13:14:04 +0900] "GET / HTTP/1.1" abc 1 "-" "-"`, ok: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var e Entry
			var tc TimeCache
			ok := Parse([]byte(tt.line), &e, &tc)
			if ok != tt.ok {
				t.Fatalf("ok = %v, want %v", ok, tt.ok)
			}
			if !ok {
				return
			}
			if string(e.IP) != tt.ip || string(e.Request) != tt.req || e.Status != tt.status ||
				e.Bytes != tt.bytes || string(e.Referer) != tt.ref || string(e.UA) != tt.ua {
				t.Errorf("got ip=%q req=%q status=%d bytes=%d ref=%q ua=%q", e.IP, e.Request, e.Status, e.Bytes, e.Referer, e.UA)
			}
		})
	}
}

func TestTimeMatchesStdlib(t *testing.T) {
	cases := []string{
		"21/Jan/2026:13:14:04 +0900",
		"29/Feb/2024:23:59:59 -0530",
		"01/Jan/1970:00:00:00 +0000",
		"31/Dec/2099:12:00:00 +1400",
	}
	var tc TimeCache
	for _, c := range cases {
		want, err := time.Parse("02/Jan/2006:15:04:05 -0700", c)
		if err != nil {
			t.Fatal(err)
		}
		ts, off, ok := tc.Parse([]byte(c))
		_, wantOff := want.Zone()
		if !ok || ts != want.Unix() || int(off) != wantOff {
			t.Errorf("%s: got %d/%d, want %d/%d", c, ts, off, want.Unix(), wantOff)
		}
	}
}

func TestExtractPath(t *testing.T) {
	for in, want := range map[string]string{
		"GET /index.html HTTP/1.1": "/index.html",
		"GET /a?b=c HTTP/1.1":      "/a?b=c",
		"GET /only":                "/only",
		"-":                        "-",
		"\\x16\\x03\\x01":          "\\x16\\x03\\x01",
	} {
		if got := string(ExtractPath([]byte(in))); got != want {
			t.Errorf("ExtractPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func BenchmarkParse(b *testing.B) {
	line := []byte(`60.73.24.129 - - [07/Jan/2026:16:00:52 +0900] "GET /api/nowplaying HTTP/1.1" 200 136 "https://example.org/" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"`)
	var e Entry
	var tc TimeCache
	b.SetBytes(int64(len(line)))
	for b.Loop() {
		Parse(line, &e, &tc)
	}
}
