package security

import "testing"

func TestCheckRequest(t *testing.T) {
	tests := []struct {
		req  string
		want uint8
	}{
		{"GET / HTTP/1.1", 0},
		{"GET /search?q=union%20select HTTP/1.1", SQLi},
		{"GET /?id=1+UNION++SELECT+1 HTTP/1.1", SQLi},
		{"GET /?id=1' OR '1'='1 HTTP/1.1", SQLi},
		{"GET /?a=sleep(5) HTTP/1.1", SQLi},
		{"GET /?a=sleep() HTTP/1.1", 0},
		{"GET /x?p=%3Cscript%3Ealert(1) HTTP/1.1", XSS},
		{"GET /..%2F..%2Fetc%2Fpasswd HTTP/1.1", Traversal},
		{"GET /%252e%252e%252f%252e%252e%252fwin.ini HTTP/1.1", Traversal},
		{"GET /.env HTTP/1.1", Sensitive},
		{"GET /.git/config HTTP/1.1", Sensitive},
		{"GET /nikto-test HTTP/1.1", Scanner},
		{"GET /../../etc/passwd HTTP/1.1", Traversal},
	}
	for _, tt := range tests {
		if got := CheckRequest(tt.req); got != tt.want {
			t.Errorf("CheckRequest(%q) = %05b, want %05b", tt.req, got, tt.want)
		}
	}
}

func TestBotAndUA(t *testing.T) {
	if !IsBot("Mozilla/5.0 (compatible; Googlebot/2.1)") || IsBot("-") || IsBot("Mozilla/5.0 Chrome/143") {
		t.Error("IsBot misclassified")
	}
	if CheckUA("sqlmap/1.7") != Scanner || CheckUA("Mozilla/5.0") != 0 {
		t.Error("CheckUA misclassified")
	}
}
