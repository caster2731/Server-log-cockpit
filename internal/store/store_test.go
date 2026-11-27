package store

import (
	"compress/gzip"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func line(ip, path string, status int, sec int, ua string) string {
	return fmt.Sprintf(`%s - - [21/Jan/2026:13:%02d:%02d +0900] "GET %s HTTP/1.1" %d 100 "-" "%s"`+"\n",
		ip, sec/60, sec%60, path, status, ua)
}

func write(t *testing.T, p, s string, appendMode bool) {
	t.Helper()
	flag := os.O_CREATE | os.O_WRONLY | os.O_TRUNC
	if appendMode {
		flag = os.O_CREATE | os.O_WRONLY | os.O_APPEND
	}
	f, err := os.OpenFile(p, flag, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(s); err != nil {
		t.Fatal(err)
	}
	f.Close()
}

func TestAnalyzeAndFilters(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "access.log")
	var b strings.Builder
	b.WriteString(line("1.1.1.1", "/", 200, 0, "Mozilla"))
	b.WriteString(line("1.1.1.1", "/a", 404, 1, "Mozilla"))
	b.WriteString(line("2.2.2.2", "/", 200, 2, "Googlebot"))
	b.WriteString(line("3.3.3.3", "/.env", 403, 3, "curl/8"))
	b.WriteString("garbage line\n\n")
	write(t, p, b.String(), false)

	ds, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	st := ds.Analyze(Filter{}, DefaultLimits)
	if st.TotalRequests != 4 || st.UniqueUsers != 3 || st.TotalBytes != 400 {
		t.Fatalf("totals: %+v", st)
	}
	if ds.Info().Skipped != 1 {
		t.Errorf("skipped = %d, want 1", ds.Info().Skipped)
	}
	if st.TopPaths[0].Key != "/" || st.TopPaths[0].Count != 2 {
		t.Errorf("top path: %+v", st.TopPaths)
	}
	// curl is a bot, not a threat; only the .env probe counts.
	if st.Security.Stats["Sensitive File Access"] != 1 || st.Security.TotalThreats != 1 {
		t.Errorf("security: %+v", st.Security.Stats)
	}
	if st.HourOfDay[13] != 4 {
		t.Errorf("hour of day: %v", st.HourOfDay)
	}

	cases := []struct {
		f    Filter
		want int64
	}{
		{Filter{ExcludeBots: true}, 2},
		{Filter{IP: "1.1.1.1"}, 2},
		{Filter{IP: "9.9.9.9"}, 0},
		{Filter{Status: "4xx"}, 2},
		{Filter{Status: "404"}, 1},
		{Filter{Path: "/"}, 2},
		{Filter{Query: "ENV"}, 1},
		{Filter{From: st.Timeline.Start + 2, To: st.Timeline.Start + 3}, 2},
	}
	for _, c := range cases {
		if got := ds.Analyze(c.f, DefaultLimits).TotalRequests; got != c.want {
			t.Errorf("%+v: got %d, want %d", c.f, got, c.want)
		}
	}

	rows, next := ds.Rows(Filter{}, -1, 3)
	if len(rows) != 3 || rows[0].IP != "3.3.3.3" || next != 1 {
		t.Fatalf("rows page 1: %+v next=%d", rows, next)
	}
	rows, next = ds.Rows(Filter{}, next, 3)
	if len(rows) != 1 || rows[0].IP != "1.1.1.1" || next != -1 {
		t.Fatalf("rows page 2: %+v next=%d", rows, next)
	}
}

func TestIncrementalAppendAndRotation(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "access.log")
	write(t, p, line("1.1.1.1", "/", 200, 0, "UA"), false)

	ds, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	_, seq := ds.RecentSince(-1)

	// A partial line must not be consumed until its newline arrives.
	full := line("2.2.2.2", "/b", 200, 1, "UA")
	write(t, p, full[:20], true)
	if _, _, err := ds.Refresh(); err != nil {
		t.Fatal(err)
	}
	if n := ds.Info().Rows; n != 1 {
		t.Fatalf("rows after partial = %d, want 1", n)
	}
	write(t, p, full[20:], true)
	lines, changed, err := ds.Refresh()
	if err != nil || !changed || len(lines) != 1 {
		t.Fatalf("refresh: lines=%v changed=%v err=%v", lines, changed, err)
	}
	if got, _ := ds.RecentSince(seq); len(got) != 1 || !strings.Contains(got[0], "2.2.2.2") {
		t.Fatalf("RecentSince = %v", got)
	}
	if n := ds.Info().Rows; n != 2 {
		t.Fatalf("rows after append = %d, want 2", n)
	}

	// Rotation: file replaced by a smaller one.
	write(t, p, line("3.3.3.3", "/c", 200, 2, "UA"), false)
	if _, _, err := ds.Refresh(); err != nil {
		t.Fatal(err)
	}
	st := ds.Analyze(Filter{}, DefaultLimits)
	if st.TotalRequests != 1 || st.TopIPs[0].Key != "3.3.3.3" {
		t.Fatalf("after rotation: %+v", st.TopIPs)
	}
}

func TestGlobWithGzip(t *testing.T) {
	dir := t.TempDir()
	gz := filepath.Join(dir, "access.log.1.gz")
	f, err := os.Create(gz)
	if err != nil {
		t.Fatal(err)
	}
	zw := gzip.NewWriter(f)
	for i := range 1000 {
		fmt.Fprint(zw, line("9.9.9.9", "/old", 200, i%3600, "UA"))
	}
	// No trailing newline on the last line of a compressed file.
	fmt.Fprint(zw, strings.TrimSuffix(line("9.9.9.9", "/last", 200, 0, "UA"), "\n"))
	zw.Close()
	f.Close()
	write(t, filepath.Join(dir, "access.log"), line("1.1.1.1", "/new", 200, 0, "UA"), false)

	ds, err := Open(filepath.Join(dir, "access.log*"))
	if err != nil {
		t.Fatal(err)
	}
	st := ds.Analyze(Filter{}, DefaultLimits)
	if st.TotalRequests != 1002 || len(ds.Info().Files) != 2 {
		t.Fatalf("total = %d files = %v", st.TotalRequests, ds.Info().Files)
	}
}

func TestLargeParallelIngestMatchesSequentialCounts(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "big.log")
	var b strings.Builder
	const n = 200_000 // > several 4MB-ish chunks worth of work for the workers
	for i := range n {
		b.WriteString(line(fmt.Sprintf("10.0.%d.%d", i%7, i%251), fmt.Sprintf("/p%d", i%97), 200+(i%3)*100, i%3600, "UA"))
	}
	write(t, p, b.String(), false)
	ds, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	st := ds.Analyze(Filter{}, Limits{TopIPs: 5, TopPaths: 200, TopUAs: 1, TopRefs: 1})
	if st.TotalRequests != n || len(st.TopPaths) != 97 {
		t.Fatalf("total=%d paths=%d", st.TotalRequests, len(st.TopPaths))
	}
	var sum int64
	for _, kv := range st.TopPaths {
		sum += kv.Count
	}
	if sum != n {
		t.Fatalf("path counts sum to %d, want %d", sum, n)
	}
	if st.StatusCodes["200"]+st.StatusCodes["300"]+st.StatusCodes["400"] != n {
		t.Fatalf("status: %v", st.StatusCodes)
	}
}

func TestSuspects(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "access.log")
	var b strings.Builder
	b.WriteString(line("203.0.113.5", "/?q=%3Cscript%3E", 200, 0, "Mozilla")) // high risk once
	for i := range 25 {                                                       // 4xx scanner
		b.WriteString(line("198.51.100.7", fmt.Sprintf("/x%d", i), 404, i, "Mozilla"))
	}
	b.WriteString(line("198.51.100.8", "/wp-login.php", 404, 1, "Mozilla")) // one probe: listed, not recommended
	b.WriteString(line("192.168.1.10", "/.env", 404, 2, "Mozilla"))         // private: never listed
	b.WriteString(line("8.8.8.8", "/", 200, 3, "Mozilla"))                  // benign
	write(t, p, b.String(), false)

	ds, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Suspect{}
	for _, s := range ds.Suspects(Filter{}, 100) {
		got[s.IP] = s
	}
	if len(got) != 3 {
		t.Fatalf("suspects = %v", got)
	}
	if s := got["203.0.113.5"]; !s.Recommended || s.MaxRisk != "High" || s.Reasons[0] != ReasonHighRisk {
		t.Errorf("high risk: %+v", s)
	}
	if s := got["198.51.100.7"]; !s.Recommended || s.Reasons[0] != ReasonErrorScan || s.ThreatHits != 0 {
		t.Errorf("error scan: %+v", s)
	}
	if s := got["198.51.100.8"]; s.Recommended || s.MaxRisk != "Low" {
		t.Errorf("single probe: %+v", s)
	}
}
