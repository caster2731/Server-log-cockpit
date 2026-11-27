package store

import (
	"container/heap"
	"encoding/json"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/caster2731/server-log-cockpit/internal/security"
)

// Filter selects rows. Zero values mean "no restriction".
type Filter struct {
	From        int64 // unix seconds, inclusive
	To          int64 // unix seconds, inclusive
	ExcludeBots bool
	IP          string
	Path        string
	UA          string
	Referer     string
	Status      string // exact code ("404") or class ("4xx")
	Query       string // case-insensitive substring of the request line
}

// compiled is a Filter resolved against the dataset's dictionaries.
type compiled struct {
	ds                    *Dataset
	from, to              int64
	bots                  bool
	ip, path, ua, ref     uint32
	hasIP, hasPath, hasUA bool
	hasRef                bool
	stLo, stHi            uint16
	hasStatus             bool
	reqMatch              []bool
	empty                 bool
}

// compile must be called with ds.mu held for reading.
func (ds *Dataset) compile(f Filter) *compiled {
	c := &compiled{ds: ds, from: f.From, to: f.To, bots: f.ExcludeBots}
	look := func(d *Dict, v string, id *uint32, has *bool) {
		if v == "" {
			return
		}
		*has = true
		if x, ok := d.Lookup(v); ok {
			*id = x
		} else {
			c.empty = true
		}
	}
	look(ds.ip, f.IP, &c.ip, &c.hasIP)
	look(ds.path, f.Path, &c.path, &c.hasPath)
	look(ds.ua, f.UA, &c.ua, &c.hasUA)
	look(ds.ref, f.Referer, &c.ref, &c.hasRef)

	if st := strings.ToLower(strings.TrimSpace(f.Status)); st != "" {
		c.hasStatus = true
		if len(st) == 3 && strings.HasSuffix(st, "xx") && st[0] >= '1' && st[0] <= '9' {
			c.stLo = uint16(st[0]-'0') * 100
			c.stHi = c.stLo + 99
		} else if n, err := strconv.Atoi(st); err == nil {
			c.stLo, c.stHi = uint16(n), uint16(n)
		} else {
			c.empty = true
		}
	}
	if q := strings.TrimSpace(f.Query); q != "" {
		c.reqMatch = ds.searchRequests(strings.ToLower(q))
	}
	return c
}

// searchRequests marks request dictionary entries containing q. The result is
// cached for the last query string.
func (ds *Dataset) searchRequests(q string) []bool {
	ds.searchMu.Lock()
	defer ds.searchMu.Unlock()
	n := ds.req.Len()
	if ds.searchQ == q && ds.searchLen == n {
		return ds.searchMatch
	}
	start := 0
	var m []bool
	if ds.searchQ == q && ds.searchLen < n {
		// Dictionary only grew: extend the previous result.
		m = append(ds.searchMatch[:ds.searchLen:ds.searchLen], make([]bool, n-ds.searchLen)...)
		start = ds.searchLen
	} else {
		m = make([]bool, n)
	}
	vals := ds.req.Vals[:n]
	parallelRange(n-start, func(lo, hi int) {
		for i := start + lo; i < start+hi; i++ {
			m[i] = strings.Contains(strings.ToLower(vals[i]), q)
		}
	})
	ds.searchQ, ds.searchLen, ds.searchMatch = q, n, m
	return m
}

func (c *compiled) match(i int) bool {
	col := &c.ds.cols
	if c.from != 0 && col.ts[i] < c.from {
		return false
	}
	if c.to != 0 && col.ts[i] > c.to {
		return false
	}
	if c.bots && c.ds.uaBot[col.ua[i]] {
		return false
	}
	if c.hasIP && col.ip[i] != c.ip {
		return false
	}
	if c.hasPath && col.path[i] != c.path {
		return false
	}
	if c.hasUA && col.ua[i] != c.ua {
		return false
	}
	if c.hasRef && col.ref[i] != c.ref {
		return false
	}
	if c.hasStatus {
		if s := col.status[i]; s < c.stLo || s > c.stHi {
			return false
		}
	}
	if c.reqMatch != nil && !c.reqMatch[col.req[i]] {
		return false
	}
	return true
}

func (c *compiled) threatMask(i int) uint8 {
	col := &c.ds.cols
	return c.ds.reqThreat[col.req[i]] | c.ds.uaThreat[col.ua[i]] | c.ds.refThreat[col.ref[i]]
}

// KV is a value and its count. It marshals as a JSON pair ["value", count].
type KV struct {
	Key   string
	Count int64
}

// MarshalJSON implements json.Marshaler.
func (kv KV) MarshalJSON() ([]byte, error) {
	return json.Marshal([2]any{kv.Key, kv.Count})
}

// Timeline is a request histogram over time.
type Timeline struct {
	BucketSec int64    `json:"bucket_sec"`
	Start     int64    `json:"start"`
	Labels    []string `json:"labels"`
	Requests  []int64  `json:"requests"`
	Errors    []int64  `json:"errors"`
}

// ThreatRow is one detected threat occurrence.
type ThreatRow struct {
	Time     string `json:"time"`
	IP       string `json:"ip"`
	Type     string `json:"type"`
	Risk     string `json:"risk"`
	Evidence string `json:"evidence"`
}

// Security summarises detected threats.
type Security struct {
	TotalThreats int64            `json:"total_threats"`
	Stats        map[string]int64 `json:"stats"`
	TopThreats   []ThreatRow      `json:"top_threats"`
}

// Stats is the result of an analysis query.
type Stats struct {
	TotalRequests int64            `json:"total_requests"`
	UniqueUsers   int              `json:"unique_users"`
	TotalBytes    int64            `json:"total_bytes"`
	StatusCodes   map[string]int64 `json:"status_codes"`
	TopPaths      []KV             `json:"top_paths"`
	TopIPs        []KV             `json:"top_ips"`
	TopUAs        []KV             `json:"top_user_agents"`
	TopReferers   []KV             `json:"top_referers"`
	HourOfDay     [24]int64        `json:"hour_of_day"`
	Timeline      Timeline         `json:"timeline"`
	Security      Security         `json:"security"`
	QueryMS       float64          `json:"query_ms"`
}

// Limits for Analyze.
type Limits struct {
	TopIPs, TopPaths, TopUAs, TopRefs, Threats int
}

// DefaultLimits mirrors the original Python dashboard.
var DefaultLimits = Limits{TopIPs: 50, TopPaths: 50, TopUAs: 30, TopRefs: 30, Threats: 100}

type partial struct {
	ip, path, ua, ref []uint32
	status            [1000]int64
	hod               [24]int64
	tl, tlErr         []int64
	threat            [8]int64
	total, bytes      int64
}

// Analyze aggregates all rows matching f.
func (ds *Dataset) Analyze(f Filter, lim Limits) *Stats {
	start := time.Now()
	ds.mu.RLock()
	defer ds.mu.RUnlock()

	c := ds.compile(f)
	st := &Stats{StatusCodes: map[string]int64{}, Security: Security{Stats: map[string]int64{}}}
	n := ds.cols.len()
	off := int64(ds.tzOffset)

	// Timeline range: the filter range clipped to the data.
	lo, hi := ds.minTS, ds.maxTS
	if f.From != 0 && f.From > lo {
		lo = f.From
	}
	if f.To != 0 && f.To < hi {
		hi = f.To
	}
	bucket := pickBucket(hi - lo)
	tlStart := floorDiv(lo+off, bucket)*bucket - off
	nb := 1
	if hi >= tlStart {
		nb = int((hi-tlStart)/bucket) + 1
	}

	if c.empty || n == 0 {
		st.Timeline = buildTimeline(tlStart, bucket, make([]int64, nb), make([]int64, nb), off)
		st.Security.TopThreats = []ThreatRow{}
		return finish(st, start)
	}

	nIP, nPath, nUA, nRef := ds.ip.Len(), ds.path.Len(), ds.ua.Len(), ds.ref.Len()
	parts := parallelCollect(n, func(lo, hi int) *partial {
		p := &partial{
			ip: make([]uint32, nIP), path: make([]uint32, nPath),
			ua: make([]uint32, nUA), ref: make([]uint32, nRef),
			tl: make([]int64, nb), tlErr: make([]int64, nb),
		}
		col := &ds.cols
		for i := lo; i < hi; i++ {
			if !c.match(i) {
				continue
			}
			ts := col.ts[i]
			s := col.status[i]
			p.total++
			p.bytes += col.bytes[i]
			p.ip[col.ip[i]]++
			p.path[col.path[i]]++
			p.ua[col.ua[i]]++
			p.ref[col.ref[i]]++
			p.status[s%1000]++
			p.hod[floorMod(ts+off, 86400)/3600]++
			if b := (ts - tlStart) / bucket; b >= 0 && b < int64(nb) {
				p.tl[b]++
				if s >= 400 {
					p.tlErr[b]++
				}
			}
			if m := c.threatMask(i); m != 0 {
				for bit := 0; bit < len(security.Kinds); bit++ {
					if m&(1<<bit) != 0 {
						p.threat[bit]++
					}
				}
			}
		}
		return p
	})

	// Reduce.
	acc := parts[0]
	for _, p := range parts[1:] {
		addU32(acc.ip, p.ip)
		addU32(acc.path, p.path)
		addU32(acc.ua, p.ua)
		addU32(acc.ref, p.ref)
		for i := range acc.status {
			acc.status[i] += p.status[i]
		}
		for i := range acc.hod {
			acc.hod[i] += p.hod[i]
		}
		for i := range acc.tl {
			acc.tl[i] += p.tl[i]
			acc.tlErr[i] += p.tlErr[i]
		}
		for i := range acc.threat {
			acc.threat[i] += p.threat[i]
		}
		acc.total += p.total
		acc.bytes += p.bytes
	}

	st.TotalRequests = acc.total
	st.TotalBytes = acc.bytes
	for _, v := range acc.ip {
		if v != 0 {
			st.UniqueUsers++
		}
	}
	for code, v := range acc.status {
		if v != 0 {
			st.StatusCodes[strconv.Itoa(code)] = v
		}
	}
	st.HourOfDay = acc.hod
	st.TopIPs = topN(acc.ip, ds.ip.Vals, lim.TopIPs)
	st.TopPaths = topN(acc.path, ds.path.Vals, lim.TopPaths)
	st.TopUAs = topN(acc.ua, ds.ua.Vals, lim.TopUAs)
	st.TopReferers = topN(acc.ref, ds.ref.Vals, lim.TopRefs)
	st.Timeline = buildTimeline(tlStart, bucket, acc.tl, acc.tlErr, off)
	for i, k := range security.Kinds {
		if acc.threat[i] != 0 {
			st.Security.Stats[k.Name] = acc.threat[i]
			st.Security.TotalThreats += acc.threat[i]
		}
	}
	st.Security.TopThreats = ds.recentThreats(c, lim.Threats)
	return finish(st, start)
}

func finish(st *Stats, start time.Time) *Stats {
	st.QueryMS = float64(time.Since(start).Microseconds()) / 1000
	return st
}

// recentThreats returns the newest threat occurrences (newest first).
func (ds *Dataset) recentThreats(c *compiled, limit int) []ThreatRow {
	out := []ThreatRow{}
	col := &ds.cols
	for i := col.len() - 1; i >= 0 && len(out) < limit; i-- {
		m := c.threatMask(i)
		if m == 0 || !c.match(i) {
			continue
		}
		for _, k := range security.Kinds {
			if m&k.Bit == 0 {
				continue
			}
			out = append(out, ThreatRow{
				Time: ds.formatTime(col.ts[i]), IP: ds.ip.Vals[col.ip[i]],
				Type: k.Name, Risk: k.Risk, Evidence: ds.evidence(i, k.Bit),
			})
		}
	}
	return out
}

// evidence returns the field of row i that triggered threat bit, preferring
// the request line, then the referer, then the user agent.
func (ds *Dataset) evidence(i int, bit uint8) string {
	col := &ds.cols
	switch {
	case ds.reqThreat[col.req[i]]&bit != 0:
		return truncate(ds.req.Vals[col.req[i]], 100)
	case ds.refThreat[col.ref[i]]&bit != 0:
		return "Referer: " + truncate(ds.ref.Vals[col.ref[i]], 100)
	default:
		return "UA: " + truncate(ds.ua.Vals[col.ua[i]], 100)
	}
}

// Row is one log line.
type Row struct {
	Index   int      `json:"index"`
	Time    string   `json:"time"`
	IP      string   `json:"ip"`
	Request string   `json:"request"`
	Status  int      `json:"status"`
	Bytes   int64    `json:"bytes"`
	Referer string   `json:"referer"`
	UA      string   `json:"user_agent"`
	Threats []string `json:"threats,omitempty"`
}

// Rows returns up to limit matching rows, newest first, with row index below
// before (before < 0 means from the end). next is the cursor for the
// following page, or -1 when there are no more rows.
func (ds *Dataset) Rows(f Filter, before, limit int) (rows []Row, next int) {
	ds.mu.RLock()
	defer ds.mu.RUnlock()
	c := ds.compile(f)
	rows = []Row{}
	n := ds.cols.len()
	if before < 0 || before > n {
		before = n
	}
	if c.empty {
		return rows, -1
	}
	col := &ds.cols
	i := before - 1
	for ; i >= 0 && len(rows) < limit; i-- {
		if !c.match(i) {
			continue
		}
		r := Row{
			Index: i, Time: ds.formatTime(col.ts[i]), IP: ds.ip.Vals[col.ip[i]],
			Request: ds.req.Vals[col.req[i]], Status: int(col.status[i]), Bytes: col.bytes[i],
			Referer: ds.ref.Vals[col.ref[i]], UA: ds.ua.Vals[col.ua[i]],
		}
		if m := c.threatMask(i); m != 0 {
			for _, k := range security.Kinds {
				if m&k.Bit != 0 {
					r.Threats = append(r.Threats, k.Name)
				}
			}
		}
		rows = append(rows, r)
	}
	// i is now the index after the last examined row; if anything older
	// remains, the next page starts there.
	if i < 0 {
		return rows, -1
	}
	return rows, i + 1
}

func (ds *Dataset) formatTime(ts int64) string {
	return time.Unix(ts, 0).In(time.FixedZone("", int(ds.tzOffset))).Format("2006-01-02 15:04:05")
}

// ---------------------------------------------------------------------------
// helpers

var buckets = []int64{60, 300, 600, 1800, 3600, 3 * 3600, 6 * 3600, 12 * 3600, 86400, 7 * 86400}

// pickBucket chooses a bucket size giving at most ~200 points.
func pickBucket(span int64) int64 {
	for _, b := range buckets {
		if span/b <= 200 {
			return b
		}
	}
	b := buckets[len(buckets)-1]
	for span/b > 200 {
		b *= 2
	}
	return b
}

func buildTimeline(start, bucket int64, req, errs []int64, off int64) Timeline {
	labels := make([]string, len(req))
	layout := "01/02 15:04"
	if bucket >= 86400 {
		layout = "2006-01-02"
	}
	z := time.FixedZone("", int(off))
	for i := range labels {
		labels[i] = time.Unix(start+int64(i)*bucket, 0).In(z).Format(layout)
	}
	return Timeline{BucketSec: bucket, Start: start, Labels: labels, Requests: req, Errors: errs}
}

func floorDiv(a, b int64) int64 {
	q := a / b
	if (a%b != 0) && ((a < 0) != (b < 0)) {
		q--
	}
	return q
}

func floorMod(a, b int64) int64 { return a - floorDiv(a, b)*b }

func addU32(dst, src []uint32) {
	for i, v := range src {
		dst[i] += v
	}
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}

type kvHeap []KV

func (h kvHeap) Len() int { return len(h) }
func (h kvHeap) Less(i, j int) bool {
	if h[i].Count != h[j].Count {
		return h[i].Count < h[j].Count
	}
	return h[i].Key > h[j].Key
}
func (h kvHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *kvHeap) Push(x any)   { *h = append(*h, x.(KV)) }
func (h *kvHeap) Pop() any {
	old := *h
	x := old[len(old)-1]
	*h = old[:len(old)-1]
	return x
}

func topN(counts []uint32, vals []string, n int) []KV {
	h := make(kvHeap, 0, n+1)
	for id, c := range counts {
		if c == 0 {
			continue
		}
		if len(h) < n {
			heap.Push(&h, KV{vals[id], int64(c)})
		} else if int64(c) > h[0].Count {
			h[0] = KV{vals[id], int64(c)}
			heap.Fix(&h, 0)
		}
	}
	out := []KV(h)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Key < out[j].Key
	})
	return out
}

func workerCount(n int) int {
	w := min(runtime.GOMAXPROCS(0), 8)
	if n < 50_000 {
		w = 1
	}
	return max(w, 1)
}

func parallelRange(n int, fn func(lo, hi int)) {
	w := workerCount(n)
	var wg sync.WaitGroup
	for k := range w {
		lo, hi := n*k/w, n*(k+1)/w
		wg.Add(1)
		go func() { defer wg.Done(); fn(lo, hi) }()
	}
	wg.Wait()
}

func parallelCollect[T any](n int, fn func(lo, hi int) T) []T {
	w := workerCount(n)
	out := make([]T, w)
	var wg sync.WaitGroup
	for k := range w {
		lo, hi := n*k/w, n*(k+1)/w
		wg.Add(1)
		go func() { defer wg.Done(); out[k] = fn(lo, hi) }()
	}
	wg.Wait()
	return out
}
