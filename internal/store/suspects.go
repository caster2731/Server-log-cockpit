package store

import (
	"net"
	"sort"

	"github.com/caster2731/server-log-cockpit/internal/security"
)

// Suspect is an IP address that looks like an attacker or scanner.
type Suspect struct {
	IP           string   `json:"ip"`
	Score        float64  `json:"score"`
	Recommended  bool     `json:"recommended"`
	Reasons      []string `json:"reasons"`
	Kinds        []string `json:"kinds"`
	MaxRisk      string   `json:"max_risk"`
	Requests     int64    `json:"requests"`
	ThreatHits   int64    `json:"threat_hits"`
	ClientErrors int64    `json:"client_errors"`
	FirstSeen    string   `json:"first_seen"`
	LastSeen     string   `json:"last_seen"`
	Evidence     string   `json:"evidence"`
}

// Reason codes (translated by the UI).
const (
	ReasonHighRisk  = "high_risk"  // at least one high-risk attack
	ReasonRepeated  = "repeated"   // several medium-risk hits
	ReasonErrorScan = "error_scan" // mostly 4xx responses: path scanning
	ReasonProbing   = "probing"    // many exploit probes (e.g. wp-login.php on any site)
)

// Thresholds for recommending a block.
const (
	minMediumHits   = 3
	minLowHits      = 10
	minScanRequests = 20
	scanErrorRatio  = 0.8
	listErrorRatio  = 0.5
)

type ipAgg struct {
	reqs, errs, high, med, low []uint32
	mask                       []uint8
	first, last                []int64
	lastThreatRow              []int32
}

// Suspects scores client IPs matching f by the attacks and error responses
// they produced and returns the most suspicious ones (highest score first).
// Private and loopback addresses, and values that are not IP addresses, are
// never listed.
func (ds *Dataset) Suspects(f Filter, limit int) []Suspect {
	ds.mu.RLock()
	defer ds.mu.RUnlock()
	c := ds.compile(f)
	out := []Suspect{}
	n := ds.cols.len()
	if c.empty || n == 0 {
		return out
	}
	highM, medM, lowM := security.RiskMask(security.High), security.RiskMask(security.Medium), security.RiskMask(security.Low)
	nIP := ds.ip.Len()

	parts := parallelCollect(n, func(lo, hi int) *ipAgg {
		a := &ipAgg{
			reqs: make([]uint32, nIP), errs: make([]uint32, nIP),
			high: make([]uint32, nIP), med: make([]uint32, nIP), low: make([]uint32, nIP),
			mask: make([]uint8, nIP), first: make([]int64, nIP), last: make([]int64, nIP),
			lastThreatRow: make([]int32, nIP),
		}
		for i := range a.lastThreatRow {
			a.lastThreatRow[i] = -1
		}
		col := &ds.cols
		for i := lo; i < hi; i++ {
			if !c.match(i) {
				continue
			}
			ip := col.ip[i]
			ts := col.ts[i]
			if a.reqs[ip] == 0 || ts < a.first[ip] {
				a.first[ip] = ts
			}
			if ts > a.last[ip] {
				a.last[ip] = ts
			}
			a.reqs[ip]++
			if s := col.status[i]; s >= 400 && s < 500 {
				a.errs[ip]++
			}
			m := c.threatMask(i)
			if m == 0 {
				continue
			}
			a.mask[ip] |= m
			a.lastThreatRow[ip] = int32(i)
			switch {
			case m&highM != 0:
				a.high[ip]++
			case m&medM != 0:
				a.med[ip]++
			case m&lowM != 0:
				a.low[ip]++
			}
		}
		return a
	})

	acc := parts[0]
	for _, p := range parts[1:] {
		for ip := range nIP {
			if p.reqs[ip] == 0 {
				continue
			}
			if acc.reqs[ip] == 0 || p.first[ip] < acc.first[ip] {
				acc.first[ip] = p.first[ip]
			}
			acc.last[ip] = max(acc.last[ip], p.last[ip])
			acc.reqs[ip] += p.reqs[ip]
			acc.errs[ip] += p.errs[ip]
			acc.high[ip] += p.high[ip]
			acc.med[ip] += p.med[ip]
			acc.low[ip] += p.low[ip]
			acc.mask[ip] |= p.mask[ip]
			// Shards are in row order, so a later shard has the newer row.
			if p.lastThreatRow[ip] >= 0 {
				acc.lastThreatRow[ip] = p.lastThreatRow[ip]
			}
		}
	}

	for id := range nIP {
		reqs := int64(acc.reqs[id])
		if reqs == 0 {
			continue
		}
		hits := int64(acc.high[id] + acc.med[id] + acc.low[id])
		errs := int64(acc.errs[id])
		errRatio := float64(errs) / float64(reqs)
		scanLike := reqs >= minScanRequests && errRatio >= listErrorRatio
		if hits == 0 && !scanLike {
			continue
		}
		ipStr := ds.ip.Vals[id]
		addr := net.ParseIP(ipStr)
		if addr == nil || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsUnspecified() {
			continue
		}

		s := Suspect{
			IP: ipStr, Requests: reqs, ThreatHits: hits, ClientErrors: errs,
			FirstSeen: ds.formatTime(acc.first[id]), LastSeen: ds.formatTime(acc.last[id]),
			Reasons: []string{}, Kinds: []string{},
		}
		s.Score = float64(acc.high[id])*10 + float64(acc.med[id])*3 + float64(acc.low[id]) + float64(errs)*0.1
		for _, k := range security.Kinds {
			if acc.mask[id]&k.Bit != 0 {
				s.Kinds = append(s.Kinds, k.Name)
			}
		}
		switch {
		case acc.high[id] > 0:
			s.MaxRisk = security.High
		case acc.med[id] > 0:
			s.MaxRisk = security.Medium
		case acc.low[id] > 0:
			s.MaxRisk = security.Low
		}
		if acc.high[id] > 0 {
			s.Reasons = append(s.Reasons, ReasonHighRisk)
		}
		if acc.med[id] >= minMediumHits {
			s.Reasons = append(s.Reasons, ReasonRepeated)
		}
		if acc.low[id] >= minLowHits {
			s.Reasons = append(s.Reasons, ReasonProbing)
		}
		if reqs >= minScanRequests && errRatio >= scanErrorRatio {
			s.Reasons = append(s.Reasons, ReasonErrorScan)
		}
		s.Recommended = len(s.Reasons) > 0
		if row := acc.lastThreatRow[id]; row >= 0 {
			m := ds.reqThreat[ds.cols.req[row]] | ds.uaThreat[ds.cols.ua[row]] | ds.refThreat[ds.cols.ref[row]]
			for _, k := range security.Kinds {
				if m&k.Bit != 0 {
					s.Evidence = ds.evidence(int(row), k.Bit)
					break
				}
			}
		}
		out = append(out, s)
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].IP < out[j].IP
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}
