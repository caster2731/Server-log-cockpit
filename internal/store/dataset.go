// Package store keeps parsed access logs in memory as dictionary-encoded
// columns, so a log file is parsed once and every filter/drill-down after
// that is a fast in-memory scan. Growing files are ingested incrementally.
package store

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/caster2731/server-log-cockpit/internal/logparse"
	"github.com/caster2731/server-log-cockpit/internal/security"
)

const (
	blockSize   = 4 << 20 // bytes per parse chunk
	maxTailKeep = 200     // raw lines kept for the live view per refresh
	headerProbe = 512     // bytes compared to detect log rotation
)

// Dict interns strings and hands out dense uint32 ids.
type Dict struct {
	m    map[string]uint32
	Vals []string
}

func newDict() *Dict { return &Dict{m: make(map[string]uint32)} }

func (d *Dict) intern(s string) (id uint32, isNew bool) {
	if id, ok := d.m[s]; ok {
		return id, false
	}
	id = uint32(len(d.Vals))
	d.Vals = append(d.Vals, s)
	d.m[s] = id
	return id, true
}

// Lookup returns the id of s.
func (d *Dict) Lookup(s string) (uint32, bool) {
	id, ok := d.m[s]
	return id, ok
}

// Len returns the number of distinct values.
func (d *Dict) Len() int { return len(d.Vals) }

// columns holds one entry per log line.
type columns struct {
	ts     []int64
	ip     []uint32
	req    []uint32
	path   []uint32
	ua     []uint32
	ref    []uint32
	status []uint16
	bytes  []int64
}

func (c *columns) len() int { return len(c.ts) }

type source struct {
	path    string
	gz      bool
	size    int64
	modTime time.Time
	offset  int64 // bytes consumed (plain files only)
	header  []byte
}

// Dataset is the in-memory form of one log file or glob pattern.
type Dataset struct {
	Pattern string

	refreshMu sync.Mutex // serialises Refresh

	mu      sync.RWMutex // guards everything below
	sources []*source
	cols    columns
	ip      *Dict
	req     *Dict
	path    *Dict
	ua      *Dict
	ref     *Dict

	// Per-dictionary-entry attributes.
	uaBot     []bool
	uaThreat  []uint8
	reqThreat []uint8
	refThreat []uint8

	tzOffset int32
	tzSet    bool
	minTS    int64
	maxTS    int64
	skipped  int64
	loadDur  time.Duration

	recent    []string // recently appended raw lines (live view)
	recentSeq int64    // total lines ever added to recent
	version   int64    // bumped on every change

	searchMu    sync.Mutex
	searchQ     string
	searchLen   int
	searchMatch []bool
}

// Open resolves pattern (a file path or a glob such as "access.log*") and
// loads every matching file. Gzip files (".gz") are decompressed on the fly.
func Open(pattern string) (*Dataset, error) {
	ds := &Dataset{Pattern: pattern}
	if err := ds.reload(); err != nil {
		return nil, err
	}
	return ds, nil
}

func resolve(pattern string) ([]*source, error) {
	var paths []string
	if strings.ContainsAny(pattern, "*?[") {
		m, err := filepath.Glob(pattern)
		if err != nil {
			return nil, err
		}
		paths = m
	} else {
		paths = []string{pattern}
	}
	var srcs []*source
	for _, p := range paths {
		fi, err := os.Stat(p)
		if err != nil {
			if len(paths) == 1 {
				return nil, err
			}
			continue
		}
		if fi.IsDir() {
			continue
		}
		srcs = append(srcs, &source{
			path:    p,
			gz:      strings.HasSuffix(strings.ToLower(p), ".gz"),
			size:    fi.Size(),
			modTime: fi.ModTime(),
		})
	}
	if len(srcs) == 0 {
		return nil, fmt.Errorf("no log files match %q", pattern)
	}
	// Oldest first, so rows end up roughly in chronological order
	// (access.log.2.gz, access.log.1, access.log).
	sort.SliceStable(srcs, func(i, j int) bool { return srcs[i].modTime.Before(srcs[j].modTime) })
	return srcs, nil
}

// reload discards everything and parses all sources from scratch.
func (ds *Dataset) reload() error {
	srcs, err := resolve(ds.Pattern)
	if err != nil {
		return err
	}
	start := time.Now()

	ds.mu.Lock()
	defer ds.mu.Unlock()
	ds.sources = srcs
	ds.cols = columns{}
	ds.ip, ds.req, ds.path, ds.ua, ds.ref = newDict(), newDict(), newDict(), newDict(), newDict()
	ds.uaBot, ds.uaThreat, ds.reqThreat, ds.refThreat = nil, nil, nil, nil
	ds.tzSet, ds.tzOffset = false, 0
	ds.minTS, ds.maxTS = 0, 0
	ds.skipped = 0

	for _, s := range srcs {
		if err := ds.loadSource(s); err != nil {
			return fmt.Errorf("%s: %w", s.path, err)
		}
	}
	ds.loadDur = time.Since(start)
	ds.version++
	return nil
}

func (ds *Dataset) loadSource(s *source) error {
	f, err := os.Open(s.path)
	if err != nil {
		return err
	}
	defer f.Close()
	s.header = readHeader(f)
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	var r io.Reader = f
	if s.gz {
		zr, err := gzip.NewReader(bufio.NewReaderSize(f, 1<<20))
		if err != nil {
			return err
		}
		defer zr.Close()
		r = zr
	}
	consumed, _, err := ds.ingest(r, s.gz, false)
	if err != nil {
		return err
	}
	if !s.gz {
		s.offset = consumed
	}
	return nil
}

func readHeader(f *os.File) []byte {
	buf := make([]byte, headerProbe)
	n, _ := io.ReadFull(f, buf)
	return buf[:n]
}

// Refresh picks up changes on disk. Appended lines of plain files are parsed
// incrementally; rotation, truncation, new files or changed gzip files cause
// a full reload. It returns the raw lines that were appended (at most
// maxTailKeep) and whether anything changed.
func (ds *Dataset) Refresh() (newLines []string, changed bool, err error) {
	ds.refreshMu.Lock()
	defer ds.refreshMu.Unlock()

	srcs, err := resolve(ds.Pattern)
	if err != nil {
		return nil, false, err
	}

	ds.mu.RLock()
	old := ds.sources
	ds.mu.RUnlock()

	if needsReload(old, srcs) {
		return nil, true, ds.reload()
	}

	type growth struct {
		src     *source
		newSize int64
	}
	var grown []growth
	for i, s := range old {
		n := srcs[i]
		if s.gz || n.size == s.offset {
			continue
		}
		grown = append(grown, growth{s, n.size})
	}
	if len(grown) == 0 {
		return nil, false, nil
	}

	ds.mu.Lock()
	defer ds.mu.Unlock()
	for _, g := range grown {
		lines, err := ds.appendSource(g.src)
		if err != nil {
			return nil, true, err
		}
		newLines = append(newLines, lines...)
	}
	if len(newLines) > maxTailKeep {
		newLines = newLines[len(newLines)-maxTailKeep:]
	}
	ds.recent = append(ds.recent, newLines...)
	ds.recentSeq += int64(len(newLines))
	ds.version++
	if len(ds.recent) > 2*maxTailKeep {
		ds.recent = append([]string(nil), ds.recent[len(ds.recent)-maxTailKeep:]...)
	}
	return newLines, true, nil
}

// RecentSince returns raw lines appended after sequence number seq (as
// returned by a previous call). Pass seq < 0 to just obtain the current
// sequence number.
func (ds *Dataset) RecentSince(seq int64) ([]string, int64) {
	ds.mu.RLock()
	defer ds.mu.RUnlock()
	if seq < 0 || seq >= ds.recentSeq {
		return nil, ds.recentSeq
	}
	n := min(int(ds.recentSeq-seq), len(ds.recent))
	return append([]string(nil), ds.recent[len(ds.recent)-n:]...), ds.recentSeq
}

func needsReload(old, cur []*source) bool {
	if len(old) != len(cur) {
		return true
	}
	byPath := make(map[string]*source, len(cur))
	for _, c := range cur {
		byPath[c.path] = c
	}
	for i, o := range old {
		c := byPath[o.path]
		if c == nil {
			return true
		}
		cur[i] = c // align order with old
		if o.gz {
			if c.size != o.size || !c.modTime.Equal(o.modTime) {
				return true
			}
			continue
		}
		if c.size < o.offset {
			return true // truncated / rotated
		}
		if !headerMatches(o) {
			return true // replaced by a different file that is already larger
		}
	}
	return false
}

func headerMatches(s *source) bool {
	f, err := os.Open(s.path)
	if err != nil {
		return false
	}
	defer f.Close()
	h := readHeader(f)
	n := min(len(h), len(s.header))
	return bytes.Equal(h[:n], s.header[:n])
}

// appendSource parses bytes added to a plain file since the last read.
// Caller holds ds.mu.
func (ds *Dataset) appendSource(s *source) ([]string, error) {
	f, err := os.Open(s.path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if _, err := f.Seek(s.offset, io.SeekStart); err != nil {
		return nil, err
	}
	consumed, tail, err := ds.ingest(f, false, true)
	if err != nil {
		return nil, err
	}
	s.offset += consumed
	if fi, err := f.Stat(); err == nil {
		s.size, s.modTime = fi.Size(), fi.ModTime()
	}
	if len(s.header) < headerProbe {
		if _, err := f.Seek(0, io.SeekStart); err == nil {
			s.header = readHeader(f)
		}
	}
	return tail, nil
}

// ---------------------------------------------------------------------------
// Parallel ingest pipeline: reader -> N parse workers -> ordered merge.

type localDict struct {
	m    map[string]uint32
	vals []string
}

func (d *localDict) intern(b []byte) uint32 {
	if id, ok := d.m[string(b)]; ok {
		return id
	}
	s := string(b)
	id := uint32(len(d.vals))
	d.vals = append(d.vals, s)
	d.m[s] = id
	return id
}

type chunk struct {
	seq  int
	data []byte
}

type chunkResult struct {
	seq                    int
	ip, req, path, ua, ref localDict
	reqThreat              []uint8
	uaThreat               []uint8
	refThreat              []uint8
	uaBot                  []bool
	cols                   columns
	skipped                int64
	tz                     int32
	tzSet                  bool
	tail                   []string
}

func newLocal() localDict { return localDict{m: make(map[string]uint32)} }

func parseChunk(c chunk, keepTail bool) *chunkResult {
	r := &chunkResult{seq: c.seq, ip: newLocal(), req: newLocal(), path: newLocal(), ua: newLocal(), ref: newLocal()}
	est := bytes.Count(c.data, []byte{'\n'}) + 1
	r.cols = columns{
		ts: make([]int64, 0, est), ip: make([]uint32, 0, est), req: make([]uint32, 0, est),
		path: make([]uint32, 0, est), ua: make([]uint32, 0, est), ref: make([]uint32, 0, est),
		status: make([]uint16, 0, est), bytes: make([]int64, 0, est),
	}
	var tc logparse.TimeCache
	var e logparse.Entry
	data := c.data
	for len(data) > 0 {
		var line []byte
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			line, data = data[:i], data[i+1:]
		} else {
			line, data = data, nil
		}
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		if !logparse.Parse(line, &e, &tc) {
			r.skipped++
			continue
		}
		if !r.tzSet {
			r.tz, r.tzSet = e.Offset, true
		}
		nReq := len(r.req.vals)
		reqID := r.req.intern(e.Request)
		if len(r.req.vals) > nReq {
			r.reqThreat = append(r.reqThreat, security.CheckRequest(r.req.vals[reqID]))
		}
		nUA := len(r.ua.vals)
		uaID := r.ua.intern(e.UA)
		if len(r.ua.vals) > nUA {
			s := r.ua.vals[uaID]
			r.uaThreat = append(r.uaThreat, security.CheckUA(s))
			r.uaBot = append(r.uaBot, security.IsBot(s))
		}
		r.cols.ts = append(r.cols.ts, e.Time)
		r.cols.ip = append(r.cols.ip, r.ip.intern(e.IP))
		r.cols.req = append(r.cols.req, reqID)
		r.cols.path = append(r.cols.path, r.path.intern(logparse.ExtractPath(e.Request)))
		r.cols.ua = append(r.cols.ua, uaID)
		nRef := len(r.ref.vals)
		refID := r.ref.intern(e.Referer)
		if len(r.ref.vals) > nRef {
			r.refThreat = append(r.refThreat, security.CheckReferer(r.ref.vals[refID]))
		}
		r.cols.ref = append(r.cols.ref, refID)
		r.cols.status = append(r.cols.status, uint16(e.Status))
		r.cols.bytes = append(r.cols.bytes, e.Bytes)
		if keepTail {
			r.tail = append(r.tail, string(line))
			if len(r.tail) > 2*maxTailKeep {
				r.tail = append(r.tail[:0], r.tail[len(r.tail)-maxTailKeep:]...)
			}
		}
	}
	return r
}

// ingest parses r and appends the rows. When final is false an unterminated
// last line is left unconsumed (it may still be being written). Caller holds
// ds.mu for writing.
func (ds *Dataset) ingest(r io.Reader, final, keepTail bool) (consumed int64, tail []string, err error) {
	workers := min(runtime.GOMAXPROCS(0), 8)
	chunks := make(chan chunk, workers)
	results := make(chan *chunkResult, workers)

	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for c := range chunks {
				results <- parseChunk(c, keepTail)
			}
		}()
	}

	readErr := make(chan error, 1)
	go func() {
		defer close(chunks)
		var carry []byte
		seq := 0
		for {
			buf := make([]byte, len(carry)+blockSize)
			copy(buf, carry)
			n, err := io.ReadFull(r, buf[len(carry):])
			buf = buf[:len(carry)+n]
			eof := err == io.EOF || err == io.ErrUnexpectedEOF
			if err != nil && !eof {
				readErr <- err
				return
			}
			cut := bytes.LastIndexByte(buf, '\n') + 1
			if eof && final {
				cut = len(buf)
			}
			carry = append([]byte(nil), buf[cut:]...)
			if cut > 0 {
				consumed += int64(cut)
				chunks <- chunk{seq: seq, data: buf[:cut]}
				seq++
			}
			if eof {
				readErr <- nil
				return
			}
		}
	}()

	go func() {
		wg.Wait()
		close(results)
	}()

	pending := make(map[int]*chunkResult)
	next := 0
	for res := range results {
		pending[res.seq] = res
		for {
			cr, ok := pending[next]
			if !ok {
				break
			}
			delete(pending, next)
			ds.merge(cr)
			if keepTail {
				tail = append(tail, cr.tail...)
				if len(tail) > maxTailKeep {
					tail = tail[len(tail)-maxTailKeep:]
				}
			}
			next++
		}
	}
	if err := <-readErr; err != nil {
		return 0, nil, err
	}
	return consumed, tail, nil
}

func remap(global *Dict, local *localDict, onNew func(localID int)) []uint32 {
	m := make([]uint32, len(local.vals))
	for i, s := range local.vals {
		id, isNew := global.intern(s)
		if isNew && onNew != nil {
			onNew(i)
		}
		m[i] = id
	}
	return m
}

func (ds *Dataset) merge(cr *chunkResult) {
	ds.skipped += cr.skipped
	if !ds.tzSet && cr.tzSet {
		ds.tzOffset, ds.tzSet = cr.tz, true
	}
	ipM := remap(ds.ip, &cr.ip, nil)
	pathM := remap(ds.path, &cr.path, nil)
	refM := remap(ds.ref, &cr.ref, func(i int) { ds.refThreat = append(ds.refThreat, cr.refThreat[i]) })
	reqM := remap(ds.req, &cr.req, func(i int) { ds.reqThreat = append(ds.reqThreat, cr.reqThreat[i]) })
	uaM := remap(ds.ua, &cr.ua, func(i int) {
		ds.uaThreat = append(ds.uaThreat, cr.uaThreat[i])
		ds.uaBot = append(ds.uaBot, cr.uaBot[i])
	})

	c := &ds.cols
	for i, t := range cr.cols.ts {
		if c.len() == 0 && i == 0 {
			ds.minTS, ds.maxTS = t, t
		}
		ds.minTS = min(ds.minTS, t)
		ds.maxTS = max(ds.maxTS, t)
		c.ip = append(c.ip, ipM[cr.cols.ip[i]])
		c.req = append(c.req, reqM[cr.cols.req[i]])
		c.path = append(c.path, pathM[cr.cols.path[i]])
		c.ua = append(c.ua, uaM[cr.cols.ua[i]])
		c.ref = append(c.ref, refM[cr.cols.ref[i]])
	}
	c.ts = append(c.ts, cr.cols.ts...)
	c.status = append(c.status, cr.cols.status...)
	c.bytes = append(c.bytes, cr.cols.bytes...)
}

// Info describes the dataset as a whole.
type Info struct {
	Pattern  string   `json:"pattern"`
	Files    []string `json:"files"`
	Rows     int      `json:"rows"`
	Skipped  int64    `json:"skipped_lines"`
	FirstTS  int64    `json:"first_ts"`
	LastTS   int64    `json:"last_ts"`
	TZOffset int32    `json:"tz_offset"`
	LoadMS   float64  `json:"load_ms"`
}

// Info returns summary information about the dataset.
func (ds *Dataset) Info() Info {
	ds.mu.RLock()
	defer ds.mu.RUnlock()
	files := make([]string, len(ds.sources))
	for i, s := range ds.sources {
		files[i] = filepath.ToSlash(s.path)
	}
	return Info{
		Pattern: ds.Pattern, Files: files, Rows: ds.cols.len(), Skipped: ds.skipped,
		FirstTS: ds.minTS, LastTS: ds.maxTS, TZOffset: ds.tzOffset,
		LoadMS: float64(ds.loadDur.Microseconds()) / 1000,
	}
}

// Version changes whenever rows are added or the dataset is reloaded.
func (ds *Dataset) Version() int64 {
	ds.mu.RLock()
	defer ds.mu.RUnlock()
	return ds.version
}

// TZOffset returns the timezone offset (seconds) found in the log.
func (ds *Dataset) TZOffset() int32 {
	ds.mu.RLock()
	defer ds.mu.RUnlock()
	return ds.tzOffset
}
