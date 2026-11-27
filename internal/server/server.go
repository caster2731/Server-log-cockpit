// Package server serves the dashboard UI and its JSON API.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"mime"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/caster2731/server-log-cockpit/internal/store"
	"github.com/caster2731/server-log-cockpit/web"
)

// Options configures the server.
type Options struct {
	// Root, when set, restricts readable log files to this directory tree.
	Root string
	// Loopback is true when the listener only accepts local connections;
	// the Host header is then checked to block DNS-rebinding attacks.
	Loopback bool
	Port     string
	Version  string
}

// Server is the HTTP handler.
type Server struct {
	opt  Options
	mgr  *store.Manager
	cfg  *config
	mux  *http.ServeMux
	root string
}

// New creates a server.
func New(opt Options) (*Server, error) {
	s := &Server{opt: opt, mgr: store.NewManager(3), cfg: loadConfig(), mux: http.NewServeMux()}
	if opt.Root != "" {
		r, err := filepath.Abs(opt.Root)
		if err != nil {
			return nil, err
		}
		s.root = r
	}
	static, err := fs.Sub(web.FS, "static")
	if err != nil {
		return nil, err
	}
	_ = mime.AddExtensionType(".js", "text/javascript; charset=utf-8")

	s.mux.HandleFunc("GET /{$}", s.index)
	s.mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))
	s.mux.HandleFunc("GET /api/config", s.getConfig)
	s.mux.HandleFunc("POST /api/analyze", s.analyze)
	s.mux.HandleFunc("POST /api/logs", s.logs)
	s.mux.HandleFunc("POST /api/ip_history", s.ipHistory)
	s.mux.HandleFunc("POST /api/blocklist", s.blocklist)
	s.mux.HandleFunc("GET /api/live", s.live)
	s.mux.HandleFunc("POST /api/dns_lookup", s.dnsLookup)
	s.mux.HandleFunc("POST /api/choose_file", s.chooseFile)
	return s, nil
}

// Manager exposes the dataset cache (used by the CLI report mode).
func (s *Server) Manager() *store.Manager { return s.mgr }

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.opt.Loopback && !s.allowedHost(r.Host) {
		http.Error(w, "forbidden host", http.StatusForbidden)
		return
	}
	if r.Method == http.MethodPost {
		ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if ct != "application/json" {
			// Forces a CORS preflight for cross-site requests, which we never answer.
			http.Error(w, "content type must be application/json", http.StatusUnsupportedMediaType)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	s.mux.ServeHTTP(w, r)
}

func (s *Server) allowedHost(host string) bool {
	h, port, err := net.SplitHostPort(host)
	if err != nil {
		h, port = host, ""
	}
	if port != "" && port != s.opt.Port {
		return false
	}
	switch strings.ToLower(h) {
	case "localhost", "127.0.0.1", "::1":
		return true
	}
	return false
}

func (s *Server) index(w http.ResponseWriter, r *http.Request) {
	b, err := web.FS.ReadFile("index.html")
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write(b)
}

func (s *Server) getConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{
		"last_log_path":   s.cfg.get().LastLogPath,
		"version":         s.opt.Version,
		"can_choose_file": canChooseFile(),
		"root":            filepath.ToSlash(s.root),
	})
}

// ---------------------------------------------------------------------------
// Request types

type filterReq struct {
	Filepath   string `json:"filepath"`
	FilterBots bool   `json:"filter_bots"`
	StartDate  string `json:"start_date"`
	EndDate    string `json:"end_date"`
	IP         string `json:"ip"`
	Path       string `json:"path"`
	UA         string `json:"ua"`
	Referer    string `json:"referer"`
	Status     string `json:"status"`
	Query      string `json:"q"`
	Before     *int   `json:"before"`
	Limit      int    `json:"limit"`
}

func (f *filterReq) toFilter(tzOffset int32) store.Filter {
	z := time.FixedZone("", int(tzOffset))
	return store.Filter{
		From:        parseLocal(f.StartDate, z, false),
		To:          parseLocal(f.EndDate, z, true),
		ExcludeBots: f.FilterBots,
		IP:          f.IP, Path: f.Path, UA: f.UA, Referer: f.Referer,
		Status: f.Status, Query: f.Query,
	}
}

// parseLocal parses an <input type="datetime-local"> value in the log's own
// timezone. End values include the whole minute.
func parseLocal(v string, z *time.Location, end bool) int64 {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	for _, layout := range []string{"2006-01-02T15:04:05", "2006-01-02T15:04", "2006-01-02"} {
		t, err := time.ParseInLocation(layout, v, z)
		if err != nil {
			continue
		}
		if end {
			switch layout {
			case "2006-01-02T15:04":
				t = t.Add(59 * time.Second)
			case "2006-01-02":
				t = t.Add(24*time.Hour - time.Second)
			}
		}
		return t.Unix()
	}
	return 0
}

func (s *Server) decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request: "+err.Error())
		return false
	}
	return true
}

// dataset resolves and loads the requested log file(s).
func (s *Server) dataset(w http.ResponseWriter, p string) (*store.Dataset, bool) {
	p = strings.TrimSpace(strings.Trim(strings.TrimSpace(p), `"`))
	if p == "" {
		writeErr(w, http.StatusBadRequest, "log file path is empty")
		return nil, false
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return nil, false
	}
	if s.root != "" {
		rel, err := filepath.Rel(s.root, abs)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			writeErr(w, http.StatusForbidden, "path is outside the allowed root")
			return nil, false
		}
	}
	ds, err := s.mgr.Get(abs)
	if err != nil {
		code := http.StatusInternalServerError
		if errors.Is(err, os.ErrNotExist) || strings.Contains(err.Error(), "no log files match") {
			code = http.StatusNotFound
		}
		writeErr(w, code, err.Error())
		return nil, false
	}
	s.cfg.setLastPath(p)
	return ds, true
}

// ---------------------------------------------------------------------------
// Handlers

func (s *Server) analyze(w http.ResponseWriter, r *http.Request) {
	var req filterReq
	if !s.decode(w, r, &req) {
		return
	}
	ds, ok := s.dataset(w, req.Filepath)
	if !ok {
		return
	}
	st := ds.Analyze(req.toFilter(ds.TZOffset()), store.DefaultLimits)
	writeJSON(w, 200, struct {
		*store.Stats
		Meta store.Info `json:"meta"`
	}{st, ds.Info()})
}

func (s *Server) logs(w http.ResponseWriter, r *http.Request) {
	var req filterReq
	if !s.decode(w, r, &req) {
		return
	}
	ds, ok := s.dataset(w, req.Filepath)
	if !ok {
		return
	}
	before := -1
	if req.Before != nil {
		before = *req.Before
	}
	limit := req.Limit
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	rows, next := ds.Rows(req.toFilter(ds.TZOffset()), before, limit)
	writeJSON(w, 200, map[string]any{"rows": rows, "next": next})
}

// blocklist returns IPs that look like attackers, for exporting deny rules.
func (s *Server) blocklist(w http.ResponseWriter, r *http.Request) {
	var req filterReq
	if !s.decode(w, r, &req) {
		return
	}
	ds, ok := s.dataset(w, req.Filepath)
	if !ok {
		return
	}
	limit := req.Limit
	if limit <= 0 || limit > 2000 {
		limit = 500
	}
	writeJSON(w, 200, map[string]any{"suspects": ds.Suspects(req.toFilter(ds.TZOffset()), limit)})
}

func (s *Server) ipHistory(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Filepath string `json:"filepath"`
		IP       string `json:"ip"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	if req.IP == "" {
		writeErr(w, http.StatusBadRequest, "no IP provided")
		return
	}
	ds, ok := s.dataset(w, req.Filepath)
	if !ok {
		return
	}
	const limit = 2000
	rows, next := ds.Rows(store.Filter{IP: req.IP}, -1, limit)
	// Chronological order, like the original tool.
	for i, j := 0, len(rows)-1; i < j; i, j = i+1, j-1 {
		rows[i], rows[j] = rows[j], rows[i]
	}
	writeJSON(w, 200, map[string]any{"ip": req.IP, "history": rows, "truncated": next >= 0})
}

// live streams newly appended log lines as Server-Sent Events.
func (s *Server) live(w http.ResponseWriter, r *http.Request) {
	ds, ok := s.dataset(w, r.URL.Query().Get("path"))
	if !ok {
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, 500, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")

	_, seq := ds.RecentSince(-1)
	version := ds.Version()
	fmt.Fprint(w, ": connected\n\n")
	flusher.Flush()

	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	keepAlive := time.NewTicker(20 * time.Second)
	defer keepAlive.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-keepAlive.C:
			fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		case <-tick.C:
			if _, _, err := ds.Refresh(); err != nil {
				sendEvent(w, "error", map[string]string{"error": err.Error()})
				flusher.Flush()
				continue
			}
			v := ds.Version()
			if v == version {
				continue
			}
			version = v
			var lines []string
			lines, seq = ds.RecentSince(seq)
			sendEvent(w, "update", map[string]any{"lines": lines, "rows": ds.Info().Rows})
			flusher.Flush()
		}
	}
}

func sendEvent(w http.ResponseWriter, event string, v any) {
	b, _ := json.Marshal(v)
	fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, b)
}

func (s *Server) dnsLookup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IP string `json:"ip"`
	}
	if !s.decode(w, r, &req) {
		return
	}
	if net.ParseIP(req.IP) == nil {
		writeErr(w, http.StatusBadRequest, "invalid IP")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	names, err := net.DefaultResolver.LookupAddr(ctx, req.IP)
	host := "Unknown (Lookup Failed)"
	if err == nil && len(names) > 0 {
		host = strings.TrimSuffix(names[0], ".")
	}
	writeJSON(w, 200, map[string]string{"ip": req.IP, "hostname": host})
}

func (s *Server) chooseFile(w http.ResponseWriter, r *http.Request) {
	p, err := chooseFile(r.Context())
	if errors.Is(err, errDialogOpen) {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		writeErr(w, http.StatusNotImplemented, err.Error())
		return
	}
	if p == "" {
		writeJSON(w, 200, map[string]any{"path": nil})
		return
	}
	writeJSON(w, 200, map[string]any{"path": filepath.ToSlash(p)})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("write response: %v", err)
	}
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
