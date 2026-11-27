// Command logcockpit is a fast nginx access log analyzer with a web dashboard.
//
//	logcockpit                       start the dashboard on http://127.0.0.1:8989
//	logcockpit -addr :8989 -root /var/log/nginx
//	                                 listen on all interfaces (requires -root)
//	logcockpit -report access.log    print a summary to the terminal and exit
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/caster2731/server-log-cockpit/internal/server"
	"github.com/caster2731/server-log-cockpit/internal/store"
)

var version = "dev"

func main() {
	addr := flag.String("addr", "127.0.0.1:8989", "listen address")
	root := flag.String("root", "", "only allow log files under this directory (required when listening on a non-loopback address)")
	open := flag.Bool("open", true, "open the dashboard in the default browser")
	report := flag.String("report", "", "analyze this log file (or glob), print a summary and exit")
	verbose := flag.Bool("v", false, "log every HTTP request")
	flag.Parse()

	if *report != "" {
		if err := runReport(*report); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
		return
	}

	host, port, err := net.SplitHostPort(*addr)
	if err != nil {
		log.Fatalf("invalid -addr %q: %v", *addr, err)
	}
	loopback := isLoopback(host)
	if !loopback && *root == "" {
		log.Fatalf("listening on %s exposes your files to the network; pass -root <log directory> to restrict access", *addr)
	}

	srv, err := server.New(server.Options{Root: *root, Loopback: loopback, Port: port, Version: version})
	if err != nil {
		log.Fatal(err)
	}
	url := "http://" + displayHost(host) + ":" + port + "/"
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		// Started twice (e.g. double-clicked again): reuse the running instance.
		if loopback && alreadyRunning(url) {
			log.Printf("Server Log Cockpit is already running at %s", url)
			if *open {
				if err := server.OpenBrowser(url); err != nil {
					log.Printf("could not open the browser (%v); open %s manually", err, url)
				}
				time.Sleep(3 * time.Second) // let the window be brought to front
			}
			return
		}
		log.Fatal(err)
	}
	log.Printf("Server Log Cockpit %s listening on %s", version, url)
	if *open && loopback {
		if err := server.OpenBrowser(url); err != nil {
			log.Printf("could not open the browser (%v); open %s manually", err, url)
		}
	}
	var h http.Handler = srv
	if *verbose {
		h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			log.Printf("%s %s %s ua=%q", r.RemoteAddr, r.Method, r.URL.RequestURI(), r.UserAgent())
			srv.ServeHTTP(w, r)
		})
	}
	hs := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(hs.Serve(ln))
}

// alreadyRunning reports whether a Server Log Cockpit instance answers at url.
func alreadyRunning(url string) bool {
	c := &http.Client{Timeout: 2 * time.Second}
	resp, err := c.Get(url + "api/config")
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	var cfg struct {
		Version *string `json:"version"`
	}
	return resp.StatusCode == http.StatusOK && json.NewDecoder(resp.Body).Decode(&cfg) == nil && cfg.Version != nil
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func displayHost(host string) string {
	if host == "" || host == "0.0.0.0" || host == "::" {
		return "localhost"
	}
	if strings.Contains(host, ":") {
		return "[" + host + "]"
	}
	return host
}

func runReport(pattern string) error {
	t0 := time.Now()
	ds, err := store.Open(pattern)
	if err != nil {
		return err
	}
	load := time.Since(t0)
	st := ds.Analyze(store.Filter{}, store.Limits{TopIPs: 10, TopPaths: 10, TopUAs: 5, TopRefs: 5, Threats: 0})
	info := ds.Info()

	fmt.Printf("Files            %s\n", strings.Join(info.Files, ", "))
	fmt.Printf("Lines parsed     %d (skipped %d)\n", info.Rows, info.Skipped)
	fmt.Printf("Load / query     %v / %.1fms\n", load.Round(time.Millisecond), st.QueryMS)
	fmt.Printf("Requests (PV)    %d\n", st.TotalRequests)
	fmt.Printf("Unique IPs (UU)  %d\n", st.UniqueUsers)
	fmt.Printf("Transfer         %.2f MB\n", float64(st.TotalBytes)/(1<<20))
	fmt.Printf("Threats          %d %v\n", st.Security.TotalThreats, st.Security.Stats)
	fmt.Println("\nStatus codes")
	for code, n := range st.StatusCodes {
		fmt.Printf("  %s  %d\n", code, n)
	}
	fmt.Println("\nTop paths")
	for i, kv := range st.TopPaths {
		fmt.Printf("  %2d. %8d  %s\n", i+1, kv.Count, kv.Key)
	}
	fmt.Println("\nTop IPs")
	for i, kv := range st.TopIPs {
		fmt.Printf("  %2d. %8d  %s\n", i+1, kv.Count, kv.Key)
	}
	return nil
}
