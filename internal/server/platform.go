package server

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------------------
// Native file dialog

const psDialog = `
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Add-Type -AssemblyName System.Windows.Forms
$owner = New-Object System.Windows.Forms.Form -Property @{TopMost = $true; ShowInTaskbar = $false}
$d = New-Object System.Windows.Forms.OpenFileDialog
$d.Title = 'Select Access Log'
$d.Filter = 'Log files (*.log;*.gz)|*.log;*.log.*;*.gz|All files (*.*)|*.*'
if ($d.ShowDialog($owner) -eq [System.Windows.Forms.DialogResult]::OK) { $d.FileName }
$owner.Dispose()
`

func canChooseFile() bool {
	switch runtime.GOOS {
	case "windows", "darwin":
		return true
	case "linux":
		_, err := exec.LookPath("zenity")
		return err == nil && os.Getenv("DISPLAY")+os.Getenv("WAYLAND_DISPLAY") != ""
	}
	return false
}

var dialogMu sync.Mutex

// chooseFile opens the OS file picker on the machine running the server.
// It returns "" when the user cancels.
func chooseFile(ctx context.Context) (string, error) {
	if !canChooseFile() {
		return "", errors.New("file dialog is not available on this system; type the path instead")
	}
	dialogMu.Lock()
	defer dialogMu.Unlock()
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-STA", "-Command", psDialog)
	case "darwin":
		cmd = exec.CommandContext(ctx, "osascript", "-e", `POSIX path of (choose file with prompt "Select Access Log")`)
	default:
		cmd = exec.CommandContext(ctx, "zenity", "--file-selection", "--title=Select Access Log")
	}
	out, err := cmd.Output()
	p := strings.TrimSpace(string(out))
	if err != nil && p == "" {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return "", nil // cancelled
		}
		return "", err
	}
	return p, nil
}

// PageTitle is the dashboard's <title>; browser windows showing it start with it.
const PageTitle = "Server Log Cockpit"

// OpenBrowser opens url in the default browser. On Windows it then brings the
// browser window to the front: when started from a terminal that did not
// receive the user's last input, Windows otherwise opens the tab behind other
// windows.
func OpenBrowser(url string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() {
		_ = cmd.Wait()
		bringToFront(PageTitle, 8*time.Second)
	}()
	return nil
}

// ---------------------------------------------------------------------------
// Persistent settings

type settings struct {
	LastLogPath string `json:"last_log_path"`
}

type config struct {
	mu   sync.Mutex
	path string
	s    settings
}

func loadConfig() *config {
	c := &config{}
	if dir, err := os.UserConfigDir(); err == nil {
		c.path = filepath.Join(dir, "server-log-cockpit", "config.json")
		if b, err := os.ReadFile(c.path); err == nil {
			_ = json.Unmarshal(b, &c.s)
		}
	}
	return c
}

func (c *config) get() settings {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.s
}

func (c *config) setLastPath(p string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.s.LastLogPath == p || c.path == "" {
		return
	}
	c.s.LastLogPath = p
	if err := os.MkdirAll(filepath.Dir(c.path), 0o755); err != nil {
		return
	}
	b, _ := json.MarshalIndent(c.s, "", "  ")
	_ = os.WriteFile(c.path, b, 0o644)
}
