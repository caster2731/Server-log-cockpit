package server

import (
	"bytes"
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

const dialogTitle = "Select Access Log"

// psDialog shows the dialog owned by an invisible, top-most form so the
// dialog also stays above other windows.
const psDialog = `
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Add-Type -AssemblyName System.Windows.Forms
$owner = New-Object System.Windows.Forms.Form -Property @{
    TopMost = $true; ShowInTaskbar = $false; Opacity = 0; Width = 1; Height = 1
    FormBorderStyle = 'None'; StartPosition = 'CenterScreen'
}
$owner.Show()
$owner.Activate()
$d = New-Object System.Windows.Forms.OpenFileDialog
$d.Title = '` + dialogTitle + `'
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

var (
	dialogMu      sync.Mutex
	errDialogOpen = errors.New("a file dialog is already open")
)

// chooseFile opens the OS file picker on the machine running the server.
// It returns "" when the user cancels.
func chooseFile(ctx context.Context) (string, error) {
	if !canChooseFile() {
		return "", errors.New("file dialog is not available on this system; type the path instead")
	}
	if !dialogMu.TryLock() {
		// A dialog is already open (perhaps hidden): show it instead of queueing.
		focusExistingWindow(dialogTitle)
		return "", errDialogOpen
	}
	defer dialogMu.Unlock()
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-STA", "-Command", psDialog)
	case "darwin":
		cmd = exec.CommandContext(ctx, "osascript", "-e", `POSIX path of (choose file with prompt "`+dialogTitle+`")`)
	default:
		cmd = exec.CommandContext(ctx, "zenity", "--file-selection", "--title="+dialogTitle)
	}
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Start(); err != nil {
		return "", err
	}
	// Windows may open the dialog behind other windows when this process did
	// not receive the user's last input; pull it to the front.
	go bringProcessWindowToFront(cmd.Process.Pid, dialogTitle, 15*time.Second)
	err := cmd.Wait()
	p := strings.TrimSpace(stdout.String())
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
