//go:build windows

package server

import (
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var (
	user32                       = syscall.NewLazyDLL("user32.dll")
	kernel32                     = syscall.NewLazyDLL("kernel32.dll")
	procEnumWindows              = user32.NewProc("EnumWindows")
	procGetWindowTextW           = user32.NewProc("GetWindowTextW")
	procIsWindowVisible          = user32.NewProc("IsWindowVisible")
	procGetForegroundWindow      = user32.NewProc("GetForegroundWindow")
	procGetWindowThreadProcessID = user32.NewProc("GetWindowThreadProcessId")
	procAttachThreadInput        = user32.NewProc("AttachThreadInput")
	procSetForegroundWindow      = user32.NewProc("SetForegroundWindow")
	procBringWindowToTop         = user32.NewProc("BringWindowToTop")
	procShowWindow               = user32.NewProc("ShowWindow")
	procIsIconic                 = user32.NewProc("IsIconic")
	procGetCurrentThreadID       = kernel32.NewProc("GetCurrentThreadId")
)

const swRestore = 9

// The EnumWindows callback is created once: Windows callbacks are a limited resource.
var (
	enumMu     sync.Mutex
	enumPrefix string
	enumFound  uintptr
	enumCB     = syscall.NewCallback(func(hwnd, _ uintptr) uintptr {
		if v, _, _ := procIsWindowVisible.Call(hwnd); v == 0 {
			return 1
		}
		buf := make([]uint16, 512)
		n, _, _ := procGetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
		if n > 0 && isBrowserTitle(syscall.UTF16ToString(buf[:n]), enumPrefix) {
			enumFound = hwnd
			return 0 // stop
		}
		return 1
	})
)

// isBrowserTitle matches "<page title> - Google Chrome", "… - Microsoft Edge",
// "… — Mozilla Firefox" etc., but not a console window titled exactly prefix.
func isBrowserTitle(title, prefix string) bool {
	rest, ok := strings.CutPrefix(title, prefix)
	return ok && (strings.HasPrefix(rest, " - ") || strings.HasPrefix(rest, " — "))
}

func findWindow(prefix string) uintptr {
	enumMu.Lock()
	defer enumMu.Unlock()
	enumPrefix, enumFound = prefix, 0
	procEnumWindows.Call(enumCB, 0)
	return enumFound
}

// bringToFront waits for a top-level window whose title starts with prefix
// and makes it the foreground window.
func bringToFront(prefix string, timeout time.Duration) {
	runtime.LockOSThread() // AttachThreadInput is per thread
	defer runtime.UnlockOSThread()

	deadline := time.Now().Add(timeout)
	for {
		if hwnd := findWindow(prefix); hwnd != 0 {
			focusWindow(hwnd)
			return
		}
		if time.Now().After(deadline) {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func focusWindow(hwnd uintptr) {
	fg, _, _ := procGetForegroundWindow.Call()
	if fg == hwnd {
		return
	}
	cur, _, _ := procGetCurrentThreadID.Call()
	fgThread, _, _ := procGetWindowThreadProcessID.Call(fg, 0)
	// Sharing the foreground thread's input state lets SetForegroundWindow
	// succeed even though this process did not receive the last input.
	if fgThread != 0 && fgThread != cur {
		if ok, _, _ := procAttachThreadInput.Call(cur, fgThread, 1); ok != 0 {
			defer procAttachThreadInput.Call(cur, fgThread, 0)
		}
	}
	if iconic, _, _ := procIsIconic.Call(hwnd); iconic != 0 {
		procShowWindow.Call(hwnd, swRestore)
	}
	procBringWindowToTop.Call(hwnd)
	procSetForegroundWindow.Call(hwnd)
}
