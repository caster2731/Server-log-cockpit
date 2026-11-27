//go:build !windows

package server

import "time"

// Window focusing is only needed on Windows; elsewhere these are no-ops.

func bringToFront(string, time.Duration) {}

func bringProcessWindowToFront(int, string, time.Duration) {}

func focusExistingWindow(string) bool { return false }
