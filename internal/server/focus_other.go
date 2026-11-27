//go:build !windows

package server

import "time"

// bringToFront is only needed on Windows; elsewhere the browser handles focus.
func bringToFront(string, time.Duration) {}
