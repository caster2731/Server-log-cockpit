// Package web embeds the dashboard frontend.
package web

import "embed"

// FS holds index.html and static/.
//
//go:embed index.html static
var FS embed.FS
