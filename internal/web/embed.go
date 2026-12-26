// Package web embeds the compiled React SPA into the Go binary.
package web

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var embedded embed.FS

// DistFS returns the filesystem rooted at dist/.
func DistFS() (fs.FS, error) {
	return fs.Sub(embedded, "dist")
}
