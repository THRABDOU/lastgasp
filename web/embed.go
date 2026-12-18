// Package web embeds the built LastGasp UI (web/dist) into the binary.
//
// The dist directory is committed, so `go build` and `go test ./...` work
// without Node.js. Rebuild it with `npm ci && npm run build` inside web/.
package web

import (
	"embed"
	"io/fs"
)

// dist holds the Vite build output: index.html and assets/*.
//
//go:embed all:dist
var dist embed.FS

// DistFS returns the embedded UI rooted at dist (index.html at the top).
func DistFS() fs.FS {
	sub, err := fs.Sub(dist, "dist")
	if err != nil {
		// fs.Sub only fails on an invalid path; "dist" is constant.
		panic("web: embedded dist missing: " + err.Error())
	}
	return sub
}

// Built reports whether the embedded UI contains index.html. A binary built
// from a tree without web/dist gets false and serves the JSON API only.
func Built() bool {
	_, err := fs.Stat(dist, "dist/index.html")
	return err == nil
}
