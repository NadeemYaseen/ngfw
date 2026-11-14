// Package webui embeds the production build of the React UI (web/dist) into the agent binary.
//
// `make web-build` produces dist/; without it the directory holds only .keep and FS returns nil,
// so an API-only agent still builds and serves a short notice at /.
package webui

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var dist embed.FS

// FS returns the built UI as a file system rooted at the directory holding index.html, or nil
// when no build is embedded.
func FS() fs.FS {
	sub, err := fs.Sub(dist, "dist")
	if err != nil {
		return nil
	}
	if _, err := fs.Stat(sub, "index.html"); err != nil {
		return nil
	}
	return sub
}
