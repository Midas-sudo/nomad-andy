// Package webui embeds the built admin single-page application.
package webui

import (
	"embed"
	"io/fs"
	"net/http"
	"strings"
)

//go:embed all:dist
var dist embed.FS

// Handler serves the embedded SPA with an index.html fallback for client-side
// routes.
func Handler() http.Handler {
	sub, err := fs.Sub(dist, "dist")
	if err != nil {
		panic(err)
	}
	return handler(sub)
}

func handler(files fs.FS) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/")
		if !isFile(files, name) {
			// Unknown path, directory or invalid name: let the SPA router handle it.
			name = "index.html"
		}
		if strings.HasPrefix(name, "assets/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-store")
		}
		http.ServeFileFS(w, r, files, name)
	})
}

// isFile reports whether name is a valid, unrooted fs path (no "..", "." or
// empty elements) naming a regular file. Directories are never served, so
// there are no listings.
func isFile(files fs.FS, name string) bool {
	if name == "" || !fs.ValidPath(name) || strings.Contains(name, `\`) {
		return false
	}
	st, err := fs.Stat(files, name)
	return err == nil && st.Mode().IsRegular()
}
