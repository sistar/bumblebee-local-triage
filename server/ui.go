package server

import (
	"embed"
	"io/fs"
)

//go:embed ui/index.html
var uiEmbed embed.FS

// UIFS returns the embedded SPA filesystem rooted at the UI directory so
// http.FileServerFS serves "index.html" at "/".
func UIFS() fs.FS {
	sub, err := fs.Sub(uiEmbed, "ui")
	if err != nil {
		panic(err) // embed paths are static; failure means a build-time mistake
	}
	return sub
}
