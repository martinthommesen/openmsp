// Package attachments shares the file picker and verification format list.
package attachments

import (
	_ "embed"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
)

//go:embed formats.json
var formats []byte

type format struct {
	Extensions []string
	Type       string
	Aliases    []string
}

var allowed = func() map[string]format {
	var all []format
	if err := json.Unmarshal(formats, &all); err != nil {
		panic(err)
	}
	byExtension := make(map[string]format)
	for _, f := range all {
		for _, ext := range f.Extensions {
			if ext == "" || f.Type == "" || byExtension[ext].Type != "" {
				panic("invalid or repeated attachment format " + ext)
			}
			byExtension[ext] = f
		}
	}
	return byExtension
}()

// MediaType returns the canonical format for a declared browser type or
// an empty string when the metadata is inconsistent or unsupported.
func MediaType(filename, declared string) string {
	name := filepath.Base(strings.TrimSpace(filename))
	ext := filepath.Ext(name)
	f, ok := allowed[strings.ToLower(ext)]
	if !ok || name == ext {
		return ""
	}
	raw, _, _ := strings.Cut(declared, ";")
	t := strings.ToLower(strings.TrimSpace(raw))
	if t == "" || t == "application/octet-stream" || t == f.Type || slices.Contains(f.Aliases, t) {
		return f.Type
	}
	return ""
}
