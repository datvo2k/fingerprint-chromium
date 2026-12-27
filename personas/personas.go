// Package personas embeds the built-in persona templates.
package personas

import "embed"

// FS holds <id>.json for every built-in persona.
//
//go:embed *.json
var FS embed.FS
