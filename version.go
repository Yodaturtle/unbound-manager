// Package product exposes build-independent metadata and embedded resources.
package product

import (
	"embed"
	"strings"
)

//go:embed VERSION
var version string

// Version is the single source of truth for the application version.
var Version = strings.TrimSpace(version)

// Name is the neutral product name used when no instance name is configured.
const Name = "Unbound DNS Manager"

//go:embed locales/*.json
var Locales embed.FS

//go:embed all:web/dist
var WebDist embed.FS
