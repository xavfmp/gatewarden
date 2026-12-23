// Package web embarque dans le binaire l'interface construite par Vite.
package web

import "embed"

// Dist contient dist/ (vide hors de l'image Docker, qui la construit).
//
//go:embed all:dist
var Dist embed.FS
