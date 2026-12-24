// Package web embarque dans le binaire l'interface construite par Vite.
package web

import "embed"

// Dist contient dist/ (vide hors de l'image Docker, qui la construit).
//
//go:embed all:dist
var Dist embed.FS

// Portal contient dist-portal/, la page du portail des membres. À part : le portail
// est public et ne doit rien servir de l'administration.
//
//go:embed all:dist-portal
var Portal embed.FS
