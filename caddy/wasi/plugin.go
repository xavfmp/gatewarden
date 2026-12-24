// Package wasi remplace, dans Coraza, les opérateurs coûteux par ceux de
// coraza-wasilibs : les expressions régulières et la détection de XSS. Il limite
// aussi la mémoire prise par les formulaires multipart (multipart.go).
//
// La recherche de motifs (@pm, wasilibs.RegisterPM) est laissée à la version Go de
// Coraza : celle de coraza-wasilibs 0.3.0 ne rend jamais sa mémoire, environ
// 60 Mio à chaque nouveau réglage du WAF, sans être plus rapide sur nos essais
// (voir phase0/RESULTS.md et TestWAFMemory).
package wasi

import wasilibs "github.com/corazawaf/coraza-wasilibs"

// init enregistre les opérateurs avant la création du premier WAF.
func init() {
	wasilibs.RegisterRX()
	wasilibs.RegisterXSS()
}
