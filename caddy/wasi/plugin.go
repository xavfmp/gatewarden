// Package wasi remplace, dans Coraza, les opérateurs coûteux (expressions
// régulières, recherche de motifs, libinjection) par ceux de coraza-wasilibs.
package wasi

import wasilibs "github.com/corazawaf/coraza-wasilibs"

// init enregistre les opérateurs avant la création du premier WAF.
func init() {
	wasilibs.Register()
}
