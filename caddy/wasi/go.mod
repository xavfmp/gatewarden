module gatewarden.local/wasi

go 1.26.0

// coraza-caddy 2.7.1 demande Coraza 3.8.2 et les règles 4.31.0, qui ont des failles
// connues. Les versions ci-dessous l'emportent dans toute la construction de Caddy.
require (
	github.com/corazawaf/coraza-coreruleset/coraza/v3 v3.9.0
	github.com/corazawaf/coraza-coreruleset/crs/v4 v4.32.0
	github.com/corazawaf/coraza-wasilibs v0.3.0
	github.com/corazawaf/coraza/v3 v3.9.0
)
