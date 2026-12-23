# Image Caddy du prototype Gatewarden : Caddy et les modules dont le design a besoin.
# Toutes les versions sont figées.

# La compilation tourne sur la plateforme de la machine et vise la plateforme
# demandée (compilation croisée Go, sans émulation).
FROM --platform=$BUILDPLATFORM caddy:2.11.9-builder AS build
ARG TARGETOS
ARG TARGETARCH
# Modules : WAF Coraza, bouncer CrowdSec, streams TCP/UDP, DNS-01 (essai : Cloudflare).
#
# Étiquette coraza.disabled_operators.validateSchema : Coraza 3.8.2 et le bouncer
# CrowdSec (via crowdsec 1.8.1) demandent des versions incompatibles de
# github.com/kaptinlin/jsonschema. On exclut l'opérateur @validateSchema, seul
# utilisateur de cette bibliothèque dans Coraza ; OWASP CRS ne s'en sert pas.
# Les autres étiquettes sont celles que xcaddy applique par défaut.
#
# Le module local wasi/ branche coraza-wasilibs dans Coraza : les mêmes règles
# s'exécutent environ 15 fois plus vite (voir RESULTS.md).
ENV XCADDY_GO_BUILD_FLAGS="-ldflags '-w -s' -trimpath -tags nobadger,nomysql,nopgx,coraza.disabled_operators.validateSchema"
COPY wasi /wasi
RUN GOOS=$TARGETOS GOARCH=$TARGETARCH xcaddy build v2.11.9 \
    --with github.com/corazawaf/coraza-caddy/v2@v2.7.1 \
    --with github.com/hslatman/caddy-crowdsec-bouncer/http@v0.15.2 \
    --with github.com/mholt/caddy-l4@v0.1.3 \
    --with github.com/caddy-dns/cloudflare@v0.2.4 \
    --with gatewarden.local/wasi=/wasi \
    --output /out/caddy

FROM caddy:2.11.9
COPY --from=build /out/caddy /usr/bin/caddy
