# Image de Gatewarden : le binaire Go, son interface web et Caddy avec ses modules.
# Toutes les versions sont figées. Les compilations tournent sur la plateforme de
# la machine et visent la plateforme demandée (compilation croisée, sans émulation).

# --- Caddy avec les modules ------------------------------------------------
# Modules : WAF Coraza, bouncer CrowdSec, streams TCP/UDP, DNS-01 (Cloudflare).
#
# Étiquette coraza.disabled_operators.validateSchema : Coraza 3.8.2 et le bouncer
# CrowdSec (via crowdsec 1.8.1) demandent des versions incompatibles de
# github.com/kaptinlin/jsonschema. On exclut l'opérateur @validateSchema, seul
# utilisateur de cette bibliothèque dans Coraza ; OWASP CRS ne s'en sert pas.
# Les autres étiquettes sont celles que xcaddy applique par défaut.
#
# Le module local caddy/wasi branche coraza-wasilibs dans Coraza : les mêmes
# règles s'exécutent environ 15 fois plus vite (voir phase0/RESULTS.md).
FROM --platform=$BUILDPLATFORM caddy:2.11.9-builder AS caddy-build
ARG TARGETOS
ARG TARGETARCH
ENV XCADDY_GO_BUILD_FLAGS="-ldflags '-w -s' -trimpath -tags nobadger,nomysql,nopgx,coraza.disabled_operators.validateSchema"
COPY caddy/wasi /wasi
RUN GOOS=$TARGETOS GOARCH=$TARGETARCH xcaddy build v2.11.9 \
    --with github.com/corazawaf/coraza-caddy/v2@v2.7.1 \
    --with github.com/hslatman/caddy-crowdsec-bouncer/http@v0.15.2 \
    --with github.com/mholt/caddy-l4@v0.1.3 \
    --with github.com/caddy-dns/cloudflare@v0.2.4 \
    --with gatewarden.local/wasi=/wasi \
    --output /out/caddy

# Caddy seul : utilisé par le banc de la phase 0.
FROM caddy:2.11.9 AS caddy
COPY --from=caddy-build /out/caddy /usr/bin/caddy

# --- Tests Go (voir scripts/test.sh) ---------------------------------------
# Les tests de configuration et de moteur ont besoin du vrai binaire Caddy.
FROM golang:1.27-alpine AS test
COPY --from=caddy /usr/bin/caddy /usr/bin/caddy
WORKDIR /src

# --- Interface web ---------------------------------------------------------
FROM --platform=$BUILDPLATFORM node:26-alpine AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web ./
RUN npm run build

# --- Binaire Gatewarden ----------------------------------------------------
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY web/embed.go ./web/
COPY --from=web /web/dist ./web/dist
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags '-s -w' -o /out/gatewarden ./cmd/gatewarden

# --- Image finale ----------------------------------------------------------
FROM caddy AS final
COPY --from=build /out/gatewarden /usr/bin/gatewarden
VOLUME /data
ENTRYPOINT ["/usr/bin/gatewarden"]
CMD []
