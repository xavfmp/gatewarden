# Image de Gatewarden : le binaire Go, son interface web et Caddy avec ses modules.
# Toutes les versions sont figées. Les compilations tournent sur la plateforme de
# la machine et visent la plateforme demandée (compilation croisée, sans émulation).

# --- Caddy avec les modules ------------------------------------------------
# Modules : WAF Coraza, bouncer CrowdSec, streams TCP/UDP, DNS-01 (22
# fournisseurs, décrits dans internal/dnsprovider).
#
# Le module local caddy/dns remplace quatre modules caddy-dns publiés sans
# licence (DigitalOcean, DuckDNS, Namecheap, Vultr).
#
# Étiquette coraza.disabled_operators.validateSchema : Coraza 3.9.0 et le bouncer
# CrowdSec (via crowdsec 1.8.1) demandent des versions incompatibles de
# github.com/kaptinlin/jsonschema. On exclut l'opérateur @validateSchema, seul
# utilisateur de cette bibliothèque dans Coraza ; OWASP CRS ne s'en sert pas.
# Les autres étiquettes sont celles que xcaddy applique par défaut.
#
# Le module local caddy/wasi branche coraza-wasilibs dans Coraza : les mêmes
# règles s'exécutent environ 15 fois plus vite (voir phase0/RESULTS.md).
#
# Le module local caddy/disk empêche les envois en cours d'analyse de remplir le disque.
FROM --platform=$BUILDPLATFORM caddy:2.11.9-builder AS caddy-build
ARG TARGETOS
ARG TARGETARCH
ENV XCADDY_GO_BUILD_FLAGS="-ldflags '-w -s' -trimpath -tags nobadger,nomysql,nopgx,coraza.disabled_operators.validateSchema"
# caddy/wasi/go.mod fixe aussi les versions de Coraza et des règles OWASP CRS.
COPY caddy/wasi /wasi
COPY caddy/dns /dns
COPY caddy/disk /disk
RUN GOOS=$TARGETOS GOARCH=$TARGETARCH xcaddy build v2.11.9 \
    --with github.com/corazawaf/coraza-caddy/v2@v2.7.1 \
    --with github.com/hslatman/caddy-crowdsec-bouncer/http@v0.15.2 \
    --with github.com/mholt/caddy-l4@v0.1.3 \
    --with github.com/caddy-dns/cloudflare@v0.2.4 \
    --with github.com/caddy-dns/ovh@v1.1.1 \
    --with github.com/caddy-dns/gandi@v1.2.1 \
    --with github.com/caddy-dns/route53@v1.6.3 \
    --with github.com/caddy-dns/hetzner/v2@v2.0.1 \
    --with github.com/caddy-dns/scaleway@v0.2.2 \
    --with github.com/caddy-dns/infomaniak@v1.1.0 \
    --with github.com/caddy-dns/porkbun@v0.3.1 \
    --with github.com/caddy-dns/godaddy@v1.2.0 \
    --with github.com/caddy-dns/ionos@v1.3.0 \
    --with github.com/caddy-dns/desec@v1.1.1 \
    --with github.com/caddy-dns/rfc2136@v1.0.0 \
    --with github.com/caddy-dns/acmedns@v0.7.0 \
    --with github.com/caddy-dns/azure@v0.7.0 \
    --with github.com/caddy-dns/googleclouddns@v1.1.0 \
    --with github.com/caddy-dns/linode@v0.8.0 \
    --with github.com/caddy-dns/netlify@v1.2.0 \
    --with github.com/caddy-dns/powerdns@v1.0.2 \
    --with gatewarden.local/wasi=/wasi \
    --with gatewarden.local/dns=/dns \
    --with gatewarden.local/disk=/disk \
    --output /out/caddy
COPY scripts/licences.sh /licences.sh
RUN sh /licences.sh /out/caddy /out/licences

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
# Des bibliothèques ne livrent pas le texte de leur licence : web/licences le complète.
RUN npm run build && cat licences/*.md >>dist/licences.md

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
COPY --from=web /web/dist-portal ./web/dist-portal
COPY scripts/licences.sh /licences.sh
# Version affichée, et adresse du code de cette version (AGPL, article 13). Qui
# publie une version modifiée doit y mettre l'adresse de son propre code.
ARG VERSION=dev
ARG SOURCE_URL=
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
      -ldflags "-s -w -X gatewarden/internal/version.Version=$VERSION -X gatewarden/internal/version.Source=$SOURCE_URL" \
      -o /out/gatewarden ./cmd/gatewarden \
    && sh /licences.sh /out/gatewarden /out/licences

# --- Connecteur (services distants) -----------------------------------------
# Image à part, de quelques Mio, à lancer près des services distants. Rien d'autre
# que le programme : ni shell, ni bibliothèque. Construire : --target connector.
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS connector-build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/connector ./cmd/connector
COPY internal ./internal
COPY scripts/licences.sh /licences.sh
ARG VERSION=dev
ARG SOURCE_URL=
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
      -ldflags "-s -w -X gatewarden/internal/version.Version=$VERSION -X gatewarden/internal/version.Source=$SOURCE_URL" \
      -o /out/connector ./cmd/connector \
    && sh /licences.sh /out/connector /out/licences

FROM scratch AS connector
COPY --from=connector-build /out/connector /connector
COPY --from=connector-build /out/licences /licenses/modules
COPY LICENSE /licenses/LICENSE
ARG VERSION=dev
ARG SOURCE_URL=
LABEL org.opencontainers.image.title="Gatewarden connector" \
      org.opencontainers.image.description="Connecteur de Gatewarden : publie des services distants sans ouvrir de port" \
      org.opencontainers.image.version="$VERSION" \
      org.opencontainers.image.source="$SOURCE_URL" \
      org.opencontainers.image.url="$SOURCE_URL" \
      org.opencontainers.image.documentation="$SOURCE_URL" \
      org.opencontainers.image.vendor="Gatewarden" \
      org.opencontainers.image.licenses="AGPL-3.0-only"
# Personne en particulier : le connecteur n'a besoin d'aucun droit.
USER 65534:65534
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --start-interval=2s CMD ["/connector", "health"]
ENTRYPOINT ["/connector"]

# --- Image finale ----------------------------------------------------------
FROM caddy AS final
# Correctifs d'Alpine parus depuis l'image de Caddy.
RUN apk upgrade --no-cache
COPY --from=build /out/gatewarden /usr/bin/gatewarden
# Licences de tout ce que l'image ajoute à celle de Caddy.
COPY --from=caddy-build /out/licences /usr/share/licenses/gatewarden/modules
COPY --from=build /out/licences /usr/share/licenses/gatewarden/modules
COPY --from=web /web/dist/licences.md /usr/share/licenses/gatewarden/interface.md
COPY internal/geoip/LICENCE-DB-IP.md /usr/share/licenses/gatewarden/pays.md
COPY LICENSE /usr/share/licenses/gatewarden/LICENSE
ARG VERSION=dev
ARG SOURCE_URL=
# Remplace aussi les étiquettes héritées de l'image de Caddy.
LABEL org.opencontainers.image.title="Gatewarden" \
      org.opencontainers.image.description="Gestionnaire de reverse proxy avec interface web" \
      org.opencontainers.image.version="$VERSION" \
      org.opencontainers.image.source="$SOURCE_URL" \
      org.opencontainers.image.url="$SOURCE_URL" \
      org.opencontainers.image.documentation="$SOURCE_URL" \
      org.opencontainers.image.vendor="Gatewarden" \
      org.opencontainers.image.licenses="AGPL-3.0-only"
VOLUME /data
ENTRYPOINT ["/usr/bin/gatewarden"]
CMD []
