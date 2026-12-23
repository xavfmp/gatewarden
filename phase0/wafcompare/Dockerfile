# Variantes de l'image du prototype pour comparer les WAF. Comme ../Dockerfile,
# avec en plus le handler AppSec de CrowdSec et, si WASI=1, les opérateurs
# accélérés de coraza-wasilibs.
FROM --platform=$BUILDPLATFORM caddy:2.11.9-builder AS build
ARG TARGETOS
ARG TARGETARCH
ARG WASI=0
ENV XCADDY_GO_BUILD_FLAGS="-ldflags '-w -s' -trimpath -tags nobadger,nomysql,nopgx,coraza.disabled_operators.validateSchema"
COPY caddy/wasi /wasi
RUN export GOOS=$TARGETOS GOARCH=$TARGETARCH; extra=""; [ "$WASI" = 1 ] && extra="--with gatewarden.local/wasi=/wasi"; \
    xcaddy build v2.11.9 \
      --with github.com/corazawaf/coraza-caddy/v2@v2.7.1 \
      --with github.com/hslatman/caddy-crowdsec-bouncer/http@v0.15.2 \
      --with github.com/hslatman/caddy-crowdsec-bouncer/appsec@v0.15.2 \
      --with github.com/mholt/caddy-l4@v0.1.3 \
      --with github.com/caddy-dns/cloudflare@v0.2.4 \
      $extra --output /out/caddy

FROM caddy:2.11.9
COPY --from=build /out/caddy /usr/bin/caddy
