#!/bin/sh
# Lance les tests dans des conteneurs. Usage : sh scripts/test.sh [go|web]
set -eu
cd "$(dirname "$0")/.."
what=${1:-all}

if [ "$what" = go ] || [ "$what" = all ]; then
  docker build -q --target test -t gatewarden-test . >/dev/null
  # Les fichiers écrits par go mod tidy sont rendus à l'utilisateur, pas à root.
  docker run --rm -v "$PWD":/src -v gatewarden-gomod:/go/pkg/mod -v gatewarden-gocache:/root/.cache \
    -e OWNER="$(id -u):$(id -g)" gatewarden-test sh -c '
      set -e
      go mod tidy
      [ ! -f go.sum ] || chown "$OWNER" go.mod go.sum
      unformatted=$(gofmt -l cmd internal web/*.go)
      [ -z "$unformatted" ] || { echo "non formaté : $unformatted"; exit 1; }
      go vet ./cmd/... ./internal/... ./web
      CGO_ENABLED=0 go test -count=1 ./cmd/... ./internal/...'
fi

if [ "$what" = web ] || [ "$what" = all ]; then
  # node_modules reste dans un volume ; le dépôt est monté pour que les tests
  # puissent lire les codes d'erreur du code Go.
  docker run --rm -v "$PWD":/src -v gatewarden-node:/src/web/node_modules -w /src/web \
    node:26-alpine sh -c 'npm ci --no-audit --no-fund >/dev/null && npm test && npm run check'
fi
