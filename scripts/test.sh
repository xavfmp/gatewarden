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
      unformatted=$(gofmt -l cmd internal)
      [ -z "$unformatted" ] || { echo "non formaté : $unformatted"; exit 1; }
      go vet ./cmd/... ./internal/...
      CGO_ENABLED=0 go test ./cmd/... ./internal/...'
fi
