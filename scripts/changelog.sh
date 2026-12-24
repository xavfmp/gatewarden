#!/bin/sh
# Vérifie que CHANGELOG.md décrit la version donnée, datée et non « à venir ».
# Usage : sh scripts/changelog.sh 0.1.0
set -eu
cd "$(dirname "$0")/.."
version=$(printf %s "$1" | sed 's/\./\\./g')
grep -qE "^## $version \([0-9]{4}-[0-9]{2}-[0-9]{2}\)\$" CHANGELOG.md || {
  echo "CHANGELOG.md : section « ## $1 (AAAA-MM-JJ) » attendue" >&2
  exit 1
}
