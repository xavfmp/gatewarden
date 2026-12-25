#!/bin/sh
# Refait la base des pays livrée dans Gatewarden, depuis DB-IP Lite (CC BY 4.0, mise à
# jour chaque mois). À lancer avant une version. Usage : sh scripts/countries.sh [AAAA-MM]
set -eu
cd "$(dirname "$0")/.."
month=${1:-$(date +%Y-%m)}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -fsSL --max-time 120 -o "$tmp/in.gz" "https://download.db-ip.com/free/dbip-country-lite-$month.csv.gz"
docker run --rm -i -v "$PWD":/src:ro -w /src golang:1.27-alpine go run ./internal/geoip/update "$month" <"$tmp/in.gz" >"$tmp/out.gz"
mv "$tmp/out.gz" internal/geoip/countries.bin.gz
chmod 644 internal/geoip/countries.bin.gz
# La licence demande de nommer la source ; la date dit l'âge des données.
sed -i "s/^Données de .*/Données de $month./" internal/geoip/LICENCE-DB-IP.md
ls -l internal/geoip/countries.bin.gz
