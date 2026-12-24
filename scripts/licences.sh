#!/bin/sh
# Rassemble les licences des modules Go liés dans un binaire, pour les livrer avec
# l'image : licences.sh <binaire> <dossier>. Échoue si un module n'en a pas.
# Appelé par le Dockerfile, là où le cache des modules est disponible.
set -eu
binary=$1
out=$2
cache=$(go env GOMODCACHE)
mkdir -p "$out/go"
cp "$(go env GOROOT)/LICENSE" "$out/go/LICENSE" # bibliothèque standard

list=$(mktemp)
# « dep chemin version » ; une ligne « => » remplace le module de la précédente.
go version -m "$binary" | awk '
  $1 == "dep" { if (p) print p, v; p = $2; v = $3 }
  $1 == "=>"  { p = $2; v = $3 }
  END         { if (p) print p, v }' >"$list"
[ -s "$list" ] || { echo "aucun module dans $binary" >&2; exit 1; }

missing=0
while read -r path version; do
  case "$path" in /*) continue ;; esac # modules de ce dépôt : notre licence
  # Le cache écrit les majuscules « !m ».
  dir="$cache/$(printf %s "$path" | sed 's/[A-Z]/!&/g' | tr 'A-Z' 'a-z')@$version"
  found=0
  for file in "$dir"/*; do
    case "$(basename "$file" | tr 'a-z' 'A-Z')" in
      LICENSE* | LICENCE* | COPYING* | UNLICENSE*) found=1 ;;
      NOTICE*) ;;
      *) continue ;;
    esac
    [ -f "$file" ] || continue
    mkdir -p "$out/$path"
    cp "$file" "$out/$path/"
  done
  [ "$found" = 1 ] || { echo "licence absente : $path $version" >&2; missing=1; }
done <"$list"
rm -f "$list"
exit "$missing"
