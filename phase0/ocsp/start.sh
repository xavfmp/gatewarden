#!/bin/sh
# Crée dans /certs une autorité de test et un certificat pour ocsp.test dont
# l'URL OCSP pointe ici, puis sert le répondeur OCSP sur :8888.
set -eu
cd /certs

openssl req -x509 -newkey rsa:2048 -nodes -days 7 -subj "/CN=Gatewarden test CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign,digitalSignature" \
  -keyout ca.key -out ca.pem

openssl req -newkey rsa:2048 -nodes -subj "/CN=ocsp.test" -keyout leaf.key -out leaf.csr
cat > ext.cnf <<'EXT'
subjectAltName = DNS:ocsp.test
authorityInfoAccess = OCSP;URI:http://ocsp:8888
extendedKeyUsage = serverAuth
EXT
openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -set_serial 0x1000 -days 7 \
  -extfile ext.cnf -out leaf.only.pem
# La chaîne complète est nécessaire : Caddy y prend l'émetteur pour l'OCSP.
cat leaf.only.pem ca.pem > leaf.pem

# Index au format « openssl ca » : un seul certificat, valide.
expiry=$(date -u -d "@$(($(date +%s) + 604800))" +%y%m%d%H%M%SZ)
printf 'V\t%s\t\t1000\tunknown\t/CN=ocsp.test\n' "$expiry" > index.txt

exec openssl ocsp -index index.txt -port 8888 -rsigner ca.pem -rkey ca.key -CA ca.pem -nmin 60
