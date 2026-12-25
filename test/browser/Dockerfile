# Chromium piloté par son protocole de débogage, sans autre bibliothèque ;
# zbar relit le QR code affiché.
FROM node:26-alpine
RUN apk add --no-cache chromium nss-tools font-dejavu zbar imagemagick
WORKDIR /check
