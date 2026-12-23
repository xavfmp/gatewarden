# Autorité de test locale et répondeur OCSP (Let's Encrypt n'offre plus OCSP).
FROM alpine:3.22
RUN apk add --no-cache openssl
COPY start.sh /start.sh
ENTRYPOINT ["sh", "/start.sh"]
