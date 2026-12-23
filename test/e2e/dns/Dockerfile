# Serveur DNS du banc de test : autorité de dns01.test, relais pour le reste.
FROM alpine:3.23
RUN apk add --no-cache bind
COPY named.conf /etc/bind/named.conf
COPY dns01.test.zone /var/bind/dns01.test.zone
RUN chown -R named:named /var/bind
CMD ["named", "-g", "-u", "named", "-c", "/etc/bind/named.conf"]
