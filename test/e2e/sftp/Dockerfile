# Serveur SSH du banc, réglé comme le guide le conseille : un compte sans shell, enfermé
# dans son dossier, qui ne peut que ranger des fichiers.
FROM alpine:3.22
RUN apk add --no-cache openssh-server && ssh-keygen -A \
    && adduser -D -H gatewarden && echo 'gatewarden:*' | chpasswd -e \
    && mkdir -p /srv/gatewarden/copies && chown gatewarden /srv/gatewarden/copies
COPY sshd_config /etc/ssh/sshd_config
CMD ["/usr/sbin/sshd", "-D", "-e"]
