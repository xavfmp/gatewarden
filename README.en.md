<!-- translated-from: README.md bbc2374679ea6647f41d929568b38dd47fbecc5c -->
<img src="web/public/favicon.svg" alt="" width="72">

# Gatewarden

[Français](README.md) · **English**

A reverse proxy manager with a web interface, built on Caddy.

**Status: version 0.9, early stage.** For testing only for now.

![Gatewarden dashboard: requests of the last 24 hours, errors and busiest sites](docs/screenshots/dashboard.en.webp)

What works today:

- proxy hosts, redirects, 404 hosts, TCP and UDP streams;
- HTTP/1.1, HTTP/2 and HTTP/3;
- Let’s Encrypt certificates, validated over HTTP or through DNS with 22 providers (OVH, Gandi,
  Cloudflare…), internal or imported certificates;
- web application firewall (WAF, OWASP CRS rules) and CrowdSec, chosen for each site;
- sites restricted to your members: passkeys or passwords, groups, a single sign-in for all domains;
  optional LDAP directory;
- services on other machines, without opening a port there: a small container, the connector, calls
  Gatewarden from there through a WireGuard tunnel;
- search through received requests, live view, statistics per site and visitor countries, looked up
  without sending their address anywhere;
- alerts by email, on your phone (ntfy) or by webhook: site no longer responding, silent connector,
  failed certificate, errors, wave of blocked requests, full disk;
- metrics for Prometheus and a JSON status summary, read-only, for your monitoring tools;
- encrypted backup and restore; every night, an automatic copy to another machine (SFTP), S3,
  Nextcloud or a NAS;
- several administrators, two-factor authentication and an audit log;
- dashboard: traffic compared with the day before, busiest sites, and what needs attention;
- interface in French and English, designed for a computer; your members' sign-in pages also work on a
  phone.

- [Install](docs/installation.en.md) (Docker required)
- [Develop](docs/developpement.md) (in French)
- [Versions](CHANGELOG.md) (in French)
- [Report a vulnerability](SECURITY.md) (in French)
- [Design](docs/superpowers/specs/2026-12-23-gatewarden-design.md) (in French)
- [Prototype results](phase0/RESULTS.md) (in French)

## License

AGPL-3.0, see `LICENSE`. The image contains the licenses of all its components in
`/usr/share/licenses/gatewarden`. Address countries: [IP Geolocation by DB-IP](https://db-ip.com). If
you offer a modified version, give the address of its code with the `SOURCE_URL` build argument: the
interface displays it.
