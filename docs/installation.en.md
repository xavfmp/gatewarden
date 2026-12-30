<!-- translated-from: docs/installation.md 708806698de74c4cfe18e51bb021ab5205234a03 -->
# Installing Gatewarden

[Français](installation.md) · **English**

Version 0.9, early stage: for testing only.

## Requirements

- Docker with `docker compose`; x86_64 or ARM64. CrowdSec needs Compose 2.23.1 or later
  (`docker compose version`).
- Available ports: 80/TCP, 443/TCP, 443/UDP (HTTP/3) and 81/TCP.
- For Let’s Encrypt certificates: a domain name pointing to the machine, with port 80 or 443
  reachable from the internet.

## Getting started

There are two ways to install. Both run the same image, `ghcr.io/xavfmp/gatewarden`.

### Single file (recommended)

With CrowdSec and IPv6. Needs Docker 27 or later. In an empty folder:

```sh
base=https://raw.githubusercontent.com/xavfmp/gatewarden/main/deploy
curl -fsSo docker-compose.yml "$base/docker-compose.yml"
curl -fsSo .env "$base/.env.example"
chmod 600 .env
sed -i "s/^GATEWARDEN_CROWDSEC_KEY=.*/GATEWARDEN_CROWDSEC_KEY=$(openssl rand -hex 32)/" .env
```

Read `.env`: this is where you set the address of the admin interface. Then go to
[“Start”](#start). Your applications join the `gatewarden` Docker network without publishing
any port; there is an example at the end of `docker-compose.yml`.

In the rest of this page, `COMPOSE_FILE` does not apply to you: CrowdSec is already included, and
you open the ports for streams or connectors by removing the `#` from the lines provided.

### Several files

Get this repository: `docker-compose.yml` runs Gatewarden alone, and each
`docker-compose.….yml` adds a feature.

To build the image yourself, create a `.env` file next to `docker-compose.yml` with
`COMPOSE_FILE=docker-compose.yml:docker-compose.build.yml`, and add `--build` to the next
command. Switching from one to the other keeps your data.

### Start

```sh
docker compose up -d
```

On first start, a setup token is printed in the logs:

```sh
docker compose logs gatewarden
```

Open http://127.0.0.1:81, enter the token, then create the administrator account (password of at
least 12 characters). There is no default password. A new token is drawn at every start for as
long as no account exists.

![First Gatewarden screen: setup token, email address and password of the administrator account](screenshots/setup.en.webp)

## Several administrators

The “Users” page lets you add and remove them. They all have the same rights; nobody can delete
their own account. Adding or deleting an account asks for your password again. To give access to a
site without giving access to the administration, add a [member](#restricting-a-site-to-certain-people)
instead.

## Two-factor authentication

Optional. After the password, signing in asks for a six-digit code from your phone: a stolen
password is no longer enough. It only covers the administration; [members](#restricting-a-site-to-certain-people)
have passkeys.

1. Install an authenticator app: Aegis, Google Authenticator, Bitwarden, 1Password…
2. Click your address in the menu, then “Set up”: scan the QR code and enter the code shown by the
   app.
3. **Write down the ten recovery codes** somewhere other than on that phone. Each one replaces a
   code, once only. They will never be shown again; you can generate new ones.

![“Two-factor authentication” card with the QR code to scan and the six-digit code field](screenshots/2fa.en.webp)

The code is then asked for wherever the password is: backing up, restoring, changing password,
managing administrators, deleting requests. **A code works only once**: to do two of these in a
row, wait for the next one, 30 seconds at most.

After five refused codes at sign-in, codes for that account are blocked for 15 minutes; its open
sessions keep all their rights. The “Audit log” records it, with the address.

**Are your codes blocked, or does the log say so, although you made no mistake?** Someone has your
password. Change it in “My account”, or from the machine with
[`reset-password`](#forgotten-password): the block goes away with the old one. Above all, keep
two-factor authentication on: it is what is stopping them.

**Requiring it for everyone:** “Users” page, once you have it yourself. Anyone without it will have
to turn it on before doing anything else.

### Lost or new phone

- **New phone:** turn it off in “My account”, then set it up again.
- **Lost phone:** at sign-in, “Use a recovery code”, then do the same, with a second recovery code.
- **Neither phone nor recovery code:** another administrator can turn it off for you, on the
  “Users” page. Otherwise, from the machine, with the server running:

```sh
docker compose exec gatewarden gatewarden disable-2fa address@example.com
```

The password does not change, and the account's sessions are closed. `reset-password` does not
remove two-factor authentication.

**Are all codes refused?** The clock of the server or of the phone is wrong. The message shows the
server's time: a difference of more than 30 seconds is enough. Set the machine's clock.

### What it does not protect

- **The session, on an HTTP network.** Anyone listening on your local network can steal an open
  session, without password or code. Only HTTPS or a tunnel prevents this: see
  [Exposing the interface](#exposing-the-interface-to-the-local-network).
- **The machine itself.** Anyone who can read `/data` finds the two-factor key there, along with the
  certificate keys, and can remove it.
- **An old backup.** Restoring a backup made before you turned it on removes it. A backup made since
  then keeps it, with the recovery codes of that time.

## Forgotten password

From the machine, with the server running:

```sh
docker compose exec gatewarden gatewarden reset-password address@example.com
```

Enter the new password, or press Enter without typing anything to generate one. The account's
sessions are closed. To change it when you know it, click your address in the interface.

## Adding a site

“Proxy hosts”, then “Add host”: domain names, address and port of the target, certificate (SSL
tab). If the target is another container, put it on the same Docker network as Gatewarden and enter
its name.

![New host form, “Details” tab: domain name, target address and port](screenshots/host-new.en.webp)

## Protecting a site

Two protections, off by default, are set in each site's settings, “Security” tab.

![Site settings, “Security” tab: firewall set to “Block”, size limits and excluded rules](screenshots/host-security.en.webp)

### Web application firewall (WAF)

It compares each request with the OWASP CRS rules: SQL injection, scripts, access to server files…
It can be wrong, so start by observing.

1. Choose “Observe without blocking” and use the site normally for a few days. The firewall refuses
   nothing.
2. The “Security” page shows what would have been blocked, one line per requested address: click it
   to see the rules and the latest requests. If they were legitimate, “Exclude” removes a rule, for
   that site only.
3. When only real attacks are left, switch to “Block”. A blocked visitor sees a reference: look it
   up on the “Security” page.

![“Security” page: blocked and observed requests, with the site, the reason and the address](screenshots/security.en.webp)

Before turning it on:

- **Throughput:** an inspected request costs the proxy about ten times more CPU. On the test
  machine, it goes from 20,000 to 1,900 requests per second. Leave it off on a site with very heavy
  traffic.
- **APIs, Nextcloud, WebDAV, image registry:** tick “Allow PUT, PATCH and DELETE” and “Allow raw
  binary, image, video and audio uploads”. The content of these uploads is neither inspected nor
  limited in size; the address and headers always are. WebDAV and CalDAV use other methods
  (`PROPFIND`…): exclude rule 911100. If requests are still blocked, keep observing only.
- **Camera or device that sends images:** same option. Without it, the firewall reads the image as
  text and thinks it sees attacks, never the same ones from one image to the next: there is no point
  excluding rules one by one. It is up to the application receiving these files to check who sends
  them and what they contain.
- **Uploads blocked on a specific path:** if an application still refuses to work, enter its “Paths
  without the firewall”, one per line (20 at most). For Seafile: `/seafhttp/`, because it sends large
  files in chunks, which the OWASP rules refuse. Nothing is inspected or limited in size under these
  paths; required sign-in and CrowdSec still apply. Upper and lower case matter. An ambiguous address
  (`..`, `//`, `%2F`…) is still inspected.
- **Analytics:** browsers often send it as plain text (`text/plain`). This type is accepted and its
  content inspected.
- **Data:** 1 MiB per request at most by default, 16 MiB maximum, and 5000 values per JSON document
  or form (not adjustable). When observing, only the beginning is inspected beyond that.
- **Files sent through a form:** 100 MiB at most by default, 1024 MiB maximum. They go through
  Gatewarden's disk (`/data/tmp`) while being inspected. When less than 1 GiB is free, these uploads
  are refused (error 507), even when observing, to keep room for the database and the certificates;
  the dashboard warns you.

### CrowdSec

CrowdSec reads the access log of protected sites, spots repeated attacks and bans their addresses.
It runs in a second container, already included in the single file: in that case, just tick the box
in the site settings. Otherwise, in the `.env` file next to `docker-compose.yml`:

```
COMPOSE_FILE=docker-compose.yml:docker-compose.crowdsec.yml
GATEWARDEN_CROWDSEC_KEY=paste-the-key-here
```

To create the key:

```sh
openssl rand -hex 32
```

Then run `docker compose up -d`, and tick “Refuse addresses banned by CrowdSec” in the site
settings. The first start downloads the CrowdSec rules. If you already use another Compose file, for
streams for example, add it to the same line, separated by `:`.

- **Online service:** off by default. With `GATEWARDEN_CROWDSEC_OFFLINE=false`, you receive the
  community's list of addresses; in return, CrowdSec (the company) receives the addresses of
  attackers spotted on your side.
- **Lifting a ban:** the “Security” page gives the command to copy for each address. It takes up to
  15 seconds to take effect.
- **Never banning an address again:** “Security” page, add it to “Addresses never banned”, alone or
  as a range (`203.0.113.7`, `203.0.113.0/24`, `2001:db8:1::/48`), 100 at most. On an address already
  banned, “Always allow” unblocks it at once. CrowdSec no longer refuses it on any site, even if the
  community list bans it; the firewall and required sign-in still apply. Only put fixed, trusted
  addresses there.
- **Application mistaken for a robot:** a sync client requests dozens of addresses per second, which
  CrowdSec takes for site scraping (`http-crawl-non_statics`). In the site settings, “Security” tab,
  enter its “Paths ignored by CrowdSec”, one per line (20 at most). For Seafile: `/seafhttp/`.
  CrowdSec no longer sees anything that happens there, errors included: choose the most specific path
  possible, never a sign-in page. An address already banned is still refused there, and an ambiguous
  address (`..`, `//`, `%2F`…) still counts. These requests remain on the “Requests” page.
- **When it is down:** your sites stay reachable and the dashboard warns you. Addresses already banned
  are still refused until the next configuration change or restart.
- **Visitor addresses:** behind another proxy or a CDN, all visitors have the same address and would
  be banned together: do not turn CrowdSec on. The dashboard warns you if it only sees a single
  private address, but not in the case of a CDN.
- **Changing the key:** CrowdSec keeps the old one. After changing it in `.env`, run
  `docker compose up -d`, then `docker compose exec crowdsec cscli bouncers delete gatewarden`, then
  `docker compose restart crowdsec`.
- **Access log:** addresses and pages requested, in the `logs` volume, only for sites protected by
  CrowdSec. Requests from never-banned addresses and for ignored paths are not in it.

## Restricting a site to certain people

A restricted site requires signing in before it lets anything through. The people allowed in are
**members**: they have no access to the admin interface, and administrators are not members.

1. **Create the sign-in page.** Choose a name used only for this, for example `auth.example.com`, and
   point it to the machine. In “Members”, “Create the sign-in page”: enter this name and keep a Let’s
   Encrypt certificate. A single page serves all your sites, even on different domains.
2. **Invite someone.** “Add a member”, then send them the link shown. It works once, for 72 hours. The
   person chooses a passkey (fingerprint, face or device code), a password, or one and then the other
   from “My account”. You never know their password.
3. **Restrict the site.** In its settings, “Access” tab: all members, or certain groups and members.
   “Require a passkey” refuses sign-ins with a password alone. A member without a passkey can create
   one with their password: for a sensitive site, check that everyone already has theirs.

![Site settings, “Access” tab: site open to the “family” group only](screenshots/host-access.en.webp)

![Sign-in page as a visitor sees it: passkey, or name and password](screenshots/signin.en.webp)

Good to know:

- **The target must stay private.** Gatewarden protects the path that goes through it. If the
  service's port is published, anyone can reach it directly.
- **Lost access:** create a new invitation link. If a device is stolen, first remove its passkey in the
  member's settings: its sessions are closed.
- **Removing access** (member deleted, disabled or taken out of a group) takes effect on the next
  request, on all sites. One exception: a WebSocket connection already open lasts 24 hours at most;
  `docker compose restart` cuts them all.
- **Changing the name of the sign-in page** signs out all members and makes every passkey unusable:
  they are tied to that name. Gatewarden reminds you before saving.
- **Passkeys and certificate:** browsers refuse passkeys on a page whose certificate is not trusted.
  With the internal authority, install it on each device.
- **Session length:** 24 hours without a visit, 7 days at most, 30 days with “Stay signed in”. You can
  change this in “Members”.
- **Password attempts:** 5 per address in 15 minutes and 20 per name per hour. Depending on the Docker
  network, all visitors may carry the gateway's address: the per-address limit therefore does not
  apply to private addresses.
- **Limits:** sites must be served on port 443. A restricted site shown in a frame (`iframe`) on
  another domain cannot open the sign-in page. “Sign in with Gatewarden” (OIDC) does not exist yet.
- **Sign-in page down:** restricted sites return an error, never their content. The admin interface
  does not depend on it.

### Mobile apps and webhooks

An application that does not open a browser cannot sign in on the page. In “Advanced”, open without
sign-in only the paths it needs, for example `/api/`. **The whole internet can then call them**: the
service must have its own protection, such as a token. An ambiguous address (`..`, `//`, encoded
characters) always requires signing in.

### Passing the identity to the service

The service receives `Remote-User`, `Remote-Name`, `Remote-Email` and `Remote-Groups` (separated by
commas). Some applications can use them to open the matching account. Gatewarden strips these headers
from what visitors send, but the service must be reachable only through Gatewarden: otherwise, anyone
can write them. On a path open without sign-in, they are absent.

### LDAP directory (optional)

If you already have a directory (LLDAP, OpenLDAP, Active Directory), “Members”, then “Set up the
directory”. Start from a template, enter the address, a read-only account and the base, then try it
with a name before saving.

- People sign in with their directory name and password, and appear in “Members” the first time they
  sign in. They can then add a passkey.
- A directory group counts as a group of the same name created here. You can restrict a site to a
  group before anyone has signed in: “Other groups”.
- Groups are read again during visits. A person removed from the directory or from a group loses
  access within 10 minutes at most, if the directory responds.
- **To remove access for someone in the directory, disable them** in “Members”. If you delete them,
  they come back the next time they sign in.
- Directory down: open sessions continue, but no LDAP member can sign in. Members created here are not
  affected.
- If names are identical, the member created here wins.
- The password of the read-only account is stored in clear text in `/data`, like the DNS credentials.
  Give it as few permissions as possible.
- Without encryption (`ldap://` without StartTLS), passwords travel in clear text: keep this for a
  Docker network on the same machine.

> Only LLDAP is tested end to end. The settings for OpenLDAP and Active Directory follow their
> documentation and have not been tried.

## Following the traffic

Every request received by your sites is recorded, unless you set it otherwise. Two pages use this.

**“Requests”** lists them, most recent first. Click a line to open it; click an address, a code or a
site to keep only its requests. The page's address contains the search: you can save it or give it to
another administrator.

![“Requests” page: filters, then one line per request with the code, site, address and country](screenshots/requests.en.webp)

- **A site responds badly:** search for code `5xx`. 502 or 504: the target did not respond; the request
  details say why (connection refused, name not found, timeout…). Requests from before 0.6.3 do not have
  this detail. 500 almost always comes from the target: read its own logs at the time shown.
- **A visitor is refused:** ask for their address or the reference shown, and search for it. “Banned
  address” comes from CrowdSec, “Firewall” from the WAF (the rule is in the details) and “Sign-in
  required” from a restricted site.
- **You are trying out a setting:** “Follow live”, then open the site.

**“Statistics”** counts requests, errors, refusals and data sent per hour, day or month, for one site or
for all, and ranks countries, addresses, paths and browsers.

![“Statistics” page: requests per hour over 24 hours, errors, refusals and data sent](screenshots/stats.en.webp)

### Visitor countries

Two letters follow each address (`FR`, `DE`…); hover to see the country's name. Clicking them in
“Requests” keeps only that country, and “Statistics” ranks them.

- **Nothing leaves your machine:** the country database ships in the image. It comes from
  [DB-IP](https://db-ip.com) and changes with each Gatewarden version.
- **Keeping it up to date:** “Requests”, “Settings”, “Update countries every month”. This is off at
  first, because Gatewarden then calls `download.db-ip.com`: DB-IP sees your server's address, never your
  visitors'. The file received is checked; if it is bad or missing, the current database stays in use and
  the same page says why. This choice is not in the backups: tick it again after restoring on another
  machine.
- **This is not the visitor's position**, but the country registered for their address. A VPN, a hosting
  provider or some mobile operators show their own. The database is sometimes wrong: in December 2026, it
  places one of Google's IPv6 ranges in Canada.
- **No country:** an address on your local network, or unknown to the database. If no visitor has one,
  Gatewarden probably does not see their real address, but that of another proxy or of the Docker network.
- **Blocking a country** is not possible.

### What is kept

| Level, in the site settings | Requests | Statistics |
|---|---|---|
| All, with parameter values | yes | yes |
| All, in detail (default) | yes | yes |
| Statistics only | no | yes |
| None | no | no |

- **For a request:** date, site, visitor's address, method, path, code, duration, sizes, browser,
  referring page and signed-in member. For parameters, only the **names** are kept (`page?id=…`); no
  cookie, content or password. A token placed in the path itself (`/link/abc123`) is visible, however.
- **Parameter values:** “All, with parameter values” keeps the whole address (`page?id=12`), for future
  requests only. These values often contain tokens, passwords or your visitors' data: choose this level
  for the time of an investigation, then go back to the previous one. Those already recorded stay until
  they expire, or until “Delete everything”. The addresses of the sign-in portal and the referring page
  never have these values.
- **How long:** 30 days and 500 MiB at most, that is about one and a half million requests. The oldest go
  first. Statistics, which hold no visitor data, stay for 13 months. All of this is set in “Requests”,
  “Settings”.
- **Disk almost full:** below 512 MiB free, details are no longer recorded; statistics continue and the
  dashboard warns you.
- **Backups:** requests and statistics are **not** in them. Restoring leaves those of the machine in place.
- **Disabled site:** nothing is kept if its level is not one of the “All” levels; otherwise its requests
  are filed under “Other names”.
- **Throughput:** on the test machine, the proxy goes from 50,000 to 38,000 requests per second with
  details, and to 41,000 with statistics alone. If too many arrive at once, details are skipped; sites are
  never slowed down. The number skipped is displayed.

### Visitor data

An IP address is personal data: in Europe, the GDPR requires you to tell your visitors what you keep, why
and for how long. For example: “For security and troubleshooting, this site records IP addresses, pages
requested and the browser for 30 days.” This is not legal advice.

To keep less:

- “Remove the end of visitors’ addresses”: `203.0.113.7` becomes `203.0.113.0`. Requests already recorded
  keep their full address until they expire.
- “Delete everything” immediately deletes the requests and statistics of all sites.
- The errors Caddy writes to the container logs (`docker compose logs`) and the log read by CrowdSec always
  contain the visitor's full address, and the address requested with its parameter values. Docker keeps the
  former for as long as the container exists, unless you
  [limit their size](https://docs.docker.com/engine/logging/drivers/json-file/).

## Getting notified

The “Alerts” page shows current and past problems. To receive a message, turn on a delivery method, click
“Send a test”, then “Save”.

![“Alerts” page: current problems, solved problems and delivery methods](screenshots/alerts.en.webp)

| Alert | When |
|---|---|
| Target not responding | 3 failed connections in a row, one per minute |
| Silent connector | 5 minutes of silence, if a site or a stream depends on it |
| Certificate | expired or about to expire for 10 minutes; impossible to obtain for an hour |
| Errors on a site | at least 20 5xx errors and 10% of requests, in 10 minutes |
| Wave of blocked requests | 100 requests blocked by the firewall on a site in 10 minutes (adjustable) |
| Configuration refused | Caddy refuses the saved configuration |
| CrowdSec | unreachable, or key refused, for 10 minutes |
| Disk almost full | less than 1 GiB free |
| Automatic backup overdue | 30 hours without success to a destination that is turned on |

One message announces the problem, another says it is solved, with one reminder a day in between. A problem
that comes and goes is called “unstable” and makes no more noise. At most 6 messages go out per hour; beyond
that, new ones wait and leave together.

### By email

Gatewarden goes through your provider, with the settings it gives for an email program. For example:

| Field | Example |
|---|---|
| SMTP server | `smtp.example.com` |
| Encryption and port | TLS, 465; or STARTTLS, 587 |
| Username and sender | `alerts@example.com` |
| Password | often an **app password**, to be created with the provider |

“None” as encryption is only for a local relay without a username: Gatewarden never sends a password in clear
text.

### On your phone, with ntfy

1. Install the [ntfy](https://ntfy.sh) app and subscribe to the topic suggested by the page.
2. Keep `https://ntfy.sh`, or enter your own server and, if it asks for one, a token.

On the public server, anyone who knows the topic's name can read the messages: keep the suggested name, which
is impossible to guess. The messages contain the names of your sites.

### By webhook

Gatewarden sends a JSON `POST` request to the chosen address, with the `Authorization` header if it is filled
in. A 2xx response counts as received; redirects are not followed.

```json
{
  "status": "problem",
  "title": "Gatewarden: photos.example.com is not responding",
  "text": "The full text, in the configured language.",
  "alerts": [
    {
      "status": "new",
      "kind": "target",
      "subject": "photos.example.com",
      "detail": "refused",
      "count": 0,
      "since": "2026-12-25T10:00:00Z",
      "ended": null
    }
  ]
}
```

- `status` of the message: `problem`, `solved` or `test`. Of an alert: `new`, `ongoing` or `solved`, in which
  case `ended` gives the time it ended.
- `kind`: `target`, `connector`, `certificate`, `errors`, `waf`, `config`, `crowdsec`, `disk` or `backup`.
- `detail` gives the cause: `refused`, `timeout`, `name`, `unreachable` or `not_allowed` for `target`;
  `failed`, `expiring` or `expired` for `certificate`; `unreachable` or `bad_key` for `crowdsec`; a `backup_…`
  code (for example `backup_auth`, `backup_full` or `backup_unreachable`) for `backup`; empty otherwise.
- `count`: number of errors (`errors`) or blocked requests (`waf`) in 10 minutes, MiB free (`disk`); 0
  otherwise.

### If the whole machine goes down

Gatewarden cannot announce its own failure. Every 5 minutes, the “Heartbeat” calls the address given to you by
a service located **elsewhere** (healthchecks.io, or Uptime Kuma in “push” mode on another machine). That
service alerts you when it no longer hears anything: set a delay of about 15 minutes there.

### Good to know

- **Responding is not the same as working.** Gatewarden checks that the target accepts a connection, not that
  the page is right. The alert on 5xx errors complements this, if the site has visits.
- **Requests not kept:** a site at the “None” level has no alert for errors or for blocked requests. The
  “Alerts” page names these sites.
- **“Silent connector” unticked:** each of its sites then raises its own alert.
- **Machine turned off on purpose:** tick the site in “Sites not to watch”.
- **Message not sent:** retried after 1, 5, 15, then every 60 minutes, for as long as needed, with an
  up-to-date text. A “solved” message still waiting is lost if Gatewarden restarts. The page gives the cause
  of the last failure.
- **Secrets:** passwords, tokens and addresses to call are stored in clear text in `/data`, and never shown
  again. Changing server requires entering them again.
- **Restoring:** the settings are in the backup. A copy restored on another machine will therefore also send
  alerts, if the old one is still running.

## Monitoring with another tool

Prometheus, Grafana, Uptime Kuma, Home Assistant… can read the state of Gatewarden. At the bottom of the
“Alerts” page, click “Turn on monitoring” and copy the token: it is shown only once. The tool presents it in the
`Authorization: Bearer <token>` header, never in the address.

![Monitoring card once turned on: the two addresses to read and the token, shown only once](screenshots/monitoring.en.webp)

| Address | Content |
|---|---|
| `/metrics` | metrics in Prometheus text format |
| `/api/v1/status` | `ok`, or `problem` and the list of current alerts, in JSON |

To try it, from the Gatewarden machine:

```sh
curl -H "Authorization: Bearer YOUR_TOKEN" http://127.0.0.1:81/api/v1/status
```

The tool must be able to reach the admin interface: same machine, local network or VPN (see “Exposing the
interface to the local network”). Do not open the interface to the internet for this. Over HTTP, the token
travels in clear text: stay on a trusted network.

### Prometheus

```yaml
scrape_configs:
  - job_name: gatewarden
    scrape_interval: 30s
    authorization:
      credentials: YOUR_TOKEN
    static_configs:
      - targets: ["192.168.1.10:81"]
```

| Metric | Labels | Meaning |
|---|---|---|
| `gatewarden_info` | `version` | version in use |
| `gatewarden_problems` | `kind` | current alerts, by kind |
| `gatewarden_requests_total` | `site`, `code` | requests: `2xx`, `4xx`…; `none`: visitor left before the response |
| `gatewarden_refused_requests_total` | `site`, `by` | refusals by `waf`, `crowdsec` or `access` (members) |
| `gatewarden_received_bytes_total`, `gatewarden_sent_bytes_total` | `site` | bytes received and sent |
| `gatewarden_request_duration_seconds` | `site`, `le` | durations, without WebSockets |
| `gatewarden_certificate_expiry_timestamp_seconds` | `domain` | end of the certificate's validity |
| `gatewarden_connector_up` | `connector` | 1 if the connector is online |
| `gatewarden_disk_free_bytes` | | space available for data |
| `gatewarden_backup_last_success_timestamp_seconds` | `destination` | last automatic backup; 0: none |

Examples for Grafana: requests per second for each site, then share of 5xx errors.

```
sum by (site) (rate(gatewarden_requests_total[5m]))
```

```
sum by (site) (rate(gatewarden_requests_total{code="5xx"}[5m])) / sum by (site) (rate(gatewarden_requests_total[5m]))
```

### Uptime Kuma

Choose an “HTTP(s) - JSON Query” monitor pointing to `/api/v1/status`, add the header
`{"Authorization": "Bearer YOUR_TOKEN"}`, with the expression `status` and the expected value `ok`.

### Good to know

- **Counters:** they start again from zero when Gatewarden starts, which Prometheus can handle. Clearing the
  request history does not change them.
- **Missing sites:** a site that is disabled, or whose requests are not kept (level “None”), has no counters.
  `_unknown` groups unknown names.
- **Problems:** these are the ones on the “Alerts” page. An unticked alert does not appear there, and a problem
  only appears after the same delay. The response is still `200`: an address that no longer responds means that
  Gatewarden itself is stopped.
- **What the token can see:** the names of your sites, certificates and connectors, their traffic and their
  problems. No visitor address, requested page or setting, and it cannot change anything. If it leaks, “Replace
  the token” cancels the old one at once.
- **Stability:** metrics may be added; these will not change name.

## Redirecting or closing a domain

- “Redirects”: the domain sends visitors to another address. “Keep the requested path” adds the path and
  parameters: `old.com/a?b=1` leads to `new.com/a?b=1`. Browsers remember a permanent redirect (301 or 308) for a
  long time: try a temporary one first. With 301 and 302, a submitted form becomes a simple read; 307 and 308
  keep the method.
- “404 hosts”: the domain responds 404, with a valid certificate. A browser sees a plain page, light or dark; an
  application, an empty response. In the settings, change its title and message, or choose “Your own HTML page” to
  start from the template and edit everything (64 KiB at most), with the preview below the settings. An image goes
  in the code (`data:`) or is loaded from another site: the domain serves no file. Only paste code you trust:
  visitors run it. A name with no entry at all keeps an empty 404 response.

![“Redirects” page: an old domain sent to the blog, path kept](screenshots/redirects.en.webp)

A name belongs to a single entry, whatever the page.

## TCP and UDP streams

A stream relays a port as is to a service that is not a website: database, game server, DNS… Docker must publish the
ports beforehand; none is published by default.

With the single file, remove the `#` and the space after it in front of the two `20000-20019` lines of `ports` and in
front of `GATEWARDEN_STREAM_PORTS`. With several files, in a `.env` file next to `docker-compose.yml`:

```sh
COMPOSE_FILE=docker-compose.yml:docker-compose.streams.yml
GATEWARDEN_STREAM_PORTS=20000-20019
```

Then apply; the “TCP/UDP streams” page now lets you add some:

```sh
docker compose up -d
```

- The range (100 ports at most, or a single port) is published over TCP and UDP, on all the machine's addresses.
  Docker opens these ports even if a firewall such as `ufw` closes them: publish only what you need. A published port
  without a stream leads nowhere.
- The target service sees Gatewarden's address, not the visitor's: its per-address rules and its logs no longer tell
  clients apart.
- A stream bypasses everything that protects sites (HTTPS, firewall, sign-in). The service must protect itself.
- Disabling or deleting a stream refuses new connections; those already open run to their end. To cut them:
  `docker compose restart`.
- Reducing the range deletes nothing: the streams affected are marked “Port not published”.
- Gatewarden refuses a stream that leads to its own interface: it connects to the target when you save, to recognize
  it. This is a safeguard, not a barrier: a name that changes address afterwards is not checked again. If a version
  before 0.9.4 let you create one, delete it: its visitors escape the limit on sign-in attempts.

![“TCP/UDP streams” page: a Minecraft server over TCP and a Mumble server over UDP](screenshots/streams.en.webp)

## Publishing a service on another machine

The service runs elsewhere: at home while Gatewarden is on a rented server, in another office, behind a router without a
fixed address. A **connector** links it: a small container started near the service, which calls Gatewarden through a
WireGuard tunnel. It opens no port, needs no privileges and has no access to Docker.

### Once: open the connector port

On the Gatewarden machine, with the single file: remove the `#` and the space after it in front of `"51820:51820/udp"`
and in front of `GATEWARDEN_WIREGUARD_PORT`. With several files: in `.env` next to `docker-compose.yml` (if
`COMPOSE_FILE` is already there, add to it: files are separated by `:`):

```sh
COMPOSE_FILE=docker-compose.yml:docker-compose.connectors.yml
GATEWARDEN_WIREGUARD_PORT=51820
```

**First check that this port is free**: if WireGuard is already running on this machine, it is probably using it, and
Docker could no longer start Gatewarden or any of your sites. This command must print nothing:

```sh
ss -lun | grep 51820
```

Otherwise, choose another port, for example 51821 (in `.env`, or in the three places of the single file). Then:

```sh
docker compose up -d
```

If Docker answers “port is already allocated” or “address already in use”, Gatewarden is stopped: change the port in the
same way and run the same command again.

Port 51820/**UDP** must be reachable from the internet: forward it to this machine on your router, and open it with your
hosting provider if it has a firewall. It responds to nobody but your connectors.

### For each machine: start a connector

1. “Connectors” page, “Add a connector”: a name and, the first time, Gatewarden's public address.
2. Save the file shown on the remote machine, under the name `docker-compose.yml`, in an empty folder. It contains a
   secret and is shown only once.
3. In that folder: `docker compose up -d`. The page changes to “Connected”.

![docker-compose.yml file of a new connector, to copy or download](screenshots/connector-file.en.webp)

![“Connectors” page: the “office” connector is connected and serves one site](screenshots/connectors.en.webp)

Then, in the settings of a site or a stream: “Where is the target?”, then “Behind the connector …”. **The target's address
is the one the connector sees.** “Try” says whether it can reach it, and if not, why.

**Example 1: a container on the same machine.** The connector must be on its Docker network. For a Jellyfin started in a
`jellyfin` folder, this network is usually called `jellyfin_default` (`docker network ls`). At the end of the connector's
file, remove the `#` from the lines provided:

```yaml
    networks: [default, services]

networks:
  services:
    name: jellyfin_default
    external: true
```

then `docker compose up -d`. Target: `jellyfin`, port `8096`. Jellyfin no longer needs to publish its port.

**Example 2: another device on the remote network.** Nothing to change. Target: `192.168.1.10`, port `5000`.

**Example 3: a service on the machine itself**, outside Docker. Target: `host.docker.internal` and its port. The service
must listen on something other than `127.0.0.1`.

### Good to know

- The service sees the connector's address. The visitor's is in the `X-Forwarded-For` header, as for other sites; for a
  stream, it is lost.
- Firewall, CrowdSec, restricted access and certificates work as for other sites. Certificates stay on Gatewarden.
- **Whoever administers Gatewarden can reach everything the connector can reach**, so by default its whole network. To
  limit it, use `GATEWARDEN_ALLOW` in the connector's file, for example `"jellyfin:8096, 192.168.1.10:*"`: the limit is set
  over there, and Gatewarden cannot lift it.
- One token per connector. The same one started in two places is reported: they cut each other off. Token lost or
  disclosed: “New token”, and the old one is worth nothing.
- If Gatewarden's public address changes: with a domain name, just update that name; with an IP address, change it on the
  page, then give each connector a new token.
- When a connector goes silent, its sites wait a few seconds, then respond 502; the dashboard warns you. Everything resumes
  by itself when it comes back. A service cut off during a download does not resume it.
- If the remote machine's line is saturated, by large downloads for example, new visits may get a 502 error while waiting.
- Updating a connector: when the page asks for it, write the image shown in its file, then `docker compose up -d`. For a
  simple fix: `docker compose pull && docker compose up -d`.
- A connector keeps its connection alive permanently: about ten MB a day.

### It does not connect

On the remote machine, `docker compose logs connector` says what is missing; these logs are in French. Most often:

- “ne répond pas” (not responding): the UDP port does not reach Gatewarden (router, hosting provider's firewall), or the
  remote network forbids UDP, as some company networks do.
- Nothing works after the remote machine's clock changed: if it went back, Gatewarden ignores the connector, for security,
  until the clock has caught up with the old time. Set it right, or restart Gatewarden.
- You changed `GATEWARDEN_WIREGUARD_PORT`: also change the port in the public address (`vpn.example.com:51821`), then give
  each connector a new token. The port is written in the token.

## Certificates

The “Certificates” page gives the state and expiry of each name. “Issuance failed” shows the reason given by Caddy, which
tries again by itself; the usual causes are a name that does not point to the machine or closed ports 80 and 443. After a
restart, a failure only appears at the next attempt.

## DNS certificates and `*.` names

DNS validation (DNS-01) needs no open port and allows wildcard certificates such as `*.example.com`.

1. “DNS” page: “Add an account”, choose the provider and enter its credentials.
2. In a host's settings, SSL tab: “Let’s Encrypt” certificate, then “Certificate validation”: through DNS, with *your
   account*.

![Host settings, SSL tab: Let’s Encrypt certificate validated through DNS with an OVH account](screenshots/host-ssl.en.webp)

The names must also point to the machine (A or AAAA record) for visitors to reach it.

Providers: acme-dns, AWS Route 53, Azure DNS, Cloudflare, deSEC, DigitalOcean, DuckDNS, Gandi, GoDaddy, Google Cloud DNS,
Hetzner, Infomaniak, IONOS, Linode, Namecheap, Netlify, OVH, Porkbun, PowerDNS, RFC 2136 (BIND, Knot…), Scaleway, Vultr.

Give the token as few permissions as possible, limited to the zone when the provider allows it:

| Provider | Permissions |
|----------|-------------|
| OVH | Create the application and the key on OVH's “createToken” page, with `GET`, `POST`, `PUT` and `DELETE` on `/domain/zone/example.com/*`. Endpoint: `ovh-eu`, `ovh-ca` or `ovh-us` |
| Gandi | Personal access token with management of the domains' technical configuration |
| Cloudflare | API token with `Zone / DNS / Edit` and `Zone / Zone / Read` |
| AWS Route 53 | `route53:ListHostedZonesByName`, `ListResourceRecordSets`, `ChangeResourceRecordSets`, `GetChange` |
| Google Cloud DNS | JSON key of a service account (the only type accepted) with the “DNS Administrator” role |
| Hetzner | Token from the Hetzner console (Cloud API); the old DNS console is closed |
| Others | A token limited to managing DNS records |

> Only the RFC 2136 chain is tested end to end. For the other providers, the settings are checked by Caddy but no issuance
> has been tried: start with Let’s Encrypt's staging server (`GATEWARDEN_ACME_CA`, below).

Credentials are stored **in clear text** in `/data` (readable only by the machine's administrator): protect your backups. They
are never shown again and are masked in the logs. To edit an account: leave a secret empty to keep it, or tick “Clear the saved
value” if it is optional. Changing the server's address (PowerDNS, acme-dns) requires entering the secret again. Curly braces are
refused in credentials.

If your network intercepts DNS queries and the propagation check fails, set resolvers with `GATEWARDEN_ACME_DNS_RESOLVERS`.

## Importing a certificate

“Certificates” page, “Import a certificate”: paste or choose the certificate with its chain (`fullchain.pem`) and its private key,
in PEM format. The key must not have a password. Then, in a host's settings, SSL tab: “Imported certificate”.

- The certificate must cover all the host's names; `*.example.com` covers `app.example.com`, but neither `example.com` nor
  `a.b.example.com`.
- Gatewarden **does not renew it**. The page warns you 14 days before it expires; “Replace” puts the new one into service without
  interruption.
- The private key is stored **in clear text** in `/data`, like the DNS credentials. It is never shown again and is masked in the
  logs.
- If an imported certificate also lists a name served by Let’s Encrypt on another host, either may be presented for that name.

## HTTP/3 under heavy load

If the logs say “failed to sufficiently increase receive buffer size”, HTTP/3 works but hits a ceiling. Increase the UDP buffers of
the machine (not of the container), then restart Gatewarden:

```sh
printf 'net.core.rmem_max=7500000\nnet.core.wmem_max=7500000\n' | sudo tee /etc/sysctl.d/60-gatewarden.conf && sudo sysctl --system
```

## Settings

| Variable | Purpose |
|----------|---------|
| `GATEWARDEN_ACME_EMAIL` | Contact address given to Let’s Encrypt |
| `GATEWARDEN_ADMIN_BIND` | Address of the machine on which to publish port 81 (default `127.0.0.1`) |
| `GATEWARDEN_ADMIN_ALLOW_PROXY` | `true` to access the interface through a reverse proxy (refused by default) |
| `GATEWARDEN_ACME_CA` | Another ACME server (HTTPS), for example Let’s Encrypt's staging server: `https://acme-staging-v02.api.letsencrypt.org/directory` |
| `GATEWARDEN_ACME_DNS_RESOLVERS` | Resolvers (separated by commas) that check DNS-01 propagation |
| `GATEWARDEN_STREAM_PORTS` | Port or range for streams, with `docker-compose.streams.yml` |
| `GATEWARDEN_WIREGUARD_PORT` | UDP port for connectors, with `docker-compose.connectors.yml` (default 51820) |
| `GATEWARDEN_CONNECTOR_IMAGE` | Image written in the connectors' file, if you build your own (`docker build --target connector`) |
| `GATEWARDEN_VERSION` | Version of the published image (default `0.9`) |
| `GATEWARDEN_ACME_CA_ROOT` | Root certificate of that server, if it is private: path in the container, where the file must be mounted |

## Exposing the interface to the local network

The interface uses **HTTP, without encryption**. By default it can only be reached from the machine. For the local network:

```sh
GATEWARDEN_ADMIN_BIND=192.168.1.10 docker compose up -d
```

Use the machine's address on that network, never `0.0.0.0` on a machine exposed to the internet, and do not forward port 81 on your
router. The password and the session travel in clear text on this network: turn on
[two-factor authentication](#two-factor-authentication), so that a stolen password is no longer enough to get in. It does not prevent
the theft of an open session. For remote access, use an SSH tunnel or a VPN.

By default, Gatewarden refuses requests relayed by a proxy (`X-Forwarded-For`, `Via`… headers): a host pointing to port 81 therefore
does not publish the interface. If you deliberately place it behind an HTTPS proxy, set `GATEWARDEN_ADMIN_ALLOW_PROXY=true`. If that
proxy is Gatewarden itself, the limit on sign-in attempts applies per visitor; with another one, it is shared by all of its visitors.

The sign-in portal and its passkey then protect only what goes through that name. An application on the same Docker network, if it were
compromised, could still reach `http://gatewarden:81` directly: turn on [two-factor authentication](#two-factor-authentication).

## Backing up and restoring

The “Backup” page downloads a single encrypted file: database, accounts, DNS credentials, certificates and their keys, ACME accounts and
internal authority. You are asked for your password again, and for a **passphrase** of at least 12 characters. Keep it somewhere other
than on this server: without it, the file cannot be recovered. Your `.env` file is not in the backup, nor are the
[requests and statistics](#what-is-kept).

Restoring replaces **everything**, accounts included, and restarts Gatewarden: sites are cut off for a few seconds and everyone has to
sign in again. The whole file is checked first; if it is refused, nothing changes. A backup from an older version is migrated; one from a
newer version is refused. Access rules also return to their state at the time: a site restricted after the backup becomes **public** again,
and a member deleted since then reappears.

- **New machine:** start Gatewarden, then “Restore a backup” on the setup screen, with the token from the logs.
- **Going back:** the state before the last restore stays in `/data/before-restore`, in clear text like the rest of `/data` (see below).
  Delete it when you no longer need it.
- **Connector tokens:** restoring brings back those of the backup. If you have renewed a token since because it had leaked, renew it again.
- **Memory:** a backup or a restore needs 256 MiB for about a second.
- **Size:** 64 MiB at most for the file, 512 MiB once opened. Beyond that, the backup is refused when it is created.

To undo the last restore, put the previous state back; that of the restore is kept in `/data/replaced` (delete this folder if it already
exists):

```sh
docker compose stop
```

```sh
docker compose run --rm --no-deps --entrypoint sh gatewarden -ec 'cd /data; mkdir replaced; mv gatewarden.db* caddy replaced/; mv before-restore/* .; rmdir before-restore'
```

```sh
docker compose start
```

The format is that of [age](https://age-encryption.org): `age -d file.age | tar -xz` opens a backup without Gatewarden.

### Automatic backups

The “Backup” page sets them up. Every night at 3 a.m. (you can choose the time), Gatewarden makes an encrypted backup, **reads it back in
full**, copies it to each destination that is turned on, checks that the copy is complete, and only then deletes the old ones. Nothing is on
at first. The first one takes place within a minute of saving, or ten minutes after startup if Gatewarden has just started.

![Automatic backups: last success, destinations, time, number of copies and passphrase](screenshots/backup.en.webp)

- **Passphrase:** stored on the server, in clear text in `/data`, and never shown again. **Write it down elsewhere**, and verify your note with
  “Check”: without it, the copies are unreadable. If you change it, old copies keep the old one.
- **Copies kept:** 7 days, 4 weeks and 6 months, that is 17 files at most. Only the files of this installation are deleted; the folder may contain
  other things, but not tens of thousands of files: its list would no longer be read.
- **Failure:** retried after 5, 15, then every 60 minutes, without affecting the other destinations. After 30 hours without success, an
  [alert](#getting-notified) goes out, if you have set up a delivery method. The dashboard shows the failure at once.
- **After a restore**, the installation takes a new name: earlier copies are no longer listed or deleted. This way, a test machine restored from
  your backup never touches the copies of the real one. But it also makes its own: turn them off there.

#### To another machine, over SFTP (like `scp`)

Almost any machine you can reach with `scp` will do. In Gatewarden, tick “SFTP”, enter the server and the user, then “Create Gatewarden’s key”: add
the line shown to that user's `~/.ssh/authorized_keys`. “Test” shows the server's fingerprint, to compare with the one it gives itself:

```sh
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

If this fingerprint ever changes, nothing more is sent.

Better than an ordinary account: an account without a shell, locked in its folder. On the receiving server, as root:

```sh
useradd --system --home-dir /srv/gatewarden --shell /usr/sbin/nologin gatewarden
```

```sh
mkdir -p /srv/gatewarden/copies /etc/ssh/keys && chown gatewarden /srv/gatewarden/copies
```

Paste the key's line in `/etc/ssh/keys/gatewarden`, add this at the end of `/etc/ssh/sshd_config`, then reload the SSH service. The folder to enter in
Gatewarden is then `copies`.

```
Match User gatewarden
    AuthorizedKeysFile /etc/ssh/keys/%u
    ChrootDirectory /srv/gatewarden
    ForceCommand internal-sftp
    AllowTcpForwarding no
    X11Forwarding no
```

#### To S3 storage

OVH, Scaleway, Backblaze, MinIO… Enter the service's address (`https://s3.gra.io.cloud.ovh.net`), the region (`gra`), the bucket, already created, and a
key used only for this.

**A key that cannot delete** protects your copies from an intruder in control of Gatewarden: give it only `s3:ListBucket`, `s3:GetObject` and
`s3:PutObject`, turn on **versioning** for the bucket (without it, rewriting a file erases it), and let a rule at the hosting provider remove old files.
Gatewarden then reports that deletion is refused; this is intended.

#### To Nextcloud or another WebDAV server

The address of a Nextcloud folder has the form `https://cloud.example.com/remote.php/dav/files/USER/gatewarden`. Create an app password (Settings,
Security) instead of giving yours. HTTPS is required, with a valid certificate. The last folder is created if it is missing.

#### To a folder on the machine

For a NAS already mounted or a second disk, add this line under `volumes:` in the `gatewarden` service, then `docker compose up -d`:

```yaml
      - /mnt/nas/gatewarden:/backups
```

- A folder **on the same disk** does not protect against the failure of that disk.
- A NAS mounted **after** Gatewarden is not seen: restart the container in that case. And if the NAS is not mounted at all, the files go to the local disk
  instead. A [Docker NFS or CIFS volume](https://docs.docker.com/engine/storage/volumes/) avoids both.
- The files belong to root. An NFS share often refuses this (`root_squash`).

#### Testing your backup

A backup that has never been restored is only a hope. From time to time, download a copy from the “Backup” page, then restore it on a test machine or,
without touching the real one, in a throwaway Gatewarden:

```sh
docker run --rm --name gatewarden-test -p 127.0.0.1:8181:81 ghcr.io/xavfmp/gatewarden:0.9
```

Open `http://127.0.0.1:8181`, “Restore a backup”, with the token shown in the terminal. `Ctrl+C` erases everything. This test uses your real settings: it can
send alerts and, after ten minutes, backups. Stop it before then.

#### With `cron`

The `gatewarden backup` command still exists, for those who prefer their own scripts. It reads the passphrase on its input and writes the backup to its
output:

```
15 3 * * * cd /path/to/gatewarden && umask 077 && docker compose exec -T gatewarden gatewarden backup < passphrase.txt > partial.age && mv partial.age "gatewarden-$(date +\%F).age"
```

To switch to automatic backups, use the same passphrase, then remove this line from `crontab -e`.

## Updating

Make a backup, then:

```sh
docker compose pull && docker compose up -d
```

`GATEWARDEN_VERSION` (in `.env`) chooses the version: `0.9`, the default, follows the fixes of version 0.9; `0.9.0` follows nothing. Read `CHANGELOG.md` before
changing the second number. If you build the image:

```sh
git pull && docker compose up -d --build
```

The database is migrated at startup, after being copied to `gatewarden.db.vN.bak`. An older version refuses to start on a newer database. To go back to an old
version, you therefore have to start from an empty `data` volume and restore into it the backup made before the update.

From version 0.8: replace `0.8` with `0.9` in the Compose file, or in `GATEWARDEN_VERSION`, otherwise you stay on 0.8. You sign in as before for as long as you do
not turn on [two-factor authentication](#two-factor-authentication). A script that adds or deletes administrators through the API must now also send the password.

From version 0.7: the same. No [automatic backup](#automatic-backups) takes place until you set it up; an existing `cron` line still works.

From version 0.6: the same. No [alert](#getting-notified) goes out until you set it up.

From version 0.4: nothing to do. No additional port is opened.

From version 0.3: requests to all your sites are now [recorded](#what-is-kept), including visitor addresses. Set it site by site if you do not want this.

From version 0.1: nothing to do. The database is migrated; the firewall and CrowdSec are off on your sites.

From version 1C: `docker-compose.yml` no longer builds the image, it downloads it. Your data is kept.

From version 1B: nothing to do. The database is migrated (copy `gatewarden.db.v2.bak`) and your hosts remain proxy hosts. Streams stay closed until you open ports.

From version 1A: nothing to do. The database is migrated (copy `gatewarden.db.v1.bak`), the data files become private, and your hosts are kept. The first build of the
image takes longer.

## Known limitations

- Requests: stream traffic is not recorded. A WebSocket only appears when it closes. The duration of an interrupted response is not known. In a time zone offset by half
  an hour, the days in the statistics start up to half an hour off.
- Firewall: site responses are not inspected, nor are WebSocket messages. The last 500 events are kept in memory and disappear on restart; the “Requests” page keeps the
  blocked requests and their rules.
- The requested path is shown on the “Security” page, without its parameters: a token placed in the path itself (`/link/abc123`) is therefore visible there.
- Behind another proxy or a CDN, Gatewarden only sees that one's address.
- Streams: no TLS terminated by Gatewarden, and no client address passed to the target.
- Connectors: UDP only; a network that blocks it cannot host one. A certificate or an LDAP directory cannot be reached through a connector. When a client has finished
  sending and the target stays silent for five minutes, the connection is closed; a connection that is merely idle is not.
- After a configuration change, open WebSockets are cut after 24 h; restarting the container cuts them at once.
- Creating the first account and the limit on sign-in attempts rely on the client's address. Depending on the Docker network (IPv6 in particular), Gatewarden may see the
  gateway's address instead: the token is then the only protection for the setup.
