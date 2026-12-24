<!-- Vue d'ensemble : trafic du jour, hôtes actifs par variante, état du serveur proxy, dernier échec. -->
<script lang="ts">
  import { ApiError, api, type Certificate, type Connector, type Host, type HostKind, type LogSettings, type SecurityStatus, type Stats } from "../lib/api";
  import { connectorState, loadConnectors } from "../lib/connectors";
  import { integer, timeZone } from "../lib/format";
  import { locale, translator } from "../lib/i18n";
  import { allSites, logWarnings, requestsLink } from "../lib/requests";
  import { warnings } from "../lib/security";

  let t = $derived(translator($locale));
  let data = $state<{ active: Record<HostKind, number>; attention: number; caddy: boolean; lastError: string } | null>(null);
  let security = $state<SecurityStatus | null>(null);
  let log = $state<LogSettings | null>(null);
  let traffic = $state<Stats | null>(null);
  let silent = $state<Connector[]>([]); // muets, alors que des sites en dépendent
  let error = $state("");

  // À part : CrowdSec en panne met trois secondes à ne pas répondre.
  api<SecurityStatus>("GET", "/api/security/status")
    .then((s) => (security = s))
    .catch(() => {});
  loadConnectors().then((list) => (silent = list.filter((c) => c.enabled && c.users.length && !c.status.connected)));
  // Sans journal, le reste du tableau de bord vaut toujours.
  api<LogSettings>("GET", "/api/logs/settings").then((s) => (log = s)).catch(() => {});
  api<Stats>("GET", `/api/stats?period=24h&tz=${encodeURIComponent(timeZone())}`).then((s) => (traffic = s)).catch(() => {});
  // Une variante inutilisée n'encombre pas le tableau, sauf les proxys.
  const kinds = [["proxy", "#/hosts"], ["redirect", "#/redirects"], ["notfound", "#/notfound"]] as const;

  /** Nombre d'hôtes actifs de chaque variante. */
  function count(hosts: Host[]): Record<HostKind, number> {
    const active = { proxy: 0, redirect: 0, notfound: 0, portal: 0 };
    for (const h of hosts) if (h.enabled) active[h.kind]++;
    return active;
  }

  Promise.all([api<Host[]>("GET", "/api/hosts"), api<{ caddy: boolean; lastError: string }>("GET", "/api/status"), api<Certificate[]>("GET", "/api/certificates")])
    .then(([hosts, status, certificates]) => (data = {
      active: count(hosts),
      attention: certificates.filter((c) => c.state !== "valid" && c.state !== "pending").length,
      ...status,
    }))
    .catch((e: ApiError) => (error = e.code));
</script>

<h1>{t("nav.dashboard")}</h1>
{#if error}
  <div class="alert" role="alert">{t(`error.${error}`)}</div>
{:else if data}
  {#if data.lastError}
    <div class="alert" role="alert"><p>{t("dashboard.lastError")}</p><pre>{data.lastError}</pre></div>
  {/if}
  {#if security}
    {#each warnings(security) as key}
      <div class="alert" role="alert"><p>{t(key, { address: security.crowdsec.sharedAddress })}</p></div>
    {/each}
  {/if}
  {#if log}
    {#each logWarnings(log) as w}
      <div class="alert" role="alert"><p>{t(w.key, { ...w.params })}</p></div>
    {/each}
  {/if}
  {#each silent as c (c.id)}
    <div class="alert" role="alert"><p>{t("dashboard.connector", { name: c.name, state: connectorState(c, $locale).text, users: c.users.join(", ") })} <a href="#/connectors">{t("nav.connectors")}</a></p></div>
  {/each}
  <dl class="facts">
    {#if traffic}
      <div><dt>{t("dashboard.requests")}</dt><dd><a href="#/stats">{integer(traffic.total.requests, $locale)}</a></dd></div>
      <div><dt>{t("dashboard.serverErrors")}</dt><dd class={{ bad: traffic.total.serverErrors }}><a href={requestsLink({ site: allSites, status: "5xx", from: String(traffic.bars[0].at * 1000) })}>{integer(traffic.total.serverErrors, $locale)}</a></dd></div>
    {/if}
    {#each kinds as [kind, href]}
      {#if kind === "proxy" || data.active[kind]}<div><dt>{t(`dashboard.${kind}`)}</dt><dd><a {href}>{data.active[kind]}</a></dd></div>{/if}
    {/each}
    <div><dt>{t("dashboard.certificates")}</dt><dd class={data.attention ? "bad" : "ok"}><a href="#/certificates">{data.attention}</a></dd></div>
    {#if security && security.waf.protected + security.waf.observing}
      <div><dt>{t("dashboard.blocked")}</dt><dd><a href="#/security">{security.waf.blocked}</a></dd></div>
    {/if}
    <div><dt>{t("dashboard.caddy")}</dt><dd class={data.caddy ? "ok" : "bad"}>{t(data.caddy ? "dashboard.running" : "dashboard.stopped")}</dd></div>
  </dl>
{:else}
  <p>{t("common.loading")}</p>
{/if}
