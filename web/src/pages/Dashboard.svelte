<!-- Vue d'ensemble : hôtes actifs par variante, état du serveur proxy, dernier échec. -->
<script lang="ts">
  import { ApiError, api, type Certificate, type Host, type HostKind, type SecurityStatus } from "../lib/api";
  import { locale, translator } from "../lib/i18n";
  import { warnings } from "../lib/security";

  let t = $derived(translator($locale));
  let data = $state<{ active: Record<HostKind, number>; attention: number; caddy: boolean; lastError: string } | null>(null);
  let security = $state<SecurityStatus | null>(null);
  let error = $state("");

  // À part : CrowdSec en panne met trois secondes à ne pas répondre.
  api<SecurityStatus>("GET", "/api/security/status")
    .then((s) => (security = s))
    .catch(() => {});
  // Une variante inutilisée n'encombre pas le tableau, sauf les proxys.
  const kinds = [["proxy", "#/hosts"], ["redirect", "#/redirects"], ["notfound", "#/notfound"]] as const;

  /** Nombre d'hôtes actifs de chaque variante. */
  function count(hosts: Host[]): Record<HostKind, number> {
    const active = { proxy: 0, redirect: 0, notfound: 0 };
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
      <div class="alert" role="alert"><p>{t(`crowdsec.warn.${key}`, { address: security.crowdsec.sharedAddress })}</p></div>
    {/each}
  {/if}
  <dl class="facts">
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
