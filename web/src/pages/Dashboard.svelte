<!-- Vue d'ensemble : hôtes actifs, état du serveur proxy, dernier échec. -->
<script lang="ts">
  import { ApiError, api, type Host } from "../lib/api";
  import { locale, translator } from "../lib/i18n";

  let t = $derived(translator($locale));
  let data = $state<{ active: number; caddy: boolean; lastError: string } | null>(null);
  let error = $state("");

  Promise.all([api<Host[]>("GET", "/api/hosts"), api<{ caddy: boolean; lastError: string }>("GET", "/api/status")])
    .then(([hosts, status]) => (data = { active: hosts.filter((h) => h.enabled).length, ...status }))
    .catch((e: ApiError) => (error = e.code));
</script>

<h1>{t("nav.dashboard")}</h1>
{#if error}
  <div class="alert" role="alert">{t(`error.${error}`)}</div>
{:else if data}
  {#if data.lastError}
    <div class="alert" role="alert"><p>{t("dashboard.lastError")}</p><pre>{data.lastError}</pre></div>
  {/if}
  <dl class="facts">
    <div><dt>{t("dashboard.hosts")}</dt><dd><a href="#/hosts">{data.active}</a></dd></div>
    <div><dt>{t("dashboard.caddy")}</dt><dd class={data.caddy ? "ok" : "bad"}>{t(data.caddy ? "dashboard.running" : "dashboard.stopped")}</dd></div>
  </dl>
{:else}
  <p>{t("common.loading")}</p>
{/if}
