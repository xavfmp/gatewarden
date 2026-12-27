<!-- Alertes : problèmes en cours, historique, réglages des envois, et supervision par un outil extérieur. -->
<script lang="ts">
  import AlertSettingsForm from "../components/AlertSettings.svelte";
  import Monitoring from "../components/Monitoring.svelte";
  import { ApiError, api, type Alert, type AlertList, type AlertSettings, type Host } from "../lib/api";
  import { duration, integer, moment } from "../lib/format";
  import { locale, translator } from "../lib/i18n";

  let t = $derived(translator($locale));
  let list = $state<AlertList | null>(null);
  let settings = $state<AlertSettings | null>(null);
  let status = $state<AlertSettings["status"]>({});
  let hosts = $state<Host[]>([]);
  let error = $state("");

  /** Lit les alertes. Un échec laisse ce qui est affiché, et le dit. */
  async function load() {
    try {
      list = await api<AlertList>("GET", "/api/alerts");
      const latest = await api<AlertSettings>("GET", "/api/alerts/settings");
      status = latest.status;
      error = "";
    } catch (e) {
      error = (e as ApiError).code;
    }
  }

  $effect(() => {
    load();
    const timer = setInterval(() => document.hidden || load(), 30_000);
    return () => clearInterval(timer);
  });
  Promise.all([api<AlertSettings>("GET", "/api/alerts/settings"), api<Host[]>("GET", "/api/hosts")])
    .then(([s, h]) => ([hosts, status, settings] = [h, s.status, s])).catch((e) => (error = (e as ApiError).code));

  /** Retient les réglages enregistrés ; le nombre de moyens d'envoi a pu changer. */
  function saved(s: AlertSettings) {
    settings = s;
    load();
  }

  /** Précision d'une alerte : la cause, ou le nombre. */
  function detail(a: Alert): string {
    if (a.kind === "errors" || a.kind === "waf") return t("alerts.count", { n: integer(a.count, $locale) });
    if (a.kind === "backup") return a.detail ? t(`error.${a.detail}`) : "";
    return a.detail ? t(`alerts.detail.${a.detail}`) : "";
  }
</script>

{#snippet rows(alerts: Alert[], past: boolean)}
  <div class="scroll">
    <table>
      <thead><tr><th>{t("alerts.problem")}</th><th>{t("alerts.subject")}</th><th>{t("alerts.since")}</th>{#if past}<th class="number">{t("alerts.lasted")}</th>{/if}</tr></thead>
      <tbody>
        {#each alerts as a (a.id)}
          <tr>
            <td class="wrap"><span class={past ? "" : "bad"}>{t(`alerts.kind.${a.kind}`)}</span><small>{[detail(a), a.unstable ? t("alerts.unstable") : ""].filter(Boolean).join(", ")}</small></td>
            <td class="wrap">{a.subject || t("app.name")}</td>
            <td>{moment(a.since * 1000, $locale)}</td>
            {#if past}<td class="number">{duration((a.ended - a.since) * 1000, $locale)}</td>{/if}
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
{/snippet}

<h1>{t("nav.alerts")}</h1>
<p class="help">{t("alerts.help")}</p>
{#if error}<div class="alert" role="alert"><p>{t(`error.${error}`)}</p></div>{/if}
{#if list}
  {#if list.channels === 0}<div class="alert notice" role="status"><p>{t("alerts.nobody")}</p></div>{/if}
  <div class="pair">
    <section class="box">
      <h2>{t("alerts.open")}</h2>
      {#if list.open.length}{@render rows(list.open, false)}{:else}<p class="empty">{t("alerts.noOpen")}</p>{/if}
    </section>
    <section class="box">
      <h2>{t("alerts.history")}</h2>
      {#if list.history.length}<div class="tall">{@render rows(list.history, true)}</div>{:else}<p class="empty">{t("alerts.noHistory")}</p>{/if}
    </section>
  </div>
{:else if !error}
  <p>{t("common.loading")}</p>
{/if}
{#if settings}<AlertSettingsForm {settings} {hosts} {status} onsaved={saved} />{/if}
<Monitoring />
