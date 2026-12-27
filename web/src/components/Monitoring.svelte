<!-- Supervision en lecture seule par des outils extérieurs : créer, remplacer ou retirer leur jeton. Le jeton n'est montré qu'à sa création. -->
<script lang="ts">
  import { ApiError, api, type Monitoring } from "../lib/api";
  import { moment } from "../lib/format";
  import { locale, translator } from "../lib/i18n";
  import ConfirmDialog from "./ConfirmDialog.svelte";

  let t = $derived(translator($locale));
  let info = $state<Monitoring | null>(null);
  let token = $state("");
  let failure = $state("");
  let busy = $state(false);
  let asking = $state<"replace" | "close" | null>(null);

  api<Monitoring>("GET", "/api/monitoring").then((m) => (info = m)).catch((e) => (failure = (e as ApiError).code));

  /** Crée un jeton, qui annule le précédent, ou ferme l'accès. */
  async function change(method: "POST" | "DELETE") {
    asking = null;
    busy = true;
    failure = "";
    try {
      info = await api<Monitoring>(method, "/api/monitoring");
      token = info.token ?? "";
    } catch (e) {
      failure = (e as ApiError).code;
    } finally {
      busy = false;
    }
  }
</script>

<section class="panel">
  <h2>{t("monitoring.title")}</h2>
  <p class="help">{t("monitoring.help")}</p>
  {#if failure}<div class="alert" role="alert"><p>{t(`error.${failure}`)}</p></div>{/if}
  {#if info}
    {#if info.enabled}
      <dl>
        <dt>{t("monitoring.metrics")}</dt><dd><code>{location.origin}/metrics</code></dd>
        <dt>{t("monitoring.status")}</dt><dd><code>{location.origin}/api/v1/status</code></dd>
      </dl>
      <p class="help">{t("monitoring.header")} <code>Authorization: Bearer …</code></p>
      <p>{t("monitoring.created", { date: moment(info.created * 1000, $locale) })}
        {info.lastRead ? t("monitoring.read", { date: moment(info.lastRead * 1000, $locale) }) : t("monitoring.never")}</p>
    {:else}
      <p>{t("monitoring.off")}</p>
    {/if}
    {#if token}
      <div class="alert notice" role="status">
        <p>{t("monitoring.once")}</p>
        <pre aria-label={t("monitoring.token")}>{token}</pre>
      </div>
    {/if}
    <div class="actions">
      {#if info.enabled}
        <button type="button" class="quiet" disabled={busy} onclick={() => (asking = "close")}>{t("monitoring.close")}</button>
        <button type="button" disabled={busy} onclick={() => (asking = "replace")}>{t("monitoring.replace")}</button>
      {:else}
        <button type="button" disabled={busy} onclick={() => change("POST")}>{t("monitoring.open")}</button>
      {/if}
    </div>
  {/if}
</section>

{#if asking}
  <ConfirmDialog message={t(`monitoring.${asking}Confirm`)} action={t(`monitoring.${asking}`)} onconfirm={() => change(asking === "close" ? "DELETE" : "POST")} oncancel={() => (asking = null)} />
{/if}

<style>
  dl { display: grid; grid-template-columns: max-content 1fr; gap: 0.25rem 1rem; margin: 0.75rem 0; }
  dd { margin: 0; overflow-wrap: anywhere; }
  pre { white-space: pre-wrap; overflow-wrap: anywhere; user-select: all; }
</style>
