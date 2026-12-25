<!-- Mise à jour mensuelle de la base des pays. Elle appelle un service extérieur : c'est à l'administrateur de l'activer. -->
<script lang="ts">
  import { onDestroy } from "svelte";
  import { ApiError, api, type CountryUpdate } from "../lib/api";
  import { moment, monthName } from "../lib/format";
  import { locale, translator } from "../lib/i18n";

  let t = $derived(translator($locale));
  let info = $state<CountryUpdate | null>(null);
  let enabled = $state(false);
  let failure = $state(""), saved = $state(false), busy = $state(false);
  let timer: ReturnType<typeof setTimeout> | undefined;
  let gone = false;
  onDestroy(() => { gone = true; clearTimeout(timer); });

  /** Relit l'état, et recommence tant qu'un téléchargement est en cours. */
  async function load(first = false) {
    try {
      info = await api<CountryUpdate>("GET", "/api/countries/update");
      if (first) enabled = info.enabled;
    } catch { /* la liste des requêtes dit déjà si l'interface ne répond plus */ }
    follow();
  }
  function follow() {
    clearTimeout(timer);
    if (info?.running && !gone) timer = setTimeout(load, 2000);
  }
  load(true);

  /** Enregistre le choix. */
  async function save(event: SubmitEvent) {
    event.preventDefault();
    busy = true;
    failure = "";
    saved = false;
    try {
      info = await api<CountryUpdate>("PUT", "/api/countries/update", { enabled });
      saved = true;
      follow();
    } catch (e) {
      failure = (e as ApiError).code;
    } finally {
      busy = false;
    }
  }
</script>

{#if info}
  <h3>{t("countries.title")}</h3>
  {#if failure}<div class="alert" role="alert"><p>{t(`error.${failure}`)}</p></div>{/if}
  {#if info.problem}<div class="alert" role="alert"><p>{t(`countries.problem.${info.problem}`)} {t("countries.tried", { date: moment(info.tried * 1000, $locale) })}</p></div>{/if}
  <form onsubmit={save}>
    <p role="status">{t("countries.month", { month: monthName(info.month, $locale) })}{#if info.running}{" "}{t("countries.running")}{:else if saved}{" "}{t("logs.saved")}{/if}</p>
    <label class="check"><input type="checkbox" bind:checked={enabled} />{t("countries.update")}</label>
    <p class="help">{t("countries.updateHelp")}</p>
    <div class="actions"><button type="submit" disabled={busy || enabled === info.enabled}>{t("countries.save")}</button></div>
  </form>
{/if}
