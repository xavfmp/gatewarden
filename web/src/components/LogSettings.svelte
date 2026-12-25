<!-- Réglages du journal des requêtes : durée, place, adresses, pays, et tout effacer. -->
<script lang="ts">
  import { untrack } from "svelte";
  import { ApiError, api, type LogSettings } from "../lib/api";
  import { bytes, moment } from "../lib/format";
  import { locale, translator } from "../lib/i18n";
  import { isConfirmError } from "../lib/session.svelte";
  import ConfirmDialog from "./ConfirmDialog.svelte";
  import ConfirmFields from "./ConfirmFields.svelte";
  import CountryUpdate from "./CountryUpdate.svelte";

  let { settings, onsaved, oncleared }: { settings: LogSettings; onsaved: (s: LogSettings) => void; oncleared: () => void } = $props();
  let t = $derived(translator($locale));
  let form = $state(untrack(() => ({ days: settings.days, sizeMib: settings.sizeMib, maskIp: settings.maskIp })));
  let errors = $state<Record<string, string>>({});
  let failure = $state(""), done = $state("");
  let password = $state(""), code = $state("");
  let confirming = $state(false), busy = $state(false);

  /** Enregistre les réglages. */
  async function save(event: SubmitEvent) {
    event.preventDefault();
    busy = true;
    errors = {};
    failure = done = "";
    try {
      const saved = await api<LogSettings>("PUT", "/api/logs/settings", { days: Number(form.days), sizeMib: Number(form.sizeMib), maskIp: form.maskIp, version: settings.version });
      done = saved.keepsAddresses ? "logs.savedKept" : "logs.saved";
      onsaved(saved);
    } catch (e) {
      const { code, fields } = e as ApiError;
      failure = code;
      errors = Object.fromEntries(fields.map((f) => [f.field, f.code]));
    } finally {
      busy = false;
    }
  }

  /** Efface tout, une fois confirmé. */
  async function clear() {
    confirming = false;
    busy = true;
    failure = done = "";
    try {
      await api("DELETE", "/api/logs", { password, code });
      password = code = "";
      done = "logs.cleared";
      oncleared();
    } catch (e) {
      failure = (e as ApiError).code;
    } finally {
      busy = false;
    }
  }

  /** Attributs reliant un champ à son message d'erreur. */
  function invalid(field: string) {
    return errors[field] ? { "aria-invalid": true, "aria-describedby": `error-${field}` } : {};
  }
</script>

{#snippet problem(field: string)}
  {#if errors[field]}<p class="error" id="error-{field}">{t(`error.${errors[field]}`)}</p>{/if}
{/snippet}

<section class="panel settings" aria-label={t("logs.settings")}>
  {#if failure && !isConfirmError(failure)}<div class="alert" role="alert"><p>{t(`error.${failure}`)}</p></div>{/if}
  <p class="help" role="status">{#if done}{t(done)}{/if}</p>
  {#if !settings.unavailable}
    <form onsubmit={save} novalidate>
      <p>{settings.status.oldest ? t("logs.usage", { size: bytes(settings.status.size, $locale), date: moment(settings.status.oldest, $locale) }) : t("logs.usageEmpty")}</p>
      <div class="row">
        <div class="grow"><label for="days">{t("logs.days")}</label><input id="days" type="number" min="1" max="395" bind:value={form.days} {...invalid("days")} /></div>
        <div class="grow"><label for="sizeMib">{t("logs.size")}</label><input id="sizeMib" type="number" min="50" max="100000" bind:value={form.sizeMib} {...invalid("sizeMib")} /></div>
      </div>
      {@render problem("days")}
      {@render problem("sizeMib")}
      <p class="help">{t("logs.limitsHelp")}</p>
      <label class="check"><input type="checkbox" bind:checked={form.maskIp} />{t("logs.maskIp")}</label>
      <p class="help">{t("logs.maskIpHelp")}</p>
      <div class="actions"><button type="submit" disabled={busy}>{t("common.save")}</button></div>
    </form>
    <CountryUpdate />
    <h3>{t("logs.clear")}</h3>
    <p class="help">{t("logs.clearHelp")}</p>
    <form onsubmit={(e) => { e.preventDefault(); if (password) confirming = true; }}>
      <ConfirmFields id="clear-password" label={t("logs.password")} bind:password bind:code error={failure} />
      <div class="actions"><button type="submit" class="danger" disabled={busy || !password}>{t("logs.clear")}</button></div>
    </form>
  {/if}
</section>

{#if confirming}
  <ConfirmDialog message={t("logs.clearConfirm")} action={t("logs.clear")} onconfirm={clear} oncancel={() => (confirming = false)} />
{/if}
