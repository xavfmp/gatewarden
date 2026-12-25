<!-- Un moyen d'envoi : l'activer, le régler, l'essayer, et savoir si le dernier envoi est passé. -->
<script lang="ts">
  import type { Snippet } from "svelte";
  import type { ApiError } from "../lib/api";
  import { moment } from "../lib/format";
  import { locale, translator } from "../lib/i18n";

  let { name, enabled = $bindable(), status, busy, test, children }: {
    name: string;
    enabled: boolean;
    status?: { code: string; at: number };
    busy: boolean;
    /** Envoie un essai ; renvoie l'échec, ou null. */
    test: () => Promise<ApiError | null>;
    children: Snippet;
  } = $props();
  let t = $derived(translator($locale));
  let result = $state<ApiError | "sent" | "sending" | null>(null);

  /** Essaie avec la saisie en cours. */
  async function run() {
    result = "sending";
    result = (await test()) ?? "sent";
  }
</script>

<fieldset class="channel">
  <legend class="unseen">{t(`alerts.${name}`)}</legend>
  <label class="check"><input type="checkbox" bind:checked={enabled} />{t(`alerts.${name}`)}</label>
  {#if enabled}
    <p class="help">{t(`alerts.${name}Help`)}</p>
    {@render children()}
    <div class="try">
      <button type="button" class="quiet" disabled={busy || result === "sending"} onclick={run}>{t("alerts.test")}</button>
      <div role="status">
        {#if result === "sending"}<span class="help">{t("alerts.testing")}</span>
        {:else if result === "sent"}<span class="ok">{t("alerts.tested")}</span>
        {:else if result}<span class="error">{t(`error.${result.code}`)}{#if result.detail}{" "}({result.detail}){/if}</span>
        {:else if status?.code}<span class="error">{t("alerts.lastFailed", { date: moment(status.at * 1000, $locale) })} {t(`error.${status.code}`)}</span>
        {:else if status}<span class="help">{t("alerts.lastOk", { date: moment(status.at * 1000, $locale) })}</span>{/if}
      </div>
    </div>
  {/if}
</fieldset>
