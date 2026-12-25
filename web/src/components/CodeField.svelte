<!-- Champ du code à six chiffres, ou d'un code de secours si l'on n'a plus son téléphone. -->
<script lang="ts">
  import { tick } from "svelte";
  import { locale, translator } from "../lib/i18n";
  import { isCodeError, session } from "../lib/session.svelte";

  let { id, value = $bindable(""), error = "", recoverable = true, focused = false }:
    { id: string; value?: string; error?: string; /** accepte aussi un code de secours */ recoverable?: boolean; /** prend le clavier à l'ouverture */ focused?: boolean } = $props();
  let t = $derived(translator($locale));
  let recovery = $state(false);
  let wrong = $derived(isCodeError(error));
  let field: HTMLInputElement;

  /** Passe d'une sorte de code à l'autre. */
  async function swap() {
    recovery = !recovery;
    value = "";
    await tick();
    field.focus();
  }

  const time = (at: number) => new Date(at).toLocaleTimeString($locale);
</script>

<label for={id}>{t(recovery ? "code.recovery" : "code.label")}</label>
<input {id} bind:this={field} bind:value autocomplete={recovery ? "off" : "one-time-code"} inputmode={recovery ? "text" : "numeric"} spellcheck="false"
  {@attach (node) => { if (focused) node.focus(); }} aria-invalid={wrong ? true : undefined} aria-describedby={wrong ? `error-${id}` : undefined} />
{#if wrong}
  <p class="error" id="error-{id}">{t(`error.${error}`)}
    {#if error === "bad_code" && !recovery && session.clocks}{t("code.clocks", { server: time(session.clocks.server), browser: time(session.clocks.browser) })}{/if}</p>
{/if}
{#if recoverable}<p class="help"><button type="button" class="link" onclick={swap}>{t(recovery ? "code.useApp" : "code.useRecovery")}</button></p>{/if}
