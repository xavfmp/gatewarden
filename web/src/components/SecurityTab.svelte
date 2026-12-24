<!-- Onglet Sécurité de la fiche d'un proxy : pare-feu applicatif (WAF). -->
<script lang="ts">
  import type { Host } from "../lib/api";
  import { locale, translator } from "../lib/i18n";

  let { form = $bindable(), exclusions = $bindable(), errors }: { form: Host; exclusions: string; errors: Record<string, string> } = $props();
  let t = $derived(translator($locale));

  /** Attributs reliant un champ à son message d'erreur. */
  function invalid(field: string) {
    return errors[field] ? { "aria-invalid": true, "aria-describedby": `error-${field}` } : {};
  }
</script>

{#snippet problem(field: string)}
  {#if errors[field]}<p class="error" id="error-{field}">{t(`error.${errors[field]}`)}</p>{/if}
{/snippet}

<label for="waf">{t("security.waf")}</label>
<select id="waf" bind:value={form.waf} {...invalid("waf")}>
  {#each ["off", "observe", "block"] as mode}<option value={mode}>{t(`security.waf.${mode}`)}</option>{/each}
</select>
<p class="help">{t(`security.wafHelp.${form.waf}`)}</p>
{@render problem("waf")}

{#if form.waf !== "off"}
  <p class="help">{t("security.wafCost")}</p>
  <div class="row">
    <div class="grow">
      <label for="wafBodyMib">{t("security.bodySize")}</label>
      <input id="wafBodyMib" type="number" min="1" max="16" bind:value={form.wafBodyMib} {...invalid("wafBodyMib")} />
    </div>
    <div class="grow">
      <label for="wafFileMib">{t("security.fileSize")}</label>
      <input id="wafFileMib" type="number" min="1" max="1024" bind:value={form.wafFileMib} {...invalid("wafFileMib")} />
    </div>
  </div>
  {@render problem("wafBodyMib")}
  {@render problem("wafFileMib")}
  <p class="help">{t("security.sizeHelp")}</p>

  <label class="check"><input type="checkbox" bind:checked={form.wafMethods} />{t("security.methods")}</label>
  <label class="check"><input type="checkbox" bind:checked={form.wafBinary} />{t("security.binary")}</label>
  <p class="help">{t("security.optionsHelp")}</p>

  <label for="wafExclusions">{t("security.exclusions")}</label>
  <input id="wafExclusions" bind:value={exclusions} inputmode="numeric" placeholder="942100, 920350" {...invalid("wafExclusions")} />
  <p class="help">{t("security.exclusionsHelp")} <a href="#/security" target="_blank">{t("nav.security")}</a></p>
  {@render problem("wafExclusions")}
{/if}
