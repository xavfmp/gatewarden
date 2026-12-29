<!-- Onglet Sécurité de la fiche d'un proxy : pare-feu applicatif (WAF) et CrowdSec. crowdsec dit si celui-ci est réglé, null si on ne le sait pas. -->
<script lang="ts">
  import type { Host } from "../lib/api";
  import { locale, translator } from "../lib/i18n";

  let { form = $bindable(), exclusions = $bindable(), paths = $bindable(), quietPaths = $bindable(), crowdsec, errors }: { form: Host; exclusions: string; paths: string; quietPaths: string; crowdsec: boolean | null; errors: Record<string, string> } = $props();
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

<!-- Une valeur refusée reste visible, pour pouvoir la corriger. -->
{#if form.waf !== "off" || errors.wafBodyMib || errors.wafFileMib || errors.wafExclusions || errors.wafPaths}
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

  <label for="wafPaths">{t("security.paths")}</label>
  <textarea id="wafPaths" rows="2" bind:value={paths} placeholder="/seafhttp/" {...invalid("wafPaths")}></textarea>
  <p class="help">{t("security.pathsHelp")}</p>
  {@render problem("wafPaths")}
{/if}

<h3>{t("security.crowdsec")}</h3>
<label class="check">
  <!-- Reste modifiable s'il est coché : on doit pouvoir le retirer. -->
  <input type="checkbox" bind:checked={form.crowdsec} disabled={crowdsec === false && !form.crowdsec} />{t("security.crowdsecOn")}
</label>
<p class="help">{t(crowdsec === false ? "security.crowdsecMissing" : "security.crowdsecHelp")}</p>
{#if form.crowdsec || errors.crowdsecPaths}
  <label for="crowdsecPaths">{t("security.quietPaths")}</label>
  <textarea id="crowdsecPaths" rows="2" bind:value={quietPaths} placeholder="/seafhttp/" {...invalid("crowdsecPaths")}></textarea>
  <p class="help">{t("security.quietPathsHelp")}</p>
  {@render problem("crowdsecPaths")}
{/if}
