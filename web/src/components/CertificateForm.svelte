<!--
  Import ou remplacement d'un certificat. Les fichiers sont lus dans le navigateur
  et envoyés comme du texte. La clé enregistrée ne revient jamais du serveur.
-->
<script lang="ts">
  import { untrack } from "svelte";
  import { ApiError, api, type CustomCertificate } from "../lib/api";
  import { locale, translator } from "../lib/i18n";

  let { certificate, onsaved, oncancel }: { certificate: CustomCertificate | null; onsaved: () => void; oncancel: () => void } = $props();
  let t = $derived(translator($locale));
  let form = $state({ name: untrack(() => certificate)?.name ?? "", certificate: "", key: "" });
  let errors = $state<Record<string, string>>({});
  let failure = $state<ApiError | null>(null);
  let busy = $state(false);

  /** Copie le fichier choisi dans son champ. */
  async function read(field: "certificate" | "key", input: HTMLInputElement) {
    const file = input.files?.[0];
    if (file) form[field] = await file.text();
  }

  /** Enregistre ; la saisie reste en cas d'échec. */
  async function save(event: SubmitEvent) {
    event.preventDefault();
    if (busy) return;
    busy = true;
    failure = null;
    errors = {};
    try {
      await api(certificate ? "PUT" : "POST", certificate ? `/api/certificates/custom/${certificate.id}` : "/api/certificates/custom", form);
      onsaved();
    } catch (e) {
      failure = e as ApiError;
      errors = Object.fromEntries(failure.fields.map((f) => [f.field, f.code]));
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

{#snippet pem(field: "certificate" | "key", begin: string)}
  <label for={field}>{t(`import.${field}`)}</label>
  <textarea id={field} rows="5" bind:value={form[field]} spellcheck="false" autocomplete="off" placeholder={begin} {...invalid(field)}></textarea>
  <input type="file" aria-label={t(`import.${field}File`)} accept=".pem,.crt,.cer,.key,.txt" onchange={(e) => read(field, e.currentTarget)} />
  {@render problem(field)}
{/snippet}

<form class="panel" onsubmit={save} novalidate>
  <h2>{t(certificate ? "import.edit" : "import.new")}</h2>
  {#if failure}
    <div class="alert" role="alert">
      <p>{t(`error.${failure.code}`)}</p>
      {#if failure.detail}<pre>{failure.detail}</pre>{/if}
    </div>
  {/if}
  <label for="name">{t("import.name")}</label>
  <input id="name" bind:value={form.name} autocomplete="off" {...invalid("name")} />
  {@render problem("name")}
  {#if certificate}<p class="help">{t("import.keep")}</p>{/if}
  {@render pem("certificate", "-----BEGIN CERTIFICATE-----")}
  {@render pem("key", "-----BEGIN PRIVATE KEY-----")}
  <p class="help">{t("import.keyHelp")}</p>
  <div class="actions">
    <button type="button" class="quiet" onclick={oncancel}>{t("common.cancel")}</button>
    <button type="submit" disabled={busy}>{t("common.save")}</button>
  </div>
</form>
