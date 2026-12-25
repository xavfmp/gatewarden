<!-- Sauvegardes chiffrées de toute l'installation, automatiques ou non, et restauration. -->
<script lang="ts">
  import AutoBackup from "../components/AutoBackup.svelte";
  import ConfirmFields from "../components/ConfirmFields.svelte";
  import RestoreForm from "../components/RestoreForm.svelte";
  import { ApiError, download } from "../lib/api";
  import { insecure, saveFile } from "../lib/backup";
  import { locale, translator } from "../lib/i18n";
  import { isConfirmError } from "../lib/session.svelte";

  let { onrestored = () => {} }: { onrestored?: () => void } = $props();
  let t = $derived(translator($locale));
  let passphrase = $state(""), again = $state(""), password = $state(""), code = $state("");
  let error = $state(""), saved = $state(""), busy = $state(false);

  /** Champ auquel se rapporte chaque erreur ; les autres s'affichent en tête. */
  const fields: Record<string, string> = { weak_passphrase: "passphrase", passphrase_mismatch: "again" };
  let field = $derived(fields[error] ?? "");

  /** Demande la sauvegarde et la remet au navigateur. Les secrets ne sont effacés
   *  qu'en cas de succès. */
  async function save(event: SubmitEvent) {
    event.preventDefault();
    if (busy) return;
    saved = "";
    error = passphrase === again ? "" : "passphrase_mismatch";
    if (error) return;
    busy = true;
    try {
      const file = await download("/api/backup", { password, code, passphrase });
      saveFile(file);
      passphrase = again = password = code = "";
      saved = file.name;
    } catch (e) {
      error = (e as ApiError).code;
    } finally {
      busy = false;
    }
  }

  /** Attributs reliant un champ à son message d'erreur. */
  const invalid = (name: string) => (field === name ? { "aria-invalid": true, "aria-describedby": `backup-error-${name}` } : {});
</script>

{#snippet secret(name: string, label: string, value: string, set: (v: string) => void)}
  <label for="backup-{name}">{t(label)}</label>
  <input id="backup-{name}" type="password" {value} oninput={(e) => set(e.currentTarget.value)} autocomplete="new-password" {...invalid(name)} />
  {#if field === name}<p class="error" id="backup-error-{name}">{t(`error.${error}`)}</p>{/if}
{/snippet}

<h1>{t("backup.title")}</h1>
{#if insecure(location)}<p class="alert">{t("backup.insecure")}</p>{/if}

<AutoBackup />

<form class="panel wide" onsubmit={save} novalidate>
  <h2>{t("backup.manual")}</h2>
  <p>{t("backup.content")}</p>
  {#if error && !field && !isConfirmError(error)}<div class="alert" role="alert">{t(`error.${error}`)}</div>{/if}
  {#if saved}<p class="ok" role="status">{t("backup.done", { name: saved })}</p>{/if}
  {@render secret("passphrase", "backup.passphrase", passphrase, (v) => (passphrase = v))}
  <p class="help">{t("backup.passphraseHelp")}</p>
  {@render secret("again", "backup.again", again, (v) => (again = v))}
  <ConfirmFields id="backup-password" label={t("backup.password")} bind:password bind:code {error} />
  <div class="actions"><button type="submit" disabled={busy}>{t(busy ? "backup.busy" : "backup.submit")}</button></div>
</form>

<section class="panel wide add">
  <h2>{t("restore.title")}</h2>
  <p>{t("restore.intro")}</p>
  <RestoreForm ondone={onrestored} />
</section>
