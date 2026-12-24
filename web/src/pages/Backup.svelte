<!-- Sauvegarde chiffrée de toute l'installation, et restauration. -->
<script lang="ts">
  import RestoreForm from "../components/RestoreForm.svelte";
  import { ApiError, download } from "../lib/api";
  import { insecure } from "../lib/backup";
  import { locale, translator } from "../lib/i18n";

  let { onrestored = () => {} }: { onrestored?: () => void } = $props();
  let t = $derived(translator($locale));
  let passphrase = $state(""), again = $state(""), password = $state("");
  let error = $state(""), saved = $state(""), busy = $state(false);

  /** Champ auquel se rapporte chaque erreur ; les autres s'affichent en tête. */
  const fields: Record<string, string> = { weak_passphrase: "passphrase", passphrase_mismatch: "again", invalid_credentials: "password" };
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
      const { blob, name } = await download("/api/backup", { password, passphrase });
      const link = document.createElement("a");
      link.href = URL.createObjectURL(blob);
      link.download = name;
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 60_000); // le temps que le navigateur le lise
      passphrase = again = password = "";
      saved = name;
    } catch (e) {
      error = (e as ApiError).code;
    } finally {
      busy = false;
    }
  }

  /** Attributs reliant un champ à son message d'erreur. */
  const invalid = (name: string) => (field === name ? { "aria-invalid": true, "aria-describedby": `backup-error-${name}` } : {});
</script>

{#snippet secret(name: string, label: string, value: string, set: (v: string) => void, autocomplete: "new-password" | "current-password")}
  <label for="backup-{name}">{t(label)}</label>
  <input id="backup-{name}" type="password" {value} oninput={(e) => set(e.currentTarget.value)} {autocomplete} {...invalid(name)} />
  {#if field === name}<p class="error" id="backup-error-{name}">{t(error === "invalid_credentials" ? "backup.wrongPassword" : `error.${error}`)}</p>{/if}
{/snippet}

<h1>{t("backup.title")}</h1>
{#if insecure(location)}<p class="alert">{t("backup.insecure")}</p>{/if}

<form class="panel" onsubmit={save} novalidate>
  <h2>{t("backup.save")}</h2>
  <p>{t("backup.content")}</p>
  {#if error && !field}<div class="alert" role="alert">{t(`error.${error}`)}</div>{/if}
  {#if saved}<p class="ok" role="status">{t("backup.done", { name: saved })}</p>{/if}
  {@render secret("passphrase", "backup.passphrase", passphrase, (v) => (passphrase = v), "new-password")}
  <p class="help">{t("backup.passphraseHelp")}</p>
  {@render secret("again", "backup.again", again, (v) => (again = v), "new-password")}
  {@render secret("password", "backup.password", password, (v) => (password = v), "current-password")}
  <div class="actions"><button type="submit" disabled={busy}>{t(busy ? "backup.busy" : "backup.submit")}</button></div>
</form>

<section class="panel add">
  <h2>{t("restore.title")}</h2>
  <p>{t("restore.intro")}</p>
  <RestoreForm ondone={onrestored} />
</section>
