<!--
  Restauration d'une sauvegarde. Gatewarden redémarre ensuite : la fiche attend
  son retour avant de proposer la connexion. Sert à la page Sauvegarde (mot de
  passe du compte) et à l'initialisation d'une machine neuve (jeton).
-->
<script lang="ts">
  import { ApiError, instance, upload } from "../lib/api";
  import { MAX_BACKUP, restarted } from "../lib/backup";
  import { locale, translator } from "../lib/i18n";
  import { isConfirmError } from "../lib/session.svelte";
  import ConfirmDialog from "./ConfirmDialog.svelte";
  import ConfirmFields from "./ConfirmFields.svelte";

  let { setup = false, ondone, oncancel }: { setup?: boolean; ondone: () => void; oncancel?: () => void } = $props();
  let t = $derived(translator($locale));
  let secret = $state(""), passphrase = $state(""), code = $state("");
  let file = $state<File | null>(null);
  let step = $state<"form" | "confirm" | "sending" | "waiting" | "done" | "lost">("form");
  let error = $state("");

  /** Champ auquel se rapporte chaque erreur ; les autres s'affichent en tête. */
  const fields: Record<string, string> = {
    bad_token: "secret", backup_passphrase: "restore-passphrase",
    file_required: "file", backup_too_large: "file", backup_invalid: "file", backup_too_new: "file",
  };
  let field = $derived(fields[error] ?? "");

  /** Vérifie le fichier ; demande confirmation s'il y a quelque chose à remplacer. */
  function submit(event: SubmitEvent) {
    event.preventDefault();
    if (step !== "form") return;
    error = !file ? "file_required" : file.size > MAX_BACKUP ? "backup_too_large" : "";
    if (error) return;
    if (setup) send();
    else step = "confirm";
  }

  /** Envoie le fichier, puis attend le redémarrage. */
  async function send() {
    step = "sending";
    let before: string;
    try {
      before = await instance();
      const form = new FormData();
      form.set(setup ? "token" : "password", setup ? secret.trim() : secret);
      if (code) form.set("code", code);
      form.set("passphrase", passphrase);
      form.set("file", file!); // en dernier : le serveur juge les champs avant de le lire
      await upload(setup ? "/api/setup/restore" : "/api/restore", form);
    } catch (e) {
      error = (e as ApiError).code;
      step = "form";
      return;
    }
    secret = passphrase = code = "";
    step = "waiting";
    step = (await restarted(before)) ? "done" : "lost";
  }

  /** Attributs reliant un champ à son message d'erreur. */
  const invalid = (name: string) => (field === name ? { "aria-invalid": true, "aria-describedby": `error-${name}` } : {});
</script>

{#snippet problem(name: string)}
  {#if field === name}<p class="error" id="error-{name}">{t(`error.${error}`)}</p>{/if}
{/snippet}

{#if step === "waiting"}
  <p role="status">{t("restore.waiting")}</p>
{:else if step === "done"}
  <p class="ok" role="status">{t("restore.done")}</p>
  <div class="actions"><button type="button" onclick={ondone}>{t("restore.login")}</button></div>
{:else if step === "lost"}
  <div class="alert" role="alert">{t("restore.lost")}</div>
{:else}
  <form onsubmit={submit} novalidate>
    {#if error && !field && (setup || !isConfirmError(error))}<div class="alert" role="alert">{t(`error.${error}`)}</div>{/if}
    {#if setup}
      <label for="secret">{t("field.token")}</label>
      <input id="secret" bind:value={secret} autocomplete="off" {...invalid("secret")} />
      {@render problem("secret")}
      <p class="help">{t("setup.tokenHelp")}</p>
    {/if}
    <label for="file">{t("restore.file")}</label>
    <input id="file" type="file" accept=".age" onchange={(e) => (file = e.currentTarget.files?.[0] ?? null)} {...invalid("file")} />
    {@render problem("file")}
    <label for="restore-passphrase">{t("restore.passphrase")}</label>
    <input id="restore-passphrase" type="password" bind:value={passphrase} autocomplete="off" {...invalid("restore-passphrase")} />
    {@render problem("restore-passphrase")}
    {#if !setup}
      <ConfirmFields id="secret" label={t("restore.password")} bind:password={secret} bind:code {error} />
    {/if}
    <div class="actions">
      {#if oncancel}<button type="button" class="quiet" onclick={oncancel} disabled={step === "sending"}>{t("setup.back")}</button>{/if}
      <button type="submit" class={setup ? "" : "danger"} disabled={step === "sending"}>{t(step === "sending" ? "restore.sending" : "restore.submit")}</button>
    </div>
  </form>
{/if}

{#if step === "confirm"}
  <ConfirmDialog message={t("restore.confirm")} action={t("restore.submit")} onconfirm={send} oncancel={() => (step = "form")} />
{/if}
