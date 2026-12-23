<!-- Compte de l'utilisateur connecté : changement de mot de passe. -->
<script lang="ts">
  import { ApiError, api } from "../lib/api";
  import { locale, translator } from "../lib/i18n";

  let t = $derived(translator($locale));
  let current = $state(""), next = $state(""), error = $state(""), done = $state(false);

  /** Envoie la demande ; la saisie n'est effacée qu'en cas de succès. */
  async function submit(event: SubmitEvent) {
    event.preventDefault();
    error = "";
    done = false;
    try {
      await api("POST", "/api/me/password", { current, new: next });
      current = next = "";
      done = true;
    } catch (e) {
      error = (e as ApiError).code;
    }
  }
</script>

<h1>{t("account.title")}</h1>
<form class="panel" onsubmit={submit}>
  {#if error}<div class="alert" role="alert">{t(`error.${error}`)}</div>{/if}
  {#if done}<p class="ok" role="status">{t("account.done")}</p>{/if}
  <label for="current">{t("account.current")}</label>
  <input id="current" type="password" bind:value={current} autocomplete="current-password" required />
  <label for="new">{t("account.new")}</label>
  <input id="new" type="password" bind:value={next} autocomplete="new-password" required />
  <p class="help">{t("field.passwordHelp")}</p>
  <div class="actions"><button type="submit">{t("account.submit")}</button></div>
</form>
