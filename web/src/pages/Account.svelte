<!-- Compte de l'utilisateur connecté : double authentification et mot de passe. -->
<script lang="ts">
  import ConfirmFields from "../components/ConfirmFields.svelte";
  import SecondFactor from "../components/SecondFactor.svelte";
  import { ApiError, api } from "../lib/api";
  import { locale, translator } from "../lib/i18n";
  import { isConfirmError } from "../lib/session.svelte";

  let { email }: { email: string } = $props();
  let t = $derived(translator($locale));
  let current = $state(""), next = $state(""), code = $state(""), error = $state(""), done = $state(false);

  /** Envoie la demande ; la saisie n'est effacée qu'en cas de succès. */
  async function submit(event: SubmitEvent) {
    event.preventDefault();
    error = "";
    done = false;
    try {
      await api("POST", "/api/me/password", { current, new: next, code });
      current = next = code = "";
      done = true;
    } catch (e) {
      error = (e as ApiError).code;
    }
  }
</script>

<h1>{t("account.title")}</h1>
<section class="panel">
  <h2>{t("factor.title")}</h2>
  <SecondFactor {email} />
</section>

<form class="panel add" onsubmit={submit}>
  <h2>{t("account.password")}</h2>
  {#if error && !isConfirmError(error)}<div class="alert" role="alert">{t(`error.${error}`)}</div>{/if}
  {#if done}<p class="ok" role="status">{t("account.done")}</p>{/if}
  <label for="new">{t("account.new")}</label>
  <input id="new" type="password" bind:value={next} autocomplete="new-password" required />
  <p class="help">{t("field.passwordHelp")}</p>
  <ConfirmFields id="current" label={t("account.current")} bind:password={current} bind:code {error} />
  <div class="actions"><button type="submit">{t("account.submit")}</button></div>
</form>
