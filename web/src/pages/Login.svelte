<!-- Connexion. -->
<script lang="ts">
  import Logo from "../components/Logo.svelte";
  import { ApiError, api, type Session } from "../lib/api";
  import { locale, translator } from "../lib/i18n";

  let { ondone }: { ondone: (session: Session) => void } = $props();
  let t = $derived(translator($locale));
  let email = $state(""), password = $state(""), error = $state("");

  /** Ouvre la session. */
  async function submit(event: SubmitEvent) {
    event.preventDefault();
    error = "";
    try {
      ondone(await api("POST", "/api/login", { email, password }));
    } catch (e) {
      error = (e as ApiError).code;
    }
  }
</script>

<form class="panel gate" onsubmit={submit}>
  <p class="brand"><Logo />{t("app.name")}</p>
  <h1>{t("login.title")}</h1>
  {#if error}<div class="alert" role="alert">{t(`error.${error}`)}</div>{/if}
  <label for="email">{t("field.email")}</label>
  <input id="email" type="email" bind:value={email} autocomplete="username" required />
  <label for="password">{t("field.password")}</label>
  <input id="password" type="password" bind:value={password} autocomplete="current-password" required />
  <div class="actions"><button type="submit">{t("login.submit")}</button></div>
</form>
