<!-- Connexion : mot de passe, puis code si le compte a la double authentification. -->
<script lang="ts">
  import CodeField from "../components/CodeField.svelte";
  import Logo from "../components/Logo.svelte";
  import { ApiError, api, type LoginAnswer, type Session } from "../lib/api";
  import { locale, translator } from "../lib/i18n";
  import { isCodeError } from "../lib/session.svelte";

  let { ondone }: { ondone: (session: Session) => void } = $props();
  let t = $derived(translator($locale));
  let email = $state(""), password = $state(""), error = $state("");
  let ticket = $state(""), code = $state(""), busy = $state(false); // seconde étape

  /** Ouvre la session, en une étape ou deux. */
  async function submit(event: SubmitEvent) {
    event.preventDefault();
    if (busy) return; // un code ne sert qu'une fois
    busy = true;
    error = "";
    try {
      const answer = await (ticket ? api<Session>("POST", "/api/login/code", { ticket, code }) : api<LoginAnswer>("POST", "/api/login", { email, password }));
      if ("ticket" in answer) ticket = answer.ticket;
      else ondone(answer);
    } catch (e) {
      error = (e as ApiError).code;
      if (error === "login_expired") back(error);
    } finally {
      busy = false;
    }
  }

  /** Revient au mot de passe. */
  function back(reason = "") {
    ticket = code = password = "";
    error = reason;
  }
</script>

<form class="panel gate" onsubmit={submit}>
  <p class="brand"><Logo />{t("app.name")}</p>
  <h1>{t("login.title")}</h1>
  {#if error && !isCodeError(error)}<div class="alert" role="alert">{t(`error.${error}`)}</div>{/if}
{#if ticket}
  <p>{t("login.code")}</p>
  <CodeField id="code" bind:value={code} {error} focused />
  <div class="actions"><button type="button" class="quiet" onclick={() => back()}>{t("setup.back")}</button><button type="submit" disabled={busy}>{t("login.submit")}</button></div>
{:else}
  <label for="email">{t("field.email")}</label>
  <input id="email" type="email" bind:value={email} autocomplete="username" required />
  <label for="password">{t("field.password")}</label>
  <input id="password" type="password" bind:value={password} autocomplete="current-password" required />
  <div class="actions"><button type="submit" disabled={busy}>{t("login.submit")}</button></div>
{/if}
</form>
