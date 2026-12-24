<!-- Invitation : le membre choisit son moyen de connexion. Rien n'est consommé avant. -->
<script lang="ts">
  import { untrack } from "svelte";
  import { call, codeOf } from "./api";
  import { register, supported } from "./passkey";
  import { errorText, t } from "./texts";

  let { token, onsignedin }: { token: string; onsignedin: () => void } = $props();
  let who = $state<{ name: string; displayName: string } | null>(null);
  let password = $state("");
  let failure = $state("");
  let busy = $state(false);

  call<{ name: string; displayName: string }>("POST", "/api/invite", { token: untrack(() => token) })
    .then((m) => (who = m))
    .catch((e) => (failure = codeOf(e)));

  /** Exécute le choix du membre, qui se trouve alors connecté. */
  async function accept(action: () => Promise<unknown>) {
    if (busy) return;
    busy = true;
    failure = "";
    try {
      await action();
      onsignedin();
    } catch (e) {
      failure = codeOf(e);
    }
    busy = false;
  }

  /** Choix d'un mot de passe. */
  function submit(event: SubmitEvent) {
    event.preventDefault();
    accept(() => call("POST", "/api/invite/password", { token, password }));
  }
</script>

{#if who}
  <h1>{t("welcome", { name: who.displayName })}</h1>
  <p>{t("inviteIntro", { name: who.name })}</p>
{/if}
{#if failure}<div class="alert" role="alert"><p>{errorText(failure)}</p></div>{/if}
{#if who}
  {#if supported()}
    <button type="button" class="wide" disabled={busy} onclick={() => accept(() => register(token))}>{t("createPasskey")}</button>
    <p class="help">{t("passkeyHelp")}</p>
    <p class="or">{t("or")}</p>
  {/if}
  <form onsubmit={submit}>
    <!-- Pour que le gestionnaire de mots de passe retienne le bon nom. -->
    <input type="text" name="username" value={who.name} autocomplete="username" readonly hidden />
    <label for="password">{t("newPassword")}</label>
    <input id="password" type="password" bind:value={password} required autocomplete="new-password" aria-describedby="password-help" />
    <p class="help" id="password-help">{t("passwordHelp")}</p>
    <button type="submit" class={["wide", supported() && "quiet"]} disabled={busy}>{t("choosePassword")}</button>
  </form>
{:else if !failure}
  <p>{t("loading")}</p>
{/if}
