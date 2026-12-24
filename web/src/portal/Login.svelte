<!--
  Connexion, par passkey d'abord. site est le nom du site à ouvrir ensuite, s'il y en
  a un ; passkeyOnly retire le mot de passe, qui ne suffirait pas.
-->
<script lang="ts">
  import { onMount } from "svelte";
  import { call, codeOf } from "./api";
  import { autofillSupported, signIn, supported } from "./passkey";
  import { errorText, t } from "./texts";

  let { site = "", note = "", passkeyOnly = false, onsignedin }:
    { site?: string; note?: string; passkeyOnly?: boolean; onsignedin: () => void | Promise<void> } = $props();
  let name = $state(""), password = $state(""), remember = $state(false);
  let failure = $state("");
  let busy = $state(false);
  let autofill: AbortController | null = null; // proposition en cours dans le champ du nom

  /** Exécute une connexion, puis continue. */
  async function attempt(action: () => Promise<unknown>) {
    if (busy) return;
    busy = true;
    failure = "";
    autofill?.abort(); // le navigateur n'accepte qu'une demande à la fois
    try {
      await action();
      await onsignedin();
      busy = false;
    } catch (e) {
      failure = codeOf(e);
      busy = false;
      offer();
    }
  }

  /** Propose les passkeys de l'appareil dans le champ du nom, là où c'est possible.
   *  Personne ne les a demandées : un échec n'est montré que si le membre en a choisi
   *  une. */
  async function offer() {
    if (passkeyOnly || !(await autofillSupported())) return;
    const mine = (autofill = new AbortController());
    try {
      await signIn(() => remember, mine.signal);
      await onsignedin();
    } catch (e) {
      const code = codeOf(e);
      if (mine.signal.aborted || !["passkey_refused", "challenge_expired", "throttled", "busy"].includes(code)) return;
      failure = code;
      offer(); // avec un nouveau défi
    }
  }

  onMount(() => {
    offer();
    return () => autofill?.abort();
  });

  /** Connexion par mot de passe. */
  function submit(event: SubmitEvent) {
    event.preventDefault();
    attempt(() => call("POST", "/api/login", { name, password, remember }));
  }
</script>

<h1>{t("signIn")}</h1>
{#if site}<p class="site">{t("toOpen")} <strong>{site}</strong></p>{/if}
{#if note}<p>{note}</p>{:else if passkeyOnly}<p>{t("needPasskey")}</p>{/if}
{#if failure}<div class="alert" role="alert"><p>{errorText(failure)}</p></div>{/if}

{#if supported()}
  <button type="button" class="wide" disabled={busy} onclick={() => attempt(() => signIn(() => remember))}>{t("withPasskey")}</button>
{:else if passkeyOnly}
  <div class="alert"><p>{errorText("passkey_unsupported")}</p></div>
{/if}

{#if passkeyOnly}
  <label class="check"><input type="checkbox" bind:checked={remember} />{t("remember")}</label>
  {#if !note}<p class="help">{t("noPasskeyYet")} <a href="/">{t("account")}</a>.</p>{/if}
{:else}
  {#if supported()}<p class="or">{t("or")}</p>{/if}
  <form onsubmit={submit}>
    <label for="name">{t("name")}</label>
    <input id="name" bind:value={name} required autocomplete="username webauthn" autocapitalize="none" spellcheck="false" />
    <label for="password">{t("password")}</label>
    <input id="password" type="password" bind:value={password} required autocomplete="current-password" />
    <label class="check"><input type="checkbox" bind:checked={remember} />{t("remember")}</label>
    <button type="submit" class={["wide", supported() && "quiet"]} disabled={busy}>{t("submit")}</button>
  </form>
{/if}
<p class="help">{t("help")}</p>
