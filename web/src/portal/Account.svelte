<!-- « Mon compte » : moyens de connexion et sessions du membre. -->
<script lang="ts">
  import Login from "./Login.svelte";
  import { type Account, call, codeOf, type Passkey } from "./api";
  import { device } from "./device";
  import { register, supported } from "./passkey";
  import { errorText, language, t } from "./texts";

  let { onsignedout }: { onsignedout: () => void } = $props();
  let account = $state<Account | null>(null);
  let password = $state("");
  let failure = $state("");
  let saved = $state(false);
  let retry = $state<(() => void) | null>(null); // à refaire après s'être reconnecté
  let passkeyAgain = $state(false); // … et avec une passkey
  let renaming = $state<Passkey | null>(null);
  let newName = $state("");
  let removing = $state<Passkey | null>(null);
  let busy = $state(false);

  /** Relit le compte. */
  async function load() {
    account = await call<Account>("GET", "/api/account");
  }

  /** Exécute une action, relit le compte, puis appelle done. Si la connexion est trop
   *  ancienne, la redemande et recommence. */
  async function run(action: () => Promise<unknown>, done = () => {}) {
    if (busy) return;
    busy = true;
    failure = "";
    saved = false;
    try {
      await action();
      await load();
      done();
    } catch (e) {
      const code = codeOf(e);
      if (code === "unauthorized") onsignedout();
      else if (code === "needs_recent" || code === "needs_passkey") {
        passkeyAgain = code === "needs_passkey" || (account?.passkeys.length ?? 0) > 0;
        retry = () => run(action, done);
      } else if (code === "aborted") return;
      else failure = code;
    }
    busy = false;
  }
  run(async () => {});

  /** Enregistre le mot de passe saisi. */
  function savePassword(event: SubmitEvent) {
    event.preventDefault();
    run(() => call("POST", "/api/account/password", { password }), () => {
      password = "";
      saved = true;
    });
  }

  /** Enregistre le nouveau nom d'une passkey. */
  function rename(event: SubmitEvent) {
    event.preventDefault();
    const { id } = renaming!;
    run(() => call("PATCH", `/api/passkeys/${id}`, { name: newName }), () => (renaming = null));
  }

  /** Retire la passkey confirmée. */
  function remove(id: number) {
    removing = null;
    run(() => call("DELETE", `/api/passkeys/${id}`));
  }

  /** Ferme cette session. */
  async function signOut() {
    try {
      await call("POST", "/api/logout");
      onsignedout();
    } catch (e) {
      if (codeOf(e) === "unauthorized") onsignedout();
      else failure = codeOf(e);
    }
  }

  /** Date d'un instant, en secondes Unix. */
  const date = (at: number) => new Date(at * 1000).toLocaleString(language, { dateStyle: "medium", timeStyle: "short" });
</script>

{#if retry}
  <Login passkeyOnly={passkeyAgain} note={t(passkeyAgain ? "againPasskey" : "again")} onsignedin={() => { const action = retry; retry = null; action?.(); }} />
{:else if account}
  <h1>{t("account")}</h1>
  <p class="site">{t("signedAs", { name: account.name })}</p>
  {#if failure}<div class="alert" role="alert"><p>{errorText(failure)}</p></div>{/if}

  <h2>{t("passkeys")}</h2>
  <ul class="lines">
    {#each account.passkeys as k (k.id)}
      <li>
        {#if renaming?.id === k.id}
          <form onsubmit={rename}>
            <label for="passkey-name">{t("passkeyName")}</label>
            <input id="passkey-name" bind:value={newName} maxlength="60" required />
            <div class="actions"><button type="button" class="quiet" onclick={() => (renaming = null)}>{t("cancel")}</button><button type="submit" disabled={busy}>{t("save")}</button></div>
          </form>
        {:else if removing?.id === k.id}
          <div role="alertdialog" aria-label={t("removeConfirm", { name: k.name })}>
            {t("removeConfirm", { name: k.name })}
            <div class="actions"><button type="button" class="quiet" onclick={() => (removing = null)}>{t("cancel")}</button><button type="button" class="danger" onclick={() => remove(k.id)}>{t("remove")}</button></div>
          </div>
        {:else}
          <span>{k.name}<small>{k.lastUsed ? t("lastUsed", { date: date(k.lastUsed) }) : t("added", { date: date(k.createdAt) })}</small></span>
          <span class="buttons">
            <button type="button" class="quiet" aria-label="{t('rename')} {k.name}" onclick={() => { renaming = k; newName = k.name; }}>{t("rename")}</button>
            <button type="button" class="quiet" aria-label="{t('remove')} {k.name}" onclick={() => (removing = k)}>{t("remove")}</button>
          </span>
        {/if}
      </li>
    {:else}
      <li>{t("noPasskeys")}</li>
    {/each}
  </ul>
  {#if supported()}<div class="actions"><button type="button" disabled={busy} onclick={() => run(() => register())}>{t("addPasskey")}</button></div>{/if}

  {#if account.source === "ldap"}
    <h2>{t("password")}</h2>
    <p>{t("ldap")}</p>
  {:else}
    <form onsubmit={savePassword}>
      <h2>{t(account.hasPassword ? "changePassword" : "addPassword")}</h2>
      <input type="text" name="username" value={account.name} autocomplete="username" readonly hidden />
      <label for="password">{t("newPassword")}</label>
      <input id="password" type="password" bind:value={password} required autocomplete="new-password" aria-describedby="password-help" />
      <p class="help" id="password-help">{t("passwordHelp")}. {t("passwordEffect")}</p>
      <div class="actions">{#if saved}<span class="done" role="status">{t("saved")}</span>{/if}<button type="submit" disabled={busy}>{t("choosePassword")}</button></div>
    </form>
  {/if}

  <h2>{t("sessions")}</h2>
  <ul class="lines">
    {#each account.sessions as s}
      <li><span>{device(s.agent) || t("unknownDevice")}<small>{s.current ? t("current") : t("since", { date: date(s.createdAt) })}</small></span></li>
    {/each}
  </ul>
  <div class="actions">
    {#if account.sessions.length > 1}<button type="button" class="quiet" disabled={busy} onclick={() => run(() => call("POST", "/api/account/sessions/close"))}>{t("closeOthers")}</button>{/if}
    <button type="button" class="quiet" onclick={signOut}>{t("signOut")}</button>
  </div>
{:else if failure}
  <div class="alert" role="alert"><p>{errorText(failure)}</p></div>
{:else}
  <p>{t("loading")}</p>
{/if}
