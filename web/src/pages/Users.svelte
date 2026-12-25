<!-- Comptes d'administration : liste, ajout, suppression, et double authentification de tous. -->
<script lang="ts">
  import ConfirmAction from "../components/ConfirmAction.svelte";
  import ConfirmFields from "../components/ConfirmFields.svelte";
  import { ApiError, api } from "../lib/api";
  import { locale, translator } from "../lib/i18n";
  import { isConfirmError, session } from "../lib/session.svelte";

  interface User {
    id: number;
    email: string;
    secondFactor: boolean;
  }

  let { email }: { email: string } = $props();
  let t = $derived(translator($locale));
  let users = $state<User[] | null>(null);
  let added = $state(""), password = $state(""), current = $state(""), code = $state(""), error = $state("");
  let busy = $state(false);
  /** Action à confirmer par le mot de passe. */
  let asking = $state<{ message: string; action: string; run: (proof: { password: string; code: string }) => Promise<unknown> } | null>(null);

  /** Relit la liste. */
  async function load() {
    try {
      users = await api<User[]>("GET", "/api/users");
    } catch (e) {
      error = (e as ApiError).code;
    }
  }
  load();

  /** Exécute une action puis relit la liste ; la saisie reste en cas d'échec. */
  async function run(action: () => Promise<unknown>) {
    if (busy) return;
    busy = true;
    error = "";
    try {
      await action();
    } catch (e) {
      error = (e as ApiError).code;
    }
    busy = false;
    await load();
  }

  /** Crée le compte saisi. */
  function add(event: SubmitEvent) {
    event.preventDefault();
    run(async () => {
      await api("POST", "/api/users", { email: added, password, current, code });
      added = password = current = code = "";
    });
  }

  /** Demande la suppression d'un compte. */
  function remove(u: User) {
    asking = { message: t("users.deleteConfirm", { name: u.email }), action: t("common.confirm"), run: (proof) => api("DELETE", `/api/users/${u.id}`, proof) };
  }

  /** Demande le retrait de la double authentification d'un autre, qui a perdu son téléphone. */
  function disable(u: User) {
    asking = { message: t("users.disableConfirm", { name: u.email }), action: t("factor.disable"), run: (proof) => api("POST", `/api/users/${u.id}/second-factor/disable`, proof) };
  }

  /** Demande de l'exiger de tous, ou non. */
  function require(required: boolean) {
    asking = {
      message: t(required ? "users.requireConfirm" : "users.unrequireConfirm"),
      action: t(required ? "users.require" : "users.unrequire"),
      run: async (proof) => {
        await api("PUT", "/api/second-factor/required", { required, ...proof });
        session.required = required;
      },
    };
  }

  /** Referme la confirmation et relit la liste. */
  function close() {
    asking = null;
    load();
  }
</script>

<h1>{t("nav.users")}</h1>
<p class="help">{t("users.help")}</p>
{#if error && !isConfirmError(error)}<div class="alert" role="alert">{t(`error.${error}`)}</div>{/if}
{#if users === null}
  <p>{t("common.loading")}</p>
{:else}
  <div class="scroll box add">
    <table class="list">
      <thead><tr><th>{t("field.email")}</th><th>{t("factor.title")}</th><th><span class="unseen">{t("hosts.actions")}</span></th></tr></thead>
      <tbody>
        {#each users as u (u.id)}
          <tr>
            <td><strong>{u.email}</strong>{#if u.email === email}{" "}<span class="meta">{t("users.you")}</span>{/if}</td>
            <td>{#if u.secondFactor}<span class="ok">{t("users.on")}</span>{:else}{t("users.off")}{/if}</td>
            <td class="buttons">{#if u.email !== email}
              {#if u.secondFactor}<button type="button" class="quiet" aria-label="{t('factor.disable')} : {u.email}" onclick={() => disable(u)}>{t("factor.disable")}</button>{/if}
              <button type="button" class="quiet" aria-label="{t('hosts.delete')} : {u.email}" onclick={() => remove(u)}>{t("hosts.delete")}</button>{/if}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
{/if}

<section class="panel add">
  <h2>{t("users.requireTitle")}</h2>
  <p>{t(session.required ? "users.required" : "users.optional")}</p>
  {#if session.required}
    <div class="actions"><button type="button" class="quiet" onclick={() => require(false)}>{t("users.unrequire")}</button></div>
  {:else if session.secondFactor}
    <div class="actions"><button type="button" onclick={() => require(true)}>{t("users.require")}</button></div>
  {:else}
    <p class="help">{t("users.requireFirst")} <a href="#/account">{t("account.title")}</a></p>
  {/if}
</section>

<form class="panel add" onsubmit={add}>
  <h2>{t("users.add")}</h2>
  <label for="new-email">{t("field.email")}</label>
  <input id="new-email" type="email" bind:value={added} autocomplete="off" required />
  <label for="new-password">{t("field.password")}</label>
  <input id="new-password" type="password" bind:value={password} autocomplete="new-password" required />
  <p class="help">{t("field.passwordHelp")}</p>
  <ConfirmFields id="add-current" label={t("restore.password")} bind:password={current} bind:code {error} />
  <div class="actions"><button type="submit" disabled={busy}>{t("users.add")}</button></div>
</form>

{#if asking}<ConfirmAction {...asking} onclose={close} />{/if}
