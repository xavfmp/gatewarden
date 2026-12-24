<!-- Comptes d'administration : liste, ajout, suppression. -->
<script lang="ts">
  import ConfirmDialog from "../components/ConfirmDialog.svelte";
  import { ApiError, api } from "../lib/api";
  import { locale, translator } from "../lib/i18n";

  interface User {
    id: number;
    email: string;
  }

  let { email }: { email: string } = $props();
  let t = $derived(translator($locale));
  let users = $state<User[] | null>(null);
  let added = $state(""), password = $state(""), error = $state("");
  let busy = $state(false);
  let deleting = $state<User | null>(null);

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
      await api("POST", "/api/users", { email: added, password });
      added = password = "";
    });
  }

  /** Supprime le compte confirmé. */
  function remove() {
    const target = deleting!;
    deleting = null;
    run(() => api("DELETE", `/api/users/${target.id}`));
  }
</script>

<h1>{t("nav.users")}</h1>
<p class="help">{t("users.help")}</p>
{#if error}<div class="alert" role="alert">{t(`error.${error}`)}</div>{/if}
{#if users === null}
  <p>{t("common.loading")}</p>
{:else}
  <div class="scroll box add">
    <table class="list">
      <thead><tr><th>{t("field.email")}</th><th><span class="unseen">{t("hosts.actions")}</span></th></tr></thead>
      <tbody>
        {#each users as u (u.id)}
          <tr>
            <td><strong>{u.email}</strong>{#if u.email === email} <span class="meta">{t("users.you")}</span>{/if}</td>
            <td class="buttons">{#if u.email !== email}<button type="button" class="quiet" onclick={() => (deleting = u)}>{t("hosts.delete")}</button>{/if}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
{/if}

<form class="panel add" onsubmit={add}>
  <h2>{t("users.add")}</h2>
  <label for="new-email">{t("field.email")}</label>
  <input id="new-email" type="email" bind:value={added} autocomplete="off" required />
  <label for="new-password">{t("field.password")}</label>
  <input id="new-password" type="password" bind:value={password} autocomplete="new-password" required />
  <p class="help">{t("field.passwordHelp")}</p>
  <div class="actions"><button type="submit" disabled={busy}>{t("users.add")}</button></div>
</form>

{#if deleting}
  <ConfirmDialog message={t("users.deleteConfirm", { name: deleting.email })} onconfirm={remove} oncancel={() => (deleting = null)} />
{/if}
