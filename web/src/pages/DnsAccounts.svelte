<!--
  Comptes chez les fournisseurs DNS, pour les certificats par DNS-01. Le
  formulaire découle du catalogue du serveur. Les secrets ne reviennent jamais :
  en modification, un champ secret vide conserve la valeur enregistrée.
-->
<script lang="ts">
  import ConfirmDialog from "../components/ConfirmDialog.svelte";
  import { ApiError, api, type DnsAccount, type DnsProvider } from "../lib/api";
  import { locale, translator } from "../lib/i18n";

  let t = $derived(translator($locale));
  let providers = $state<DnsProvider[]>([]);
  let accounts = $state<DnsAccount[] | null>(null);
  let error = $state<ApiError | null>(null);
  let errors = $state<Record<string, string>>({});
  // Compte en cours de saisie ; id 0 pour un nouveau, null si la fiche est fermée.
  let form = $state<{ id: number; name: string; provider: string; settings: Record<string, string> } | null>(null);
  let secretsSet = $state<string[]>([]);
  let cleared = $state<Record<string, boolean>>({}); // secrets facultatifs à effacer
  let savedUrl = ""; // adresse enregistrée : la changer oblige à ressaisir le secret
  let busy = $state(false);
  let deleting = $state<DnsAccount | null>(null);
  let fields = $derived(providers.find((p) => p.id === form?.provider)?.fields ?? []);
  const providerName = (id: string) => providers.find((p) => p.id === id)?.name ?? id;

  /** Indication d'un champ secret déjà enregistré, s'il sera conservé. */
  function keepHint(key: string): string {
    const same = (form?.settings.server_url ?? "") === savedUrl;
    return secretsSet.includes(key) && same && !cleared[key] ? t("dns.keep") : "";
  }

  /** Relit les fournisseurs et les comptes. */
  async function load() {
    try {
      [providers, accounts] = await Promise.all([
        api<DnsProvider[]>("GET", "/api/dns/providers"),
        api<DnsAccount[]>("GET", "/api/dns/accounts"),
      ]);
    } catch (e) {
      error = e as ApiError;
    }
  }
  load();

  /** Ouvre la fiche, vide ou sur un compte existant. */
  function open(account: DnsAccount | null) {
    error = null;
    errors = {};
    secretsSet = account?.secretsSet ?? [];
    cleared = {};
    savedUrl = account?.values.server_url ?? "";
    form = account
      ? { id: account.id, name: account.name, provider: account.provider, settings: { ...account.values } }
      : { id: 0, name: "", provider: providers[0].id, settings: {} };
  }

  /** Enregistre la fiche ; la saisie reste en cas d'échec. */
  async function save(event: SubmitEvent) {
    event.preventDefault();
    if (busy) return;
    busy = true;
    const { id, name, provider, settings } = form!;
    // Seuls les réglages du fournisseur choisi, et non vides, sont envoyés.
    const kept = fields.filter((f) => settings[f.key]).map((f) => [f.key, settings[f.key]]);
    error = null;
    errors = {};
    try {
      await api(id ? "PUT" : "POST", id ? `/api/dns/accounts/${id}` : "/api/dns/accounts",
        { name, provider, settings: Object.fromEntries(kept), clear: Object.keys(cleared).filter((key) => cleared[key]) });
      form = null;
      await load();
    } catch (e) {
      error = e as ApiError;
      errors = Object.fromEntries(error.fields.map((f) => [f.field, f.code]));
    } finally {
      busy = false;
    }
  }

  /** Supprime le compte confirmé. */
  async function remove() {
    const target = deleting!;
    deleting = null;
    error = null;
    try {
      await api("DELETE", `/api/dns/accounts/${target.id}`);
    } catch (e) {
      error = e as ApiError;
    }
    await load();
  }
</script>

{#snippet problem(field: string)}
  {#if errors[field]}<p class="error" id="error-{field}">{t(`error.${errors[field]}`)}</p>{/if}
{/snippet}

<h1>{t("nav.dns")}</h1>
<p class="help">{t("dns.help")}</p>
{#if error}
  <div class="alert" role="alert">
    <p>{t(`error.${error.code}`)}</p>
    {#if error.detail}<pre>{error.detail}</pre>{/if}
  </div>
{/if}

{#if accounts === null}
  <p>{t("common.loading")}</p>
{:else if form}
  <form class="panel add" onsubmit={save} novalidate>
    <h2>{t(form.id ? "dns.edit" : "dns.add")}</h2>
    <label for="dns-name">{t("dns.name")}</label>
    <input id="dns-name" bind:value={form.name} autocomplete="off" />
    {@render problem("name")}
    <label for="dns-provider">{t("dns.provider")}</label>
    <select id="dns-provider" bind:value={form.provider} disabled={form.id !== 0}>
      {#each providers as p (p.id)}<option value={p.id}>{p.name}</option>{/each}
    </select>
    {#each fields as f (`${form.provider}.${f.key}`)}
      <label for="dns-{f.key}">{t(`dnsField.${f.key}`)}{#if !f.required} ({t("dns.optional")}){/if}</label>
      {#if f.file}
        <textarea id="dns-{f.key}" rows="6" placeholder={keepHint(f.key)} bind:value={form.settings[f.key]} spellcheck="false"></textarea>
      {:else if f.secret}
        <input id="dns-{f.key}" type="password" placeholder={keepHint(f.key)} autocomplete="new-password" bind:value={form.settings[f.key]} />
      {:else}
        <input id="dns-{f.key}" bind:value={form.settings[f.key]} autocomplete="off" />
      {/if}
      {#if f.secret && !f.required && secretsSet.includes(f.key)}
        <label class="check"><input type="checkbox" bind:checked={cleared[f.key]} />{t("dns.clear")}</label>
      {/if}
      {@render problem(f.key)}
    {/each}
    <div class="actions">
      <button type="button" class="quiet" onclick={() => (form = null)}>{t("common.cancel")}</button>
      <button type="submit" disabled={busy}>{t("common.save")}</button>
    </div>
  </form>
{:else}
  {#if accounts.length === 0}
    <p class="empty">{t("dns.empty")}</p>
  {:else}
    <div class="scroll box add">
      <table class="list">
        <thead><tr><th>{t("dns.name")}</th><th>{t("dns.provider")}</th><th><span class="unseen">{t("hosts.actions")}</span></th></tr></thead>
        <tbody>
          {#each accounts as a (a.id)}
            <tr>
              <td><strong>{a.name}</strong></td>
              <td>{providerName(a.provider)}</td>
              <td class="buttons">
                <button type="button" class="quiet" onclick={() => open(a)}>{t("hosts.edit")}</button>
                <button type="button" class="quiet" onclick={() => (deleting = a)}>{t("hosts.delete")}</button>
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
  <p><button type="button" onclick={() => open(null)}>{t("dns.add")}</button></p>
{/if}

{#if deleting}
  <ConfirmDialog message={t("dns.deleteConfirm", { name: deleting.name })} onconfirm={remove} oncancel={() => (deleting = null)} />
{/if}
