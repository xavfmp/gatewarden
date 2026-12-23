<!-- Liste des hôtes proxy, recherche, ajout, modification et suppression. -->
<script lang="ts">
  import ConfirmDialog from "../components/ConfirmDialog.svelte";
  import HostForm from "../components/HostForm.svelte";
  import { ApiError, api, type Certificate, type DnsAccount, type Host } from "../lib/api";
  import { locale, translator } from "../lib/i18n";

  let t = $derived(translator($locale));
  let hosts = $state<Host[] | null>(null);
  let search = $state("");
  let accounts = $state<DnsAccount[]>([]);
  let failed = $state(new Set<number>()); // hôtes dont un certificat a échoué
  let editing = $state<Host | null | undefined>(undefined); // undefined : fiche fermée
  let deleting = $state<Host | null>(null);
  let error = $state<ApiError | null>(null);

  let shown = $derived(
    (hosts ?? []).filter((h) => `${h.domains.join(" ")} ${h.targetHost}:${h.targetPort}`.toLowerCase().includes(search.toLowerCase())),
  );

  /** Relit la liste. */
  async function load() {
    try {
      hosts = await api<Host[]>("GET", "/api/hosts");
      loadAccounts();
      // Indication seulement : la liste reste utilisable sans elle.
      api<Certificate[]>("GET", "/api/certificates")
        .then((list) => (failed = new Set(list.filter((c) => c.state === "failed" || c.state === "expired").map((c) => c.hostId))))
        .catch(() => {});
    } catch (e) {
      error = e as ApiError;
    }
  }
  load();

  /** Supprime l'hôte confirmé. */
  async function remove() {
    const target = deleting!;
    deleting = null;
    error = null;
    try {
      await api("DELETE", `/api/hosts/${target.id}?version=${target.version}`);
    } catch (e) {
      error = e as ApiError;
    }
    await load();
  }

  /**
   * Relit les comptes DNS proposés dans la fiche d'un hôte. Appelé aussi au
   * retour sur la fenêtre : la page DNS s'ouvre dans un autre onglet.
   */
  function loadAccounts() {
    api<DnsAccount[]>("GET", "/api/dns/accounts")
      .then((list) => (accounts = list))
      .catch(() => {});
  }
</script>

<svelte:window onfocus={loadAccounts} />

{#if editing !== undefined}
  <HostForm {accounts} host={editing} oncancel={() => { editing = undefined; load(); }} onsaved={() => { editing = undefined; load(); }} />
{:else}
  <div class="heading">
    <h1>{t("nav.hosts")}</h1>
    <button type="button" onclick={() => (editing = null)}>{t("hosts.add")}</button>
  </div>
  {#if error}
    <div class="alert" role="alert"><p>{t(`error.${error.code}`)}</p>{#if error.detail}<pre>{error.detail}</pre>{/if}</div>
  {/if}
  {#if hosts === null}
    <p>{t("common.loading")}</p>
  {:else if hosts.length === 0}
    <p class="empty">{t("hosts.empty")}</p>
  {:else}
    <input class="search" type="search" bind:value={search} placeholder={t("hosts.search")} aria-label={t("hosts.search")} />
    <ul class="routes">
      {#each shown as h (h.id)}
        <li class={{ off: !h.enabled }}>
          <div class="route">
            <strong>{h.domains.join(", ")}</strong>
            <span class={["gate", { open: h.tls === "none" }]} title={t(`tls.${h.tls}`)} aria-hidden="true"></span>
            <span class="target">{h.scheme}://{h.targetHost}:{h.targetPort}</span>
          </div>
          <span class="meta">{t("hosts.certificate")} : {t(`tls.${h.tls}`)}</span>
          {#if failed.has(h.id)}<a class="bad" href="#/certificates">{t("hosts.certificateProblem")}</a>{/if}
          <span class="meta">{t(h.enabled ? "hosts.enabled" : "hosts.disabled")}</span>
          <span class="buttons">
            <button type="button" class="quiet" onclick={() => (editing = h)}>{t("hosts.edit")}</button>
            <button type="button" class="quiet" onclick={() => (deleting = h)}>{t("hosts.delete")}</button>
          </span>
        </li>
      {:else}
        <li class="empty">{t("hosts.noMatch")}</li>
      {/each}
    </ul>
  {/if}
{/if}

{#if deleting}
  <ConfirmDialog message={t("hosts.deleteConfirm", { name: deleting.domains[0] })} onconfirm={remove} oncancel={() => (deleting = null)} />
{/if}
