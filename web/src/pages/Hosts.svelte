<!-- Liste des hôtes d'une variante (proxy, redirection ou 404), recherche, ajout, modification et suppression. -->
<script lang="ts">
  import ConfirmDialog from "../components/ConfirmDialog.svelte";
  import HostForm from "../components/HostForm.svelte";
  import { ApiError, api, type Certificate, type Connector, type CustomCertificate, type DnsAccount, type Host, type HostKind, type Member, type SecurityStatus } from "../lib/api";
  import { loadConnectors } from "../lib/connectors";
  import { locale, translator } from "../lib/i18n";
  import { requestsLink } from "../lib/requests";

  let { kind = "proxy" }: { kind?: HostKind } = $props();
  let t = $derived(translator($locale));
  // Préfixe des textes propres à la variante.
  let texts = $derived(({ proxy: "hosts", redirect: "redirects", notfound: "notfound", portal: "members" } as const)[kind]);
  let hosts = $state<Host[] | null>(null);
  let search = $state("");
  let accounts = $state<DnsAccount[]>([]);
  let certificates = $state<CustomCertificate[]>([]);
  let connectors = $state<Connector[]>([]);
  let members = $state<Member[] | null>(null); // null : inconnus
  let crowdsec = $state<boolean | null>(null); // CrowdSec est-il réglé ?
  let failed = $state(new Set<number>()); // hôtes dont un certificat a échoué
  let editing = $state<Host | null | undefined>(undefined); // undefined : fiche fermée
  let deleting = $state<Host | null>(null);
  let error = $state<ApiError | null>(null);

  let portal = $derived(hosts === null ? null : hosts.some((h) => h.kind === "portal" && h.enabled));
  let mine = $derived((hosts ?? []).filter((h) => h.kind === kind));
  let shown = $derived(mine.filter((h) => `${h.domains.join(" ")} ${destination(h)}`.toLowerCase().includes(search.toLowerCase())));

  /** Où mène l'hôte : sa cible, l'adresse de redirection, ou 404. */
  function destination(h: Host): string {
    if (h.kind === "redirect") return h.redirectUrl;
    return h.kind === "notfound" ? "404" : `${h.scheme}://${h.targetHost}:${h.targetPort}`;
  }

  /** Relit la liste. */
  async function load() {
    try {
      hosts = await api<Host[]>("GET", "/api/hosts");
      loadChoices();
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
   * Relit les comptes DNS et les certificats importés proposés dans la fiche d'un
   * hôte. Appelé aussi au retour sur la fenêtre : leurs pages s'ouvrent dans un
   * autre onglet.
   */
  function loadChoices() {
    api<DnsAccount[]>("GET", "/api/dns/accounts")
      .then((list) => (accounts = list))
      .catch(() => {});
    api<CustomCertificate[]>("GET", "/api/certificates/custom")
      .then((list) => (certificates = list))
      .catch(() => {});
    loadConnectors().then((list) => (connectors = list));
    api<Member[]>("GET", "/api/members")
      .then((list) => (members = list))
      .catch(() => {});
    api<SecurityStatus>("GET", "/api/security/status")
      .then((status) => (crowdsec = status.crowdsec.state !== "disabled"))
      .catch(() => {});
  }
</script>

<svelte:window onfocus={loadChoices} />

{#if editing !== undefined}
  <HostForm {kind} {accounts} {certificates} {connectors} {crowdsec} {members} {portal} host={editing} oncancel={() => { editing = undefined; load(); }} onsaved={() => { editing = undefined; load(); }} />
{:else}
  <div class="heading">
    <h1>{t(`nav.${texts}`)}</h1>
    <button type="button" onclick={() => (editing = null)}>{t(`${texts}.add`)}</button>
  </div>
  {#if error}
    <div class="alert" role="alert"><p>{t(`error.${error.code}`)}</p>{#if error.detail}<pre>{error.detail}</pre>{/if}</div>
  {/if}
  {#if hosts === null}
    <p>{t("common.loading")}</p>
  {:else if mine.length === 0}
    <p class="empty">{t(`${texts}.empty`)}</p>
  {:else}
    <input class="search" type="search" bind:value={search} placeholder={t("hosts.search")} aria-label={t("hosts.search")} />
    <ul class="routes">
      {#each shown as h (h.id)}
        <li class={{ off: !h.enabled }}>
          <div class="route">
            <strong>{h.domains.join(", ")}</strong>
            <span class={["gate", { open: h.tls === "none" }]} title={t(`tls.${h.tls}`)} aria-hidden="true"></span>
            <span class="target">{destination(h)}</span>
            {#if h.connectorId}<a class="meta" href="#/connectors">{t("hosts.through", { name: connectors.find((c) => c.id === h.connectorId)?.name ?? "" })}</a>{/if}
          </div>
          {#if h.kind === "redirect"}<span class="meta">{h.redirectCode}{h.keepPath ? `, ${t("redirects.pathKept")}` : ""}</span>{/if}
          <span class="meta">{t("hosts.certificate")} : {t(`tls.${h.tls}`)}</span>
          {#if failed.has(h.id)}<a class="bad" href="#/certificates">{t("hosts.certificateProblem")}</a>{/if}
          {#if h.access === "members" || h.access === "selected"}<span class="meta">{t(`hosts.access.${h.access}`)}</span>{/if}
          {#if h.waf === "observe" || h.waf === "block"}<span class="meta">{t(`hosts.waf.${h.waf}`)}</span>{/if}
          {#if h.crowdsec}<span class="meta">CrowdSec</span>{/if}
          {#if h.log === "stats" || h.log === "off"}<span class="meta">{t(`hosts.log.${h.log}`)}</span>{:else}<a href={requestsLink({ site: h.domains[0] })}>{t("nav.requests")}</a>{/if}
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
  <ConfirmDialog message={t(`${texts}.deleteConfirm`, { name: deleting.domains[0] })} onconfirm={remove} oncancel={() => (deleting = null)} />
{/if}
