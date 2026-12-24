<!-- Liste des hôtes d'une variante (proxy, redirection ou 404), recherche, ajout, modification et suppression. -->
<script lang="ts">
  import ConfirmDialog from "../components/ConfirmDialog.svelte";
  import HostForm from "../components/HostForm.svelte";
  import Spark from "../components/Spark.svelte";
  import { ApiError, api, type Certificate, type Connector, type CustomCertificate, type DnsAccount, type Host, type HostKind, type Member, type SecurityStatus, type Stats } from "../lib/api";
  import { certificateOf } from "../lib/certificates";
  import { connectorState, loadConnectors } from "../lib/connectors";
  import { integer, timeZone } from "../lib/format";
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
  let issued = $state<Certificate[]>([]); // certificats en service
  let traffic = $state<Stats | null>(null); // des dernières 24 heures
  let status = $state<"" | "on" | "off">(""); // états montrés
  let editing = $state<Host | null | undefined>(undefined); // undefined : fiche fermée
  let deleting = $state<Host | null>(null);
  let error = $state<ApiError | null>(null);

  let portal = $derived(hosts === null ? null : hosts.some((h) => h.kind === "portal" && h.enabled));
  let mine = $derived((hosts ?? []).filter((h) => h.kind === kind));
  let shown = $derived(mine.filter((h) => (!status || h.enabled === (status === "on")) && `${h.domains.join(" ")} ${destination(h)}`.toLowerCase().includes(search.toLowerCase())));

  // Chaque hôte avec son certificat, son trafic et son connecteur.
  let rows = $derived(shown.map((h) => ({
    h,
    certificate: certificateOf(h, issued, $locale),
    seen: traffic?.sites.find((s) => s.site === h.domains[0]),
    through: connectors.find((c) => c.id === h.connectorId),
  })));

  /** Où mène l'hôte : sa cible, l'adresse de redirection, ou 404. */
  function destination(h: Host): string {
    if (h.kind === "redirect") return h.redirectUrl;
    return h.kind === "notfound" ? "404" : `${h.scheme}://${h.targetHost}:${h.targetPort}`;
  }

  /** Protections d'un site, en clair. */
  function protections(h: Host): string[] {
    const out = [];
    if (h.waf === "observe" || h.waf === "block") out.push(t(`hosts.waf.${h.waf}`));
    if (h.crowdsec) out.push("CrowdSec");
    if (h.access === "members" || h.access === "selected") out.push(t(`hosts.access.${h.access}`));
    return out;
  }

  /** Relit la liste. */
  async function load() {
    try {
      hosts = await api<Host[]>("GET", "/api/hosts");
      loadChoices();
      // Indication seulement : la liste reste utilisable sans elle.
      api<Certificate[]>("GET", "/api/certificates")
        .then((list) => (issued = list))
        .catch(() => {});
      if (kind === "proxy") api<Stats>("GET", `/api/stats?period=24h&tz=${encodeURIComponent(timeZone())}`).then((s) => (traffic = s)).catch(() => {});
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
    <div class="tools">
      <input class="search" type="search" bind:value={search} placeholder={t("hosts.search")} aria-label={t("hosts.search")} />
      <select bind:value={status} aria-label={t("hosts.state")}><option value="">{t("hosts.anyState")}</option><option value="on">{t("hosts.enabled")}</option><option value="off">{t("hosts.disabled")}</option></select>
      {#if kind === "proxy"}<span class="meta">{t("hosts.period")}</span>{/if}
    </div>
    <div class="scroll box">
      <table class="list hosts">
        <thead>
          <tr>
            <th>{t("hosts.domain")}</th>
            <th>{t("hosts.target")}</th>
            {#if kind === "proxy"}<th>{t("hosts.protection")}</th><th class="wide">{t("hosts.traffic")}</th><th class="number">{t("nav.requests")}</th><th class="number">{t("hosts.errors")}</th>{/if}
            <th class="number">{t("hosts.certificate")}</th>
            <th><span class="unseen">{t("hosts.actions")}</span></th>
          </tr>
        </thead>
        <tbody>
          {#each rows as { h, certificate, seen, through } (h.id)}
            <tr class={{ off: !h.enabled }}>
              <td>
                <span class={["gate", { open: h.tls === "none" }]} title={t(`tls.${h.tls}`)} aria-hidden="true"></span><strong>{h.domains[0]}</strong>
                {#if h.domains.length > 1}<small>{h.domains.slice(1).join(", ")}</small>{/if}
                {#if !h.enabled}<small>{t("hosts.disabled")}</small>{/if}
              </td>
              <td>
                <!-- Faute de place, la ligne se coupe avant le port, jamais dedans. -->
                <span class="target">{destination(h).replace(/:\d+$/, "")}<wbr />{destination(h).match(/:\d+$/)?.[0] ?? ""}</span>
                {#if h.connectorId}<small><a class={{ bad: through && connectorState(through, $locale).tone === "bad" }} href="#/connectors">{t("hosts.through", { name: through?.name ?? "" })}</a></small>{/if}
                {#if h.kind === "redirect"}<small>{h.redirectCode}{h.keepPath ? `, ${t("redirects.pathKept")}` : ""}</small>{/if}
              </td>
              {#if kind === "proxy"}
                <td>{#each protections(h) as name}<span class="line">{name}</span>{:else}<span class="meta">{t("hosts.unprotected")}</span>{/each}</td>
                {#if h.log === "off"}
                  <td class="wide"></td>
                  <td class="number meta" colspan="2">{t("hosts.log.off")}</td>
                {:else}
                  <td class="wide">{#if seen}<Spark values={seen.bars} />{/if}</td>
                  <td class="number">{#if h.log === "stats"}<span title={t("hosts.log.stats")}>{integer(seen?.requests ?? 0, $locale)}</span>{:else}<a href={requestsLink({ site: h.domains[0] })}>{integer(seen?.requests ?? 0, $locale)}</a>{/if}</td>
                  <td class="number">{#if seen?.serverErrors}<a class="bad" href={requestsLink({ site: h.domains[0], status: "5xx" })}>{integer(seen.serverErrors, $locale)}</a>{:else}0{/if}</td>
                {/if}
              {/if}
              <td class={["number", certificate.tone]} title={t(`tls.${h.tls}`)}>{#if certificate.tone === "bad"}<a class="bad" href="#/certificates">{certificate.text}</a>{:else}{certificate.text}{/if}</td>
              <td class="buttons">
                <button type="button" class="quiet" onclick={() => (editing = h)}>{t("hosts.edit")}</button>
                <button type="button" class="quiet" onclick={() => (deleting = h)}>{t("hosts.delete")}</button>
              </td>
            </tr>
          {:else}
            <tr><td class="empty" colspan="8">{t("hosts.noMatch")}</td></tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
{/if}

{#if deleting}
  <ConfirmDialog message={t(`${texts}.deleteConfirm`, { name: deleting.domains[0] })} onconfirm={remove} oncancel={() => (deleting = null)} />
{/if}
