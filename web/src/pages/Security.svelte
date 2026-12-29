<!-- Requêtes que le pare-feu a refusées, ou qu'il aurait refusées, et de quoi écarter une règle qui gêne un site. -->
<script lang="ts">
  import { untrack } from "svelte";
  import AllowedAddresses from "../components/AllowedAddresses.svelte";
  import Country from "../components/Country.svelte";
  import CountrySource from "../components/CountrySource.svelte";
  import ConfirmDialog from "../components/ConfirmDialog.svelte";
  import { ApiError, api, type AllowedAddress, type Ban, type SecurityEvent, type SecurityStatus, type WafRule } from "../lib/api";
  import { locale, translator } from "../lib/i18n";
  import { integer, moment } from "../lib/format";
  import { requestsLink } from "../lib/requests";
  import { type BannedAddress, type EventGroup, groupBans, groupEvents, topReason, topSite, warnings } from "../lib/security";

  // « #/security?ref=… » ouvre la page sur une requête.
  let { hash = "" }: { hash?: string } = $props();
  let t = $derived(translator($locale));
  let events = $state<SecurityEvent[] | null>(null);
  let status = $state<SecurityStatus | null>(null);
  let bans = $state<Ban[] | null>(null); // null : liste indisponible
  let allowed = $state<AllowedAddress[]>([]); // adresses jamais bannies
  let search = $state(new URLSearchParams(untrack(() => hash).split("?")[1]).get("ref") ?? "");
  let error = $state<ApiError | null>(null);
  let excluding = $state<{ event: SecurityEvent; rule: WafRule } | null>(null);

  const pageSize = 10;
  const perGroup = 5; // requêtes montrées dans un groupe ; la page « Requêtes » a les autres
  let outcome = $state<"all" | "blocked" | "observed">("all");
  let limit = $state(pageSize);
  // Une adresse « ?ref= » mène à une seule requête : elle est ouverte d'office.
  let opened = $state<string | null>(null);
  let direct = $state(untrack(() => search) !== "");

  let shown = $derived((events ?? []).filter((e) => (outcome === "all" || e.blocked === (outcome === "blocked"))
    && `${e.ref} ${e.host} ${e.path} ${e.ip} ${e.country} ${e.rules.map((r) => `${r.id} ${name(r)}`).join(" ")}`.toLowerCase().includes(search.trim().toLowerCase())));
  let groups = $derived(groupEvents(shown));
  // Une ligne par groupe : sa dernière requête, ses raisons, et s'il est ouvert.
  let lines = $derived(groups.slice(0, limit).map((g) => ({ g, e: g.events[0], why: reasons(g), open: opened === g.key || (direct && groups.length === 1) })));
  let top = $derived(topSite(events ?? []));
  let addresses = $derived(new Set(events?.map((e) => e.ip)).size);

  // Familles de règles de l'OWASP Core Rule Set, par le début de leur numéro.
  const families = ["911", "913", "920", "921", "922", "930", "931", "932", "933", "934", "941", "942", "943", "944"];
  // Règles qu'un réglage du site règle mieux qu'une exception.
  const hints: Record<number, string> = { 1001: "size", 911100: "methods", 920420: "binary", 200005: "arguments" };

  // Types que couvre l'option « envois binaires » d'un site (voir caddycfg/waf.go).
  const binary = /^(application\/octet-stream$|(image|video|audio)\/)/;

  /** Conseil pour la règle id d'une requête de type type, ou "" s'il n'y en a pas. */
  function hint(id: number, type: string): string {
    if (hints[id] === "binary" && !binary.test(type)) return "type";
    return hints[id] ?? "";
  }

  /** Nom en clair de ce que la règle a reconnu. */
  function name(r: WafRule): string {
    if (r.id === 1001) return t("security.rule.size");
    if (r.id === 920420) return t("security.rule.type");
    if (r.id === 200005) return t("security.rule.arguments");
    const family = String(r.id).slice(0, 3);
    return t(`security.rule.${families.includes(family) ? family : "other"}`);
  }

  const maxBans = 200; // au plus, dans la réponse de l'API (voir crowdsec/client.go)
  let banned = $derived(groupBans(bans ?? []));
  let reason = $derived(topReason(banned));
  let banSearch = $state("");
  let banLimit = $state(pageSize);
  let openedBan = $state<string | null>(null);
  let matching = $derived(banned.filter((b) => `${b.address} ${b.reasons.join(" ")}`.toLowerCase().includes(banSearch.trim().toLowerCase())));

  /** Conseils pour un groupe, chacun une seule fois. */
  function hintsOf(g: EventGroup): string[] {
    return [...new Set(g.rules.map((r) => hint(r.id, r.type)).filter(Boolean))];
  }

  /** Familles de règles d'un groupe, sans répétition. */
  function reasons(g: EventGroup): string[] {
    return [...new Set(g.rules.map(name))];
  }

  /** Relit les événements et l'état ; CrowdSec, plus lent, arrive ensuite. */
  async function load() {
    loadStatus();
    try {
      events = await api<SecurityEvent[]>("GET", "/api/security/events");
    } catch (e) {
      error = e as ApiError;
    }
  }
  load();

  /** Relit l'état des protections, et les bannissements si CrowdSec répond. */
  async function loadStatus() {
    try {
      [status, allowed] = await Promise.all([api<SecurityStatus>("GET", "/api/security/status"), api<AllowedAddress[]>("GET", "/api/security/allowed")]);
      bans = status.crowdsec.state === "ok" ? await api<Ban[]>("GET", "/api/security/bans") : null;
    } catch {
      bans = null;
    }
  }

  /** Commande qui lève un bannissement. */
  function unban(address: string): string {
    return `docker compose exec crowdsec cscli decisions delete ${address.includes("/") ? "--range" : "--ip"} ${address}`;
  }

  /** Autorise address pour toujours, malgré son bannissement. */
  async function allow(address: string) {
    error = null;
    try {
      await api("POST", "/api/security/allowed", { address, note: "" });
    } catch (e) {
      error = e as ApiError;
    }
    await loadStatus();
  }

  /** Écarte la règle confirmée pour son site. */
  async function exclude() {
    const { event, rule } = excluding!;
    excluding = null;
    error = null;
    try {
      await api("POST", `/api/hosts/${event.hostId}/waf-exclusions`, { rule: rule.id, version: event.hostVersion });
    } catch (e) {
      error = e as ApiError;
    }
    await load();
  }
</script>

{#snippet ban(b: BannedAddress, open: boolean)}
  <tr class={{ open }}>
    <td><button type="button" class="line" aria-expanded={open} onclick={() => (openedBan = open ? null : b.address)}><strong>{b.address}</strong><Country code={b.country} />{#if b.allowed}<span class="meta">{t("allowed.mark")}</span>{/if}</button></td>
    <td class="cut" title={b.reasons.join(", ")}>{b.reasons[0]}{#if b.reasons.length > 1}{" "}<span class="meta">{t("security.more", { n: b.reasons.length - 1 })}</span>{/if}</td>
    <td class="number">{new Date(b.until * 1000).toLocaleString($locale, { dateStyle: "short", timeStyle: "short" })}</td>
  </tr>
  {#if open}
    <tr class="more"><td colspan="3">
      {#if b.reasons.length > 1}<p>{b.reasons.join(", ")}</p>{/if}
      {#if b.allowed}
        <p>{t("allowed.already")}</p>
      {:else}
        <p><button type="button" class="quiet" onclick={() => allow(b.address)}>{t("allowed.always")}</button> {t("allowed.alwaysHelp")}</p>
        <p>{t("crowdsec.unban")} <code>{unban(b.address)}</code></p>
      {/if}
      <p><a href={requestsLink({ ip: b.address })}>{t("crowdsec.requests")}</a></p>
    </td></tr>
  {/if}
{/snippet}

<div class="heading">
  <h1>{t("nav.security")}</h1>
  <button type="button" class="quiet" onclick={() => { error = null; load(); }}>{t("security.refresh")}</button>
</div>
{#if error}
  <div class="alert" role="alert"><p>{t(`error.${error.code}`)}</p>{#if error.detail}<pre>{error.detail}</pre>{/if}</div>
{/if}

{#if status}
  {#each warnings(status) as key}
    <div class="alert" role="alert"><p>{t(key, { address: status.crowdsec.sharedAddress })}</p></div>
  {/each}
{/if}

<h2>{t("security.events")}</h2>
{#if events === null}
  {#if !error}<p>{t("common.loading")}</p>{/if}
{:else if events.length === 0}
  <p class="empty">{t("security.empty")}</p>
{:else}
  <dl class="kpis box">
    {#if status}
      <div><dt>{t("security.kpi.blocked")}</dt><dd><strong class={{ bad: status.waf.blocked }}>{integer(status.waf.blocked, $locale)}</strong><small>{t("security.kpi.day")}</small></dd></div>
      <div><dt>{t("security.kpi.observed")}</dt><dd><strong>{integer(status.waf.observed, $locale)}</strong><small>{t("security.kpi.day")}</small></dd></div>
    {/if}
    <div><dt>{t("security.kpi.addresses")}</dt><dd><strong>{integer(addresses, $locale)}</strong><small>{t("security.kpi.listed", { n: integer(events.length, $locale) })}</small></dd></div>
    {#if top}<div class="named"><dt>{t("security.kpi.site")}</dt><dd><strong title={top.host}>{top.host}</strong><small>{t("security.kpi.siteCount", { n: integer(top.count, $locale) })}</small></dd></div>{/if}
  </dl>
  <div class="tools">
    <input class="search" type="search" bind:value={search} oninput={() => { direct = false; limit = pageSize; }} placeholder={t("security.search")} aria-label={t("security.search")} />
    <div class="choice" role="group" aria-label={t("security.outcome")}>
      {#each ["all", "blocked", "observed"] as const as o}<button type="button" aria-pressed={outcome === o} onclick={() => { outcome = o; limit = pageSize; }}>{t(`security.outcome.${o}`)}</button>{/each}
    </div>
  </div>
  {#if groups.length}
    <div class="box">
      <table class="list signals flagged">
        <thead><tr><th>{t("security.path")}</th><th>{t("security.outcome")}</th><th>{t("security.reasons")}</th><th>{t("security.from")}</th><th class="number">{t("nav.requests")}</th><th class="number">{t("security.last")}</th></tr></thead>
        <tbody>
          {#each lines as { g, e, why, open } (g.key)}
            <tr class={{ open }}>
              <td><button type="button" class="line" aria-expanded={open} title={`${e.host}${e.path}`} onclick={() => { direct = false; opened = open ? null : g.key; }}><strong>{e.host || t("security.unknownSite")}</strong><span class="target">{e.path}</span></button></td>
              <td class={{ bad: e.blocked }}>{t(e.blocked ? "security.blocked" : "security.observed")}</td>
              <td class="cut" title={why.join(", ")}>{why[0] ?? ""}{#if why.length > 1}{" "}<span class="meta">{t("security.more", { n: why.length - 1 })}</span>{/if}</td>
              <td class="cut">{#if g.ips.length === 1}<a href={requestsLink({ ip: e.ip })}>{e.ip}</a>{" "}<Country code={e.country} />{:else}{t("security.addresses", { n: g.ips.length })}{/if}</td>
              <td class="number">{integer(g.events.length, $locale)}</td>
              <td class="number" title={moment(e.at * 1000, $locale)}>{new Date(e.at * 1000).toLocaleString($locale, { dateStyle: "short", timeStyle: "short" })}</td>
            </tr>
            {#if open}
              <tr class="more"><td colspan="6">
                {#each hintsOf(g) as h (h)}<p class="advice">{t(`security.hint.${h}`)}</p>{/each}
                <div class="parts">
                  <table>
                    <thead><tr><th>{t("security.rule")}</th><th></th><th class="number">{t("nav.requests")}</th><th><span class="unseen">{t("hosts.actions")}</span></th></tr></thead>
                    <tbody>
                      {#each g.rules as r (r.id)}
                        <tr>
                          <td>{r.id}</td>
                          <td class="wrap">{name(r)}{#if r.target}{" "}<span class="target">{r.target}</span>{/if}<small>{r.message}</small></td>
                          <td class="number">{integer(r.count, $locale)}</td>
                          <td class="buttons">
                            {#if r.excluded}<span class="meta">{t("security.excluded")}</span>
                            {:else if r.excludable && e.hostId}<button type="button" class="quiet" aria-label={t("security.exclude", { rule: r.id })} onclick={() => (excluding = { event: e, rule: r })}>{t("security.excludeShort")}</button>{/if}
                          </td>
                        </tr>
                      {/each}
                    </tbody>
                  </table>
                  <table>
                    <thead><tr><th>{t("security.date")}</th><th>{t("security.from")}</th><th>{t("security.type")}</th></tr></thead>
                    <tbody>
                      {#each g.events.slice(0, perGroup) as one (one.ref)}
                        <tr>
                          <td><a href={requestsLink({ text: one.ref })} title={`${t("security.reference")} ${one.ref}`} aria-label={`${t("security.request")}, ${t("security.reference")} ${one.ref}`}>{moment(one.at * 1000, $locale)}</a></td>
                          <td class="wrap">{one.ip}{" "}<Country code={one.country} /></td>
                          <td class="cut" title={one.type}>{one.type || "–"}</td>
                        </tr>
                      {/each}
                    </tbody>
                  </table>
                </div>
                {#if g.events.length > perGroup}<p class="help">{t("security.latest", { n: perGroup, of: integer(g.events.length, $locale) })}</p>{/if}
              </td></tr>
            {/if}
          {/each}
        </tbody>
      </table>
    </div>
    {#if groups.length > limit}<p class="after"><button type="button" class="quiet" onclick={() => (limit += pageSize)}>{t("security.showMore", { n: groups.length - limit })}</button></p>{/if}
  {:else}
    <p class="empty">{t("security.noMatch")}</p>
  {/if}
{/if}

{#if status}
  <h2 class="next">{t("security.crowdsec")}</h2>
  {#if status.crowdsec.state === "disabled"}
    <p class="empty">{t("security.crowdsecMissing")}</p>
  {:else}
    <dl class="kpis box">
      <div class="named"><dt>{t("hosts.state")}</dt><dd><strong class={status.crowdsec.state === "ok" ? "ok" : "bad"}>{t(`crowdsec.state.${status.crowdsec.state}`)}</strong></dd></div>
      <div><dt>{t("crowdsec.kpi.active")}</dt><dd><strong>{integer(status.crowdsec.active, $locale)}</strong><small>{t("crowdsec.kpi.activeHelp")}</small></dd></div>
      {#if bans}<div><dt>{t("crowdsec.kpi.here")}</dt><dd><strong>{integer(banned.length, $locale)}</strong><small>{t(bans.length >= maxBans ? "crowdsec.kpi.capped" : "crowdsec.kpi.hereHelp", { n: maxBans })}</small></dd></div>{/if}
      {#if reason}<div class="named"><dt>{t("crowdsec.kpi.reason")}</dt><dd><strong title={reason.reason}>{reason.reason}</strong><small>{t("crowdsec.kpi.reasonCount", { n: integer(reason.count, $locale) })}</small></dd></div>{/if}
    </dl>
    {#if banned.length}
      {#if banned.length > pageSize}
        <div class="tools"><input class="search" type="search" bind:value={banSearch} oninput={() => (banLimit = pageSize)} placeholder={t("crowdsec.search")} aria-label={t("crowdsec.search")} /></div>
      {/if}
      {#if matching.length}
        <div class="box">
          <table class="list signals bans">
            <thead><tr><th>{t("crowdsec.address")}</th><th>{t("security.reasons")}</th><th class="number">{t("crowdsec.end")}</th></tr></thead>
            <tbody>
              {#each matching.slice(0, banLimit) as b (b.address)}
                {@render ban(b, openedBan === b.address)}
              {/each}
            </tbody>
          </table>
        </div>
      {:else}
        <p class="empty">{t("crowdsec.noMatch")}</p>
      {/if}
      {#if matching.length > banLimit}<p class="after"><button type="button" class="quiet" onclick={() => (banLimit += pageSize)}>{t("security.showMore", { n: matching.length - banLimit })}</button></p>{/if}
    {:else if bans}
      <p class="empty">{t("crowdsec.noBans")}</p>
    {/if}
    <AllowedAddresses list={allowed} onchange={loadStatus} />
  {/if}
{/if}

{#if events?.length || banned.length}<CountrySource />{/if}

{#if excluding}
  <ConfirmDialog message={t("security.excludeConfirm", { rule: excluding.rule.id, name: name(excluding.rule), site: excluding.event.host })}
    action={t("security.excludeAction")} onconfirm={exclude} oncancel={() => (excluding = null)} />
{/if}
