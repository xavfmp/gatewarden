<!-- Requêtes que le pare-feu a refusées, ou qu'il aurait refusées, et de quoi écarter une règle qui gêne un site. -->
<script lang="ts">
  import { untrack } from "svelte";
  import ConfirmDialog from "../components/ConfirmDialog.svelte";
  import { ApiError, api, type Ban, type SecurityEvent, type SecurityStatus, type WafRule } from "../lib/api";
  import { locale, translator } from "../lib/i18n";
  import { requestsLink } from "../lib/requests";
  import { warnings } from "../lib/security";

  // « #/security?ref=… » ouvre la page sur une requête.
  let { hash = "" }: { hash?: string } = $props();
  let t = $derived(translator($locale));
  let events = $state<SecurityEvent[] | null>(null);
  let status = $state<SecurityStatus | null>(null);
  let bans = $state<Ban[] | null>(null); // null : liste indisponible
  let search = $state(new URLSearchParams(untrack(() => hash).split("?")[1]).get("ref") ?? "");
  let error = $state<ApiError | null>(null);
  let excluding = $state<{ event: SecurityEvent; rule: WafRule } | null>(null);

  let shown = $derived((events ?? []).filter((e) => `${e.ref} ${e.host} ${e.path} ${e.ip} ${e.rules.map((r) => `${r.id} ${name(r)}`).join(" ")}`.toLowerCase().includes(search.trim().toLowerCase())));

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
    if (r.id === 200005) return t("security.rule.arguments");
    const family = String(r.id).slice(0, 3);
    return t(`security.rule.${families.includes(family) ? family : "other"}`);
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
      status = await api<SecurityStatus>("GET", "/api/security/status");
      bans = status.crowdsec.state === "ok" ? await api<Ban[]>("GET", "/api/security/bans") : null;
    } catch {
      bans = null;
    }
  }

  /** Commande qui lève un bannissement. */
  function unban(address: string): string {
    return `docker compose exec crowdsec cscli decisions delete ${address.includes("/") ? "--range" : "--ip"} ${address}`;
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
  <input class="search" type="search" bind:value={search} placeholder={t("security.search")} aria-label={t("security.search")} />
  <ul class="routes events">
    {#each shown as e (e.ref)}
      <li>
        <div class="route"><strong>{e.host || t("security.unknownSite")}</strong><span class="target">{e.path}</span></div>
        <span class={["meta", { bad: e.blocked }]}>{t(e.blocked ? "security.blocked" : "security.observed")}</span>
        <span class="meta">{new Date(e.at * 1000).toLocaleString($locale)}</span>
        <span class="meta">{e.ip}</span>
        {#if e.type}<span class="meta">{t("security.type")} <code>{e.type}</code></span>{/if}
        <span class="meta">{t("security.reference")} <code>{e.ref}</code></span>
        <a href={requestsLink({ text: e.ref })}>{t("security.request")}</a>
        {#each e.rules as r (r.id)}
          <div class="rule">
            <div>
              <span>{name(r)}</span>{#if r.target}{" "}<span class="target">{r.target}</span>{/if}
              <small>{r.id} : {r.message}</small>
              {#if hint(r.id, e.type)}<small>{t(`security.hint.${hint(r.id, e.type)}`)}</small>{/if}
            </div>
            {#if r.excluded}
              <span class="meta">{t("security.excluded")}</span>
            {:else if r.excludable && e.hostId}
              <button type="button" class="quiet" onclick={() => (excluding = { event: e, rule: r })}>{t("security.exclude")}</button>
            {/if}
          </div>
        {/each}
      </li>
    {:else}
      <li class="empty">{t("security.noMatch")}</li>
    {/each}
  </ul>
{/if}

{#if status}
  <h2 class="next">{t("security.crowdsec")}</h2>
  {#if status.crowdsec.state === "disabled"}
    <p class="empty">{t("security.crowdsecMissing")}</p>
  {:else}
    <p>{t(`crowdsec.state.${status.crowdsec.state}`)} {t("crowdsec.active", { count: status.crowdsec.active })}</p>
    {#if bans?.length}
      <ul class="routes">
        {#each bans as b (b.address + b.reason + b.until)}
          <li>
            <div class="route"><strong>{b.address}</strong><span class="target">{b.reason}</span></div>
            <span class="meta">{t("crowdsec.until", { date: new Date(b.until * 1000).toLocaleString($locale) })}</span>
            <a href={requestsLink({ ip: b.address })}>{t("nav.requests")}</a>
            <small class="command">{t("crowdsec.unban")} <code>{unban(b.address)}</code></small>
          </li>
        {/each}
      </ul>
    {:else if bans}
      <p class="empty">{t("crowdsec.noBans")}</p>
    {/if}
  {/if}
{/if}

{#if excluding}
  <ConfirmDialog message={t("security.excludeConfirm", { rule: excluding.rule.id, name: name(excluding.rule), site: excluding.event.host })}
    action={t("security.excludeAction")} onconfirm={exclude} oncancel={() => (excluding = null)} />
{/if}
