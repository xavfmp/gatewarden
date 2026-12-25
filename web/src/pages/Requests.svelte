<!--
  Requêtes reçues par les sites : recherche, détail et suivi en direct. Les filtres
  sont dans l'adresse de la page, donc partageables et conservés au retour.
-->
<script lang="ts">
  import { onDestroy, untrack } from "svelte";
  import Country from "../components/Country.svelte";
  import CountrySource from "../components/CountrySource.svelte";
  import LogSettings from "../components/LogSettings.svelte";
  import { ApiError, api, type Connector, type Host, type LogSettings as Settings, type RequestDetail, type RequestPage, type SiteRequest } from "../lib/api";
  import { loadConnectors } from "../lib/connectors";
  import { bytes, countryName, duration, integer, moment, timeZone } from "../lib/format";
  import { locale, translator } from "../lib/i18n";
  import { allSites, logWarnings, noCountry, readFilters, requestsLink, slowLimit, type Filters } from "../lib/requests";

  let { hash = "" }: { hash?: string } = $props();
  let t = $derived(translator($locale));

  /** Lignes affichées en direct, et délai entre deux lectures. */
  const maxLive = 200, livePeriod = 2000;
  /** Durées proposées, en millisecondes. */
  const durations = [200, slowLimit, 5000, 30_000];

  let filters = $derived(readFilters(hash));
  let form = $state<Filters & { others?: boolean }>({});
  let more = $state(false); // filtres moins courants dépliés
  let list = $state<SiteRequest[] | null>(null);
  let next = $state(0), last = 0;
  let sites = $state<string[]>([]);
  let countries = $state<string[]>([]);
  // Rangés par leur nom, dans la langue affichée.
  let choices = $derived([...new Set([...countries, ...(filters.country && filters.country !== noCountry ? [filters.country.toUpperCase()] : [])])]
    .map((code) => ({ code, name: named(code) })).sort((a, b) => a.name.localeCompare(b.name, $locale)));
  let settings = $state<Settings | null>(null);
  let configuring = $state(false);
  let error = $state<ApiError | null>(null);
  let busy = $state(false);
  let live = $state(false), waiting = $state(false), skipped = $state(false);
  let rows = $state<HTMLElement>();
  let opened = $state(0); // requête dépliée
  let detail = $state<RequestDetail | null>(null);
  let detailError = $state("");
  let generation = 0; // écarte la réponse d'une recherche remplacée depuis

  // Valeur du choix « Autres noms » : un nom de domaine n'a pas d'espace.
  const others = " ", every = "";

  let pending = new AbortController(); // recherche en cours, abandonnée si une autre la remplace

  // Une nouvelle adresse est une nouvelle recherche.
  $effect(() => {
    const wanted = filters;
    untrack(() => {
      form = { ...wanted, site: wanted.site === "" ? others : (wanted.site ?? every), from: local(wanted.from), to: local(wanted.to) };
      more ||= !!(wanted.ip || wanted.country || wanted.member || wanted.method || wanted.from || wanted.to);
      load();
    });
  });

  api<Host[]>("GET", "/api/hosts").then((hosts) => (sites = hosts.map((h) => h.domains[0]).sort())).catch(() => {});
  api<string[]>("GET", "/api/countries").then((codes) => (countries = codes)).catch(() => {});
  loadSettings();

  /** Nom d'un pays ; un code tapé dans l'adresse de la page peut être n'importe quoi. */
  function named(code: string): string {
    return /^[A-Z]{2}$/.test(code) ? countryName(code, $locale) : code;
  }

  /** Relit l'état du journal. */
  function loadSettings() {
    api<Settings>("GET", "/api/logs/settings").then((s) => (settings = s)).catch(() => {});
  }

  /** Date d'un champ de saisie, dans le fuseau du navigateur. */
  function local(ms?: string): string {
    const date = new Date(Number(ms));
    if (!ms || isNaN(date.getTime())) return "";
    return new Date(date.getTime() - date.getTimezoneOffset() * 60_000).toISOString().slice(0, 16);
  }

  /** Appelle la recherche avec les filtres en cours et extra. */
  function search(extra: Record<string, number>, signal?: AbortSignal): Promise<RequestPage> {
    const query = new URLSearchParams(Object.entries(filters) as [string, string][]);
    for (const [name, value] of Object.entries(extra)) query.set(name, String(value));
    return api<RequestPage>("GET", `/api/requests?${query}`, undefined, signal);
  }

  /** Relit la première page, ou la suite. */
  async function load(before = 0) {
    const mine = ++generation;
    pending.abort();
    pending = new AbortController();
    busy = true;
    error = null;
    if (!before) {
      opened = 0;
      skipped = false;
    }
    try {
      const page = await search(before ? { before } : {}, pending.signal);
      if (mine !== generation) return;
      list = before ? [...(list ?? []), ...page.requests] : page.requests;
      next = page.next;
      if (!before) last = page.last;
    } catch (e) {
      if (mine !== generation) return;
      error = e as ApiError;
      // Les lignes d'une autre recherche tromperaient.
      if (!before) [list, next] = [[], 0];
    } finally {
      if (mine === generation) busy = false;
    }
  }

  /** Lance la recherche saisie : elle passe par l'adresse de la page. */
  function submit(event: SubmitEvent) {
    event.preventDefault();
    const stamp = (value?: string) => (value ? String(new Date(value).getTime()) : "");
    const wanted: Filters = { ...form, site: form.site === every ? undefined : form.site === others ? "" : form.site, from: stamp(form.from), to: stamp(form.to) };
    const link = requestsLink(Object.fromEntries(Object.entries(wanted).map(([k, v]) => [k, v?.trim()])));
    if (link === requestsLink(filters)) load();
    else location.hash = link;
  }

  /** Ajoute au direct ce qui est arrivé, sauf si l'on est en train de lire. */
  async function follow() {
    // Le haut de la liste est sorti de l'écran : on lit plus bas, rien ne doit bouger.
    waiting = document.hidden || (rows?.getBoundingClientRect().top ?? 0) < -100;
    if (waiting || busy) return;
    const mine = generation;
    try {
      const page = await search({ after: last });
      if (mine !== generation || !live) return;
      last = page.last;
      skipped ||= page.skipped;
      if (page.requests.length) {
        const all = [...page.requests, ...(list ?? [])];
        list = all.slice(0, maxLive);
        if (all.length > maxLive) next = list[maxLive - 1].id;
      }
      error = null;
    } catch (e) {
      if (mine === generation) error = e as ApiError;
    }
  }

  let timer: ReturnType<typeof setTimeout> | undefined;
  /** Une lecture à la fois : la suivante part une fois la précédente finie. */
  async function tick() {
    await follow();
    if (live) timer = setTimeout(tick, livePeriod);
  }
  function toggleLive() {
    live = !live;
    clearTimeout(timer);
    waiting = skipped = false;
    if (live) tick();
  }
  onDestroy(() => {
    live = false;
    generation++;
    pending.abort();
    clearTimeout(timer);
  });

  let through = $state<Connector | null>(null); // connecteur du site dont la cible n'a pas répondu

  /** Déplie ou replie une requête. */
  async function open(r: SiteRequest) {
    if (opened === r.id) {
      opened = 0;
      return;
    }
    opened = r.id;
    detail = null;
    detailError = "";
    through = null;
    if (!r.refused && (r.status === 502 || r.status === 504)) {
      loadConnectors().then((list) => opened === r.id && (through = list.find((c) => c.users.includes(r.site)) ?? null));
    }
    try {
      const found = await api<RequestDetail>("GET", `/api/requests/${r.id}`);
      if (opened === r.id) detail = found;
    } catch (e) {
      if (opened === r.id) detailError = (e as ApiError).code;
    }
  }

  /** Qui n'a pas laissé passer la requête, en clair. */
  function refusal(r: SiteRequest): string {
    if (!r.refused) return "";
    return t(`requests.refused.${r.refused}${r.status >= 500 ? "Down" : ""}`);
  }

  /** Ce que veut dire la réponse, quand son code ne suffit pas. */
  function meaning(r: SiteRequest): string {
    if (r.refused) return t(`requests.why.${r.refused}${r.status >= 500 ? "Down" : ""}`);
    if (r.duration < 0) return t("requests.why.interrupted");
    if (r.status === 0) return t("requests.why.gone");
    if (r.status === 101) return t("requests.why.websocket");
    // Derrière un connecteur, Caddy ne voit que la fin de la connexion.
    if (r.cause) return t(`requests.cause.${through && r.cause === "closed" ? "connector" : r.cause}`);
    if (r.status === 502 || r.status === 504) return t("requests.why.target");
    if (!r.site) return t("requests.why.unknown");
    return "";
  }

  /** Adresse de la page avec un filtre de plus. */
  function narrow(extra: Filters): string {
    return requestsLink({ ...filters, ...extra });
  }

  let filtered = $derived(Object.keys(filters).length > 0);
</script>

{#snippet fact(label: string, value: string)}
  {#if value}<div><dt>{t(label)}</dt><dd>{value}</dd></div>{/if}
{/snippet}

<div class="heading">
  <h1>{t("nav.requests")}</h1>
  <span class="buttons">
    <button type="button" class="quiet" aria-pressed={live} disabled={!!filters.to || !!settings?.unavailable} onclick={toggleLive}>{t(live ? "requests.liveStop" : "requests.live")}</button>
    <button type="button" class="quiet" aria-expanded={configuring} onclick={() => (configuring = !configuring)}>{t("logs.settings")}</button>
  </span>
</div>

{#if settings}
  {#each logWarnings(settings) as w}<div class="alert" role="alert"><p>{t(w.key, { ...w.params })}</p></div>{/each}
  {#if configuring}
    <LogSettings {settings} onsaved={(s) => (settings = s)} oncleared={() => { loadSettings(); load(); }} />
  {/if}
{/if}

{#if !settings?.unavailable}
  <form class="filters" onsubmit={submit} role="search">
    <div>
      <label for="f-site">{t("requests.site")}</label>
      <select id="f-site" bind:value={form.site}>
        <option value={every}>{t("requests.everything")}</option>
        <option value={allSites}>{t("requests.allSites")}</option>
        {#each [...new Set([...sites, ...(filters.site && filters.site !== allSites ? [filters.site] : [])])] as s}<option value={s}>{s}</option>{/each}
        <option value={others}>{t("requests.others")}</option>
      </select>
    </div>
    <div>
      <label for="f-status">{t("requests.status")}</label>
      <input id="f-status" bind:value={form.status} list="statuses" placeholder="404, 5xx" autocomplete="off" />
      <datalist id="statuses">{#each ["2xx", "3xx", "4xx", "403", "404", "5xx", "502"] as s}<option value={s}></option>{/each}</datalist>
    </div>
    <div>
      <label for="f-refused">{t("requests.refusal")}</label>
      <select id="f-refused" value={form.refused ?? ""} onchange={(e) => (form.refused = e.currentTarget.value)}>
        <option value="">{t("requests.refused.all")}</option>
        {#each ["any", "crowdsec", "access", "waf"] as r}<option value={r}>{t(`requests.refused.${r}`)}</option>{/each}
      </select>
    </div>
    <div>
      <label for="f-slower">{t("requests.duration")}</label>
      <select id="f-slower" value={form.slower ?? ""} onchange={(e) => (form.slower = e.currentTarget.value)}>
        <option value="">{t("requests.anyDuration")}</option>
        {#each [...new Set([...durations, Number(filters.slower) || slowLimit])].sort((a, b) => a - b) as ms}<option value={String(ms)}>{t("requests.slower", { duration: duration(ms, $locale) })}</option>{/each}
      </select>
    </div>
    <div class="wide">
      <label for="f-text">{t("requests.text")}</label>
      <input id="f-text" type="search" bind:value={form.text} maxlength="200" placeholder={t("requests.textHint")} />
    </div>
    <details bind:open={more}>
      <summary>{t("requests.more")}</summary>
      <div class="filters">
        <div><label for="f-ip">{t("requests.ip")}</label><input id="f-ip" bind:value={form.ip} placeholder="203.0.113.7, 203.0.113.0/24" /></div>
        <div>
          <label for="f-country">{t("requests.country")}</label>
          <select id="f-country" value={form.country === noCountry ? noCountry : (form.country?.toUpperCase() ?? "")} onchange={(e) => (form.country = e.currentTarget.value)}>
            <option value="">{t("requests.allCountries")}</option>
            {#each choices as c (c.code)}<option value={c.code}>{c.name}</option>{/each}
            <option value={noCountry}>{t("countries.none")}</option>
          </select>
        </div>
        <div><label for="f-member">{t("requests.member")}</label><input id="f-member" bind:value={form.member} autocapitalize="none" /></div>
        <div><label for="f-method">{t("requests.method")}</label><input id="f-method" bind:value={form.method} placeholder="GET, POST" /></div>
        <div><label for="f-from">{t("requests.from")}</label><input id="f-from" type="datetime-local" bind:value={form.from} /></div>
        <div><label for="f-to">{t("requests.to")}</label><input id="f-to" type="datetime-local" bind:value={form.to} /></div>
      </div>
    </details>
    <div class="buttons">
      <button type="submit" disabled={busy}>{t("requests.search")}</button>
      {#if filtered}<a class="reset" href="#/requests">{t("requests.reset")}</a>{/if}
    </div>
  </form>
  <p class="help">{t("requests.zone", { zone: timeZone() })}</p>

  {#if settings?.maskIp && filters.ip}<p class="help">{t("requests.masked")}</p>{/if}

  {#if error}<div class="alert" role="alert"><p>{t(`error.${error.code}`)}</p></div>{/if}
  <p class="help" role="status">
    {#if live}{t(waiting ? "requests.livePaused" : "requests.liveOn")}{#if skipped}{" "}{t("requests.liveSkipped")}{/if}{:else if busy}{t("requests.searching")}{/if}
  </p>

  {#if list?.length}
    <ul class="requests" bind:this={rows}>
      {#each list as r (r.id)}
        <li>
          <div class="request">
            <time datetime={new Date(r.at).toISOString()}>{moment(r.at, $locale)}</time>
            <a class={["code", { bad: r.status >= 500, warn: r.status >= 400 && r.status < 500 }]} href={narrow({ status: r.status ? String(r.status) : undefined })} aria-label={t("requests.onlyStatus", { status: r.status })}>{r.status || "–"}</a>
            <button type="button" class="line" aria-expanded={opened === r.id} aria-label={t("requests.open", { what: `${r.method} ${r.path}` })} onclick={() => open(r)}><span>{r.method}</span> {r.path}{#if r.query}<span>?{r.query}</span>{/if}</button>
            <a class="site" href={narrow({ site: r.site })}>{r.site || r.host || t("requests.others")}</a>
            <a class="ip" href={narrow({ ip: r.ip })}>{r.ip}</a>
            {#if r.country}<a class="from" href={narrow({ country: r.country })}><Country code={r.country} /></a>{:else}<span class="from"></span>{/if}
            <span class="time">{duration(r.duration, $locale)}</span>
            {#if r.refused}<span class="refused">{refusal(r)}</span>{/if}
            {#if r.member}<a class="member" href={narrow({ member: r.member })}>{r.member}</a>{/if}
          </div>
          {#if opened === r.id}
            <div class="detail">
              {#if detailError}<p class="error">{t(`error.${detailError}`)}</p>
              {:else if !detail}<p>{t("common.loading")}</p>
              {:else}
                {#if meaning(detail)}<p>{meaning(detail)}</p>{/if}
                {#if through}<p><a href="#/connectors">{t("requests.why.connector", { name: through.name })}</a></p>{/if}
                <dl>
                  {@render fact("requests.address", `${detail.host}${detail.path}${detail.query ? `?${detail.query}` : ""}`)}
                  {@render fact("requests.country", detail.country && named(detail.country))}
                  {@render fact("requests.agent", detail.agent)}
                  {@render fact("requests.referer", detail.referer)}
                  {@render fact("requests.member", detail.member)}
                  {@render fact("requests.proto", detail.proto)}
                  {@render fact("requests.duration", duration(detail.duration, $locale))}
                  {@render fact("requests.sent", bytes(detail.sent, $locale))}
                  {@render fact("requests.received", bytes(detail.received, $locale))}
                  {#if detail.rules.length}
                    <div><dt>{t("requests.rules")}</dt><dd>
                      {#each detail.rules as rule (rule.id)}<p>{rule.id} : {rule.message}{#if rule.target}{" "}<span class="target">{rule.target}</span>{/if}</p>{/each}
                      <a href={`#/security?ref=${encodeURIComponent(detail.ref)}`}>{t("requests.seeSecurity")}</a>
                    </dd></div>
                  {/if}
                </dl>
              {/if}
            </div>
          {/if}
        </li>
      {/each}
    </ul>
    <CountrySource />
  {:else if list && !busy && !next && !error}
    <p class="empty">{t(filtered ? "requests.noMatch" : "requests.empty")}</p>
  {:else if !list}
    <p>{t("common.loading")}</p>
  {/if}
  {#if next && list}
    <p class="after">
      {#if list.length % 100 !== 0 || !list.length}<span class="help">{t("requests.partial", { n: integer(list.length, $locale) })}</span>{/if}
      <button type="button" class="quiet" disabled={busy} onclick={() => load(next)}>{t("requests.older")}</button>
    </p>
  {/if}
{/if}
