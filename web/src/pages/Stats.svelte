<!-- Statistiques : trafic d'un site ou de tous, sur une période. Le site et la période sont dans l'adresse de la page. -->
<script lang="ts">
  import { onDestroy, untrack } from "svelte";
  import BarChart from "../components/BarChart.svelte";
  import TopList from "../components/TopList.svelte";
  import { ApiError, api, type Host, type Stats, type Top, type Totals } from "../lib/api";
  import { periods, type Period, type Series } from "../lib/chart";
  import { bytes, integer, moment, timeZone } from "../lib/format";
  import { locale, translator } from "../lib/i18n";
  import { allSites, requestsLink, type Filters } from "../lib/requests";

  let { hash = "" }: { hash?: string } = $props();
  let t = $derived(translator($locale));

  // Valeurs des choix « Tous les sites » et « Autres noms » : jamais un nom de domaine.
  const every = "", others = " ";
  let query = $derived(new URLSearchParams(hash.split("?")[1]));
  let period = $derived((periods as string[]).includes(query.get("period") ?? "") ? (query.get("period") as Period) : "24h");
  let site = $derived(query.get("site")); // null : tous ; vide : noms inconnus

  let stats = $state<Stats | null>(null), top = $state<Top | null>(null);
  let shown = $state<Period>("24h"); // période des chiffres affichés, le temps d'en lire d'autres
  let sites = $state<string[]>([]);
  let error = $state(""), topError = $state("");
  let busy = $state(false);
  let generation = 0; // écarte une réponse dépassée
  let pending = new AbortController(); // un calcul inutile retiendrait la place d'une recherche
  onDestroy(() => pending.abort());

  $effect(() => {
    const parameters = `period=${period}&tz=${encodeURIComponent(timeZone())}${site === null ? "" : `&site=${encodeURIComponent(site)}`}`;
    const wanted = period;
    untrack(() => load(parameters, wanted));
  });
  api<Host[]>("GET", "/api/hosts").then((hosts) => (sites = hosts.map((h) => h.domains[0]).sort())).catch(() => {});

  /** Lit les graphiques, et à part les classements, plus longs à calculer. */
  async function load(parameters: string, wanted: Period) {
    const mine = ++generation;
    pending.abort();
    const { signal } = (pending = new AbortController());
    busy = true;
    error = topError = "";
    top = null;
    api<Top>("GET", `/api/stats/top?${parameters}`, undefined, signal)
      .then((r) => { if (mine === generation) top = r; })
      .catch((e: ApiError) => { if (mine === generation) topError = e.code; });
    try {
      const read = await api<Stats>("GET", `/api/stats?${parameters}`, undefined, signal);
      if (mine !== generation) return;
      stats = read;
      shown = wanted;
    } catch (e) {
      if (mine !== generation) return;
      stats = null;
      error = (e as ApiError).code;
    } finally {
      if (mine === generation) busy = false;
    }
  }

  /** Adresse de la page pour ce site et cette période. */
  function here(site: string | null, period: Period): string {
    const q = new URLSearchParams();
    if (period !== "24h") q.set("period", period);
    if (site !== null) q.set("site", site);
    return q.size ? `#/stats?${q}` : "#/stats";
  }

  /** Requêtes de la période affichée, pour le même site. */
  function requests(filters: Filters): string {
    return requestsLink({ site: site ?? allSites, ...filters, from: String(stats!.bars[0].at * 1000) });
  }

  /** Série faite des valeurs de read dans chaque barre. */
  function series(name: string, color: string, read: (b: Totals) => number): Series {
    return { name: t(name), color: `var(--${color})`, values: stats!.bars.map(read) };
  }

  let at = $derived(stats ? stats.bars.map((b) => b.at) : []);
  let refused = $derived(stats ? stats.total.crowdsec + stats.total.access + stats.total.waf : 0);
  let count = $derived((n: number) => integer(n, $locale));
  let size = $derived((n: number) => bytes(n, $locale));
  /** Part de n dans of, en pour cent. */
  function share(n: number, of: number): string {
    return new Intl.NumberFormat($locale, { style: "percent", maximumFractionDigits: 1 }).format(of ? n / of : 0);
  }
</script>

<h1>{t("nav.stats")}</h1>
<div class="filters">
  <div>
    <label for="s-period">{t("stats.period")}</label>
    <select id="s-period" value={period} onchange={(e) => (location.hash = here(site, e.currentTarget.value as Period))}>
      {#each periods as p}<option value={p}>{t(`stats.period.${p}`)}</option>{/each}
    </select>
  </div>
  <div>
    <label for="s-site">{t("requests.site")}</label>
    <select id="s-site" value={site === null ? every : site || others}
      onchange={(e) => { const v = e.currentTarget.value; location.hash = here(v === every ? null : v === others ? "" : v, period); }}>
      <option value={every}>{t("requests.allSites")}</option>
      {#each [...new Set([...sites, ...(site ? [site] : [])])] as s}<option value={s}>{s}</option>{/each}
      <option value={others}>{t("requests.others")}</option>
    </select>
  </div>
</div>
<p class="help">{t("stats.zone", { zone: timeZone() })}</p>

{#if error}
  <div class="alert" role="alert"><p>{t(`error.${error}`)}</p></div>
{:else if !stats}
  <p>{t("common.loading")}</p>
{:else}
  <div class={["stats", { stale: busy }]} aria-busy={busy}>
    {#if stats.total.requests === 0}
      <p class="empty">{t("stats.empty")}</p>
    {:else}
      <dl class="facts">
        <div><dt>{t("nav.requests")}</dt><dd><a href={requests({})}>{count(stats.total.requests)}</a></dd></div>
        <div><dt>{t("stats.serverErrors")}</dt><dd class={{ bad: stats.total.serverErrors }}><a href={requests({ status: "5xx" })}>{count(stats.total.serverErrors)}</a></dd></div>
        <div><dt>{t("stats.refused")}</dt><dd><a href={requests({ refused: "any" })}>{count(refused)}</a></dd></div>
        <div><dt>{t("stats.sent")}</dt><dd>{size(stats.total.sent)}</dd></div>
        <div><dt>{t("stats.slow")}</dt><dd>{share(stats.total.slow, stats.total.timed)}</dd></div>
      </dl>
      <BarChart title={t("nav.requests")} {at} period={shown} format={count} series={[
        series("stats.ok", "chart-green", (b) => b.ok), series("stats.redirects", "chart-blue", (b) => b.redirects),
        series("stats.clientErrors", "chart-amber", (b) => b.clientErrors), series("stats.serverErrors", "chart-red", (b) => b.serverErrors),
        series("stats.other", "chart-gray", (b) => b.gone + b.informational)]} />
      <p class="help">{t("stats.otherHelp")}</p>
      <!-- À part : quelques erreurs ne se voient pas à côté de milliers de réussites. -->
      {#if stats.total.serverErrors}<BarChart title={t("stats.serverErrors")} {at} period={shown} format={count} series={[series("stats.serverErrors", "chart-red", (b) => b.serverErrors)]} />{/if}
      {#if refused}
        <BarChart title={t("stats.refused")} {at} period={shown} format={count} series={[
          series("requests.refused.crowdsec", "chart-violet", (b) => b.crowdsec), series("requests.refused.access", "chart-green", (b) => b.access), series("requests.refused.waf", "chart-orange", (b) => b.waf)]} />
      {/if}
      <BarChart title={t("stats.sent")} {at} period={shown} format={size} base={1024} series={[series("stats.sent", "chart-green", (b) => b.sent)]} />
      {#if stats.total.slow}<BarChart title={t("stats.slowCount")} {at} period={shown} format={count} series={[series("stats.slowCount", "chart-violet", (b) => b.slow)]} />{/if}
    {/if}
    {#if stats.others && site === null}<p><a href={requests({ site: "" })}>{t("stats.others", { n: count(stats.others) })}</a> {t("stats.othersHelp")}</p>{/if}

    {#if stats.total.requests}
      <h2 class="next">{t("stats.top")}</h2>
      {#if topError}<div class="alert" role="alert"><p>{t(`error.${topError}`)}</p></div>
      {:else if !top}<p>{t("common.loading")}</p>
      {:else}
        <p class="help">
          {top.since ? t("stats.since", { date: moment(top.since, $locale) }) : t("stats.noDetail")}
          {#if stats.total.lost}{t("stats.lost", { n: count(stats.total.lost) })}{/if}
        </p>
      {/if}
      <div class="tops">
        {#if site === null}<TopList title={t("stats.sites")} rows={stats.sites.map((s) => ({ name: s.site, requests: s.requests }))} link={(name) => here(name, period)} />{/if}
        {#if top}
          <TopList title={t("stats.ips")} rows={top.ips} link={(ip) => requests({ ip })} />
          <TopList title={t("stats.paths")} rows={top.paths} link={(path) => requests({ text: path.slice(0, 200) })} />
          <TopList title={t("stats.notFound")} rows={top.notFound} link={(path) => requests({ status: "404", text: path.slice(0, 200) })} />
          <TopList title={t("stats.agents")} rows={top.agents} link={(agent) => requests({ text: agent.slice(0, 200) })} />
        {/if}
      </div>
    {/if}
  </div>
{/if}
