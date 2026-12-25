<!--
  Trafic d'une période : les requêtes en grand avec leur graphique, puis quatre
  indicateurs. Commun au tableau de bord et aux statistiques.
-->
<script lang="ts">
  import BarChart from "./BarChart.svelte";
  import Spark from "./Spark.svelte";
  import type { Stats, Totals } from "../lib/api";
  import type { Period, Series } from "../lib/chart";
  import { bytes, integer } from "../lib/format";
  import { locale, translator } from "../lib/i18n";
  import { allSites, requestsLink, slowLimit, type Filters } from "../lib/requests";
  import { change, peak, share } from "../lib/traffic";

  let { stats, period, site = null }: { stats: Stats; period: Period; site?: string | null } = $props();
  let t = $derived(translator($locale));
  let count = $derived((n: number) => integer(n, $locale));
  const refusals = ["crowdsec", "access", "waf"] as const;
  const refused = (b: Totals) => b.crowdsec + b.access + b.waf;

  /** Requêtes de la période affichée. */
  function requests(filters: Filters): string {
    return requestsLink({ site: site ?? allSites, ...filters, from: String(stats.bars[0].at * 1000) });
  }

  /** Série faite des valeurs de read dans chaque barre. */
  function series(name: string, color: string, read: (b: Totals) => number): Series {
    return { name: t(name), color: `var(--${color})`, values: stats.bars.map(read) };
  }

  let total = $derived(stats.total);
  let kpis = $derived([
    {
      label: "traffic.errors", value: count(total.serverErrors), href: requests({ status: "5xx" }), bad: total.serverErrors > 0,
      note: total.serverErrors ? [t("traffic.share", { n: share(total.serverErrors, total.requests, $locale) }), peak(stats, period, (b) => b.serverErrors, $locale)].filter(Boolean).join(", ") : t("traffic.none"),
      color: "chart-red", values: stats.bars.map((b) => b.serverErrors),
    },
    {
      label: "traffic.refused", value: count(refused(total)), href: requests({ refused: "any" }), bad: false,
      note: refusals.filter((r) => total[r]).map((r) => t(`traffic.refused.${r}`, { n: count(total[r]) })).join(", ") || t("traffic.none"),
      color: "chart-violet", values: stats.bars.map(refused),
    },
    {
      label: "traffic.slow", value: share(total.slow, total.timed, $locale), href: total.slow ? requests({ slower: String(slowLimit) }) : "", bad: false,
      note: [t("traffic.slowHelp"), stats.compared?.previous.timed ? t(`traffic.before.${period}`, { n: share(stats.compared.previous.slow, stats.compared.previous.timed, $locale) }) : ""].filter(Boolean).join(", "),
      color: "chart-violet", values: stats.bars.map((b) => (b.timed ? b.slow / b.timed : 0)),
    },
    {
      label: "stats.sent", value: bytes(total.sent, $locale), href: "", bad: false,
      note: change(stats, period, (b) => b.sent, $locale), color: "chart-green", values: stats.bars.map((b) => b.sent),
    },
  ]);
  let evolution = $derived(change(stats, period, (b) => b.requests, $locale));
</script>

<div class="traffic">
  <BarChart title={t("nav.requests")} at={stats.bars.map((b) => b.at)} {period} format={count} height={270} series={[
    series("stats.ok", "chart-green", (b) => b.ok), series("stats.redirects", "chart-blue", (b) => b.redirects),
    series("stats.clientErrors", "chart-amber", (b) => b.clientErrors), series("stats.serverErrors", "chart-red", (b) => b.serverErrors),
    series("stats.other", "chart-gray", (b) => b.gone + b.informational)]}>
    {#snippet lead()}
      <p class="figure"><a href={requests({})}>{count(total.requests)}</a></p>
      {#if evolution}<p class="help">{evolution}</p>{/if}
    {/snippet}
  </BarChart>
  <dl class="kpis">
    {#each kpis as k (k.label)}
      <div>
        <dt>{t(k.label)}</dt>
        <dd>
          <strong class={{ bad: k.bad }}>{#if k.href}<a href={k.href}>{k.value}</a>{:else}{k.value}{/if}</strong>
          <Spark values={k.values} color={k.color} />
          <small>{k.note}</small>
        </dd>
      </div>
    {/each}
  </dl>
</div>
