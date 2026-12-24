<!--
  Barres empilées dans le temps. Les hachures distinguent les séries sans la couleur ;
  le tableau replié dessous donne toutes les valeurs, au clavier et aux lecteurs d'écran.
-->
<script lang="ts">
  import type { Snippet } from "svelte";
  import { ticks, timeLabel, type Period, type Series } from "../lib/chart";
  import { locale, translator } from "../lib/i18n";

  // lead : ce qui précède la légende, alors chiffrée, dans une colonne à gauche.
  let { title, at, period, series, format, base = 10, height = 190, lead }:
    { title: string; at: number[]; period: Period; series: Series[]; format: (n: number) => string; base?: 10 | 1024; height?: number; lead?: Snippet } = $props();
  let t = $derived(translator($locale));
  const id = $props.id();

  const top = 10, bottom = 24, right = 8;
  let width = $state(0);
  let active = $state(-1); // barre survolée

  let totals = $derived(at.map((_, i) => series.reduce((n, s) => n + s.values[i], 0)));
  let scale = $derived(ticks(Math.max(...totals), base));
  let left = $derived(12 + 7 * Math.max(...scale.map((n) => format(n).length)));
  let full = $derived(width || 640);
  let slot = $derived((full - left - right) / at.length);
  let thick = $derived(Math.max(1, Math.min(24, slot - 2)));
  // Une étiquette sur « every », pour qu'elles ne se touchent pas.
  let every = $derived(Math.ceil(52 / slot));

  /** Hauteur à l'écran d'une valeur. */
  function y(value: number): number {
    return height - bottom - (value / scale.at(-1)!) * (height - top - bottom);
  }

  /** Segments de la barre i, de bas en haut, séparés par un vide. Le dernier est arrondi. */
  function segments(i: number) {
    const x = left + slot * i + (slot - thick) / 2;
    const shown = series.map((s, n) => ({ s, n })).filter(({ s }) => s.values[i] > 0);
    let sum = 0;
    return shown.map(({ s, n }, k) => {
      const from = y(sum), last = k === shown.length - 1;
      sum += s.values[i];
      const gap = k ? 2 : 0;
      // Même minuscule, une série présente reste visible : une erreur se cherche.
      const h = Math.max(1.5, from - y(sum) - gap);
      const up = from - gap - h, r = last ? Math.min(4, h, thick / 2) : 0;
      return { n, color: s.color, d: `M${x},${from - gap}V${up + r}q0,${-r} ${r},${-r}h${thick - 2 * r}q${r},0 ${r},${r}V${from - gap}Z` };
    });
  }

  /** Barre sous le pointeur. */
  function move(e: PointerEvent & { currentTarget: HTMLElement }) {
    const i = Math.floor((e.clientX - e.currentTarget.getBoundingClientRect().left - left) / slot);
    active = Math.min(at.length - 1, Math.max(0, i));
  }
</script>

{#snippet hatch(n: number)}
  <!-- La première série est unie, les autres hachurées dans un sens, puis dans l'autre. -->
  <pattern id="{id}-{n}" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate({n % 2 ? 45 : -45})">
    <rect width={n > 2 ? 3 : 1.5} height="6" class="hatch" />
  </pattern>
{/snippet}

<figure class={["chart", { led: lead }]} aria-label={title}>
  <figcaption>
    <span class="title">{title}</span>
    {@render lead?.()}
    {#if series.length > 1}
      <ul class="legend">
        {#each series as s, n}
          <li><svg width="14" height="14" aria-hidden="true"><rect width="14" height="14" rx="2" style:fill={s.color} />{#if n}<rect width="14" height="14" rx="2" fill="url(#{id}-{n})" />{/if}</svg><span>{s.name}</span>{#if lead}<b>{format(s.values.reduce((a, b) => a + b, 0))}</b>{/if}</li>
        {/each}
      </ul>
    {/if}
  </figcaption>
  <div class="plot" role="presentation" bind:clientWidth={width} onpointermove={move} onpointerdown={move} onpointerleave={() => (active = -1)}>
    <svg {height} width={full} aria-hidden="true">
      <defs>{#each series as _, n}{#if n}{@render hatch(n)}{/if}{/each}</defs>
      {#each scale as value}
        <line x1={left} x2={full - right} y1={y(value)} y2={y(value)} />
        <text x={left - 6} y={y(value) + 4} text-anchor="end">{format(value)}</text>
      {/each}
      {#if active >= 0}<rect class="hover" x={left + slot * active} y={top} width={slot} height={height - top - bottom} />{/if}
      {#each at as start, i}
        {#each segments(i) as s}
          <path class="bar" d={s.d} style:fill={s.color} />
          {#if s.n}<path d={s.d} fill="url(#{id}-{s.n})" />{/if}
        {/each}
        {#if (at.length - 1 - i) % every === 0 && left + slot * (i + 0.5) > left + 12}
          <text x={Math.min(left + slot * (i + 0.5), full - 22)} y={height - 6} text-anchor="middle">{timeLabel(start, period, $locale)}</text>
        {/if}
      {/each}
    </svg>
    {#if active >= 0}
      <div class="tip" style:left="{Math.max(0, Math.min(full - 220, left + slot * (active + 0.5) - 110))}px">
        <p>{timeLabel(at[active], period, $locale, true)}</p>
        {#each series as s}<p><i style:background={s.color}></i><strong>{format(s.values[active])}</strong>{#if series.length > 1}{" "}{s.name}{/if}</p>{/each}
      </div>
    {/if}
  </div>
  <details>
    <summary>{t("stats.table")}</summary>
    <div class="scroll values">
      <table>
        <thead><tr><th scope="col">{t("stats.when")}</th>{#each series as s}<th scope="col">{s.name}</th>{/each}</tr></thead>
        <tbody>
          {#each at as start, i}
            <tr><th scope="row">{timeLabel(start, period, $locale, true)}</th>{#each series as s}<td>{format(s.values[i])}</td>{/each}</tr>
          {/each}
        </tbody>
      </table>
    </div>
  </details>
</figure>
