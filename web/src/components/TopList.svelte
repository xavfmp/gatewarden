<!-- Classement : un nom, son nombre de requêtes et une barre pour comparer. link donne l'adresse à ouvrir pour un nom, label ce qu'il faut écrire à sa place. -->
<script lang="ts">
  import type { Count } from "../lib/api";
  import Country from "./Country.svelte";
  import { integer } from "../lib/format";
  import { locale, translator } from "../lib/i18n";

  let { title, rows, link, label = (name) => name }: { title: string; rows: Count[]; link: (name: string) => string; label?: (name: string) => string } = $props();
  let t = $derived(translator($locale));
</script>

<section class="top">
  <h3>{title}</h3>
  {#if rows.length}
    <ol>
      {#each rows as r (r.name)}
        <li>
          <a href={link(r.name)} title={label(r.name)}>{label(r.name)}</a><Country code={r.country} /><span class="count">{integer(r.requests, $locale)}</span>
          <i style:width="{(100 * r.requests) / rows[0].requests}%"></i>
        </li>
      {/each}
    </ol>
  {:else}
    <p class="help">{t("stats.nothing")}</p>
  {/if}
</section>
