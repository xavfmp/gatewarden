<!-- Classement : un nom, son nombre de requêtes et une barre pour comparer. link donne l'adresse à ouvrir pour un nom. -->
<script lang="ts">
  import type { Count } from "../lib/api";
  import { integer } from "../lib/format";
  import { locale, translator } from "../lib/i18n";

  let { title, rows, link }: { title: string; rows: Count[]; link: (name: string) => string } = $props();
  let t = $derived(translator($locale));
</script>

<section class="top">
  <h3>{title}</h3>
  {#if rows.length}
    <ol>
      {#each rows as r (r.name)}
        <li>
          <a href={link(r.name)} title={r.name}>{r.name}</a><span>{integer(r.requests, $locale)}</span>
          <i style:width="{(100 * r.requests) / rows[0].requests}%"></i>
        </li>
      {/each}
    </ol>
  {:else}
    <p class="help">{t("stats.nothing")}</p>
  {/if}
</section>
