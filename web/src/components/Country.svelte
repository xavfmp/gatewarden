<!-- Pays d'une adresse : son code, et son nom au survol ou lu par un lecteur d'écran. Rien s'il est inconnu. -->
<script lang="ts">
  import { countryName } from "../lib/format";
  import { locale } from "../lib/i18n";

  let { code = "" }: { code?: string } = $props();
  let name = $derived(code && countryName(code, $locale));
</script>

{#if code}<abbr class="country" title={name}><span aria-hidden="true">{code}</span><span class="unseen">{name}</span></abbr>{/if}
