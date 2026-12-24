<!-- État d'un connecteur, en clair et en couleur. -->
<script lang="ts">
  import type { Connector } from "../lib/api";
  import { connectorState } from "../lib/connectors";
  import { locale } from "../lib/i18n";

  let { connector }: { connector: Connector } = $props();
  let state = $derived(connectorState(connector, $locale));
</script>

<span class={state.tone}>{state.text}</span>
