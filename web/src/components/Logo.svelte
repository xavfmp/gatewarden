<!-- Logo : une porte en arc dont le contour dessine un G ; son trait horizontal est le verrou.
     Le même dessin est dans public/favicon.svg. -->
<script lang="ts">
  let { size = 30 }: { size?: number } = $props();
</script>

<svg class="logo" width={size} height={size} viewBox="0 0 48 48" fill="none" stroke="currentColor" stroke-width="7" aria-hidden="true">
  <path d="M36.6 13.6A14 14 0 0 0 10 20V41.5H38V27" />
  <path class="bolt" d="M41.5 27H22" />
</svg>
