<!-- Petite courbe d'une tendance. Décorative : le nombre voisin dit l'essentiel. -->
<script lang="ts">
  let { values, color = "chart-green", width = 100, height = 28 }: { values: number[]; color?: string; width?: number; height?: number } = $props();

  let points = $derived.by(() => {
    const max = Math.max(0, ...values) || 1, step = (width - 8) / Math.max(1, values.length - 1);
    return values.map((v, i) => [4 + i * step, height - 4 - (v / max) * (height - 8)].map((n) => Number(n.toFixed(1))));
  });
  let last = $derived(points.at(-1));
</script>

<svg class="spark" {width} viewBox="0 0 {width} {height}" aria-hidden="true">
  <polyline points={points.map((p) => p.join()).join(" ")} style:stroke="var(--{color})" />
  {#if last}<circle cx={last[0]} cy={last[1]} r="3" style:fill="var(--{color})" />{/if}
</svg>
