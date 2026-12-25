<!-- QR code, dessiné ici : son contenu est un secret, qu'aucun service ne doit voir.
     Toujours noir sur blanc, marge comprise : en négatif, des applications ne le lisent pas. -->
<script lang="ts">
  import qrcode from "qrcode-generator";

  let { text, label }: { text: string; label: string } = $props();
  const margin = 4; // en modules, imposée par la norme

  let drawing = $derived.by(() => {
    const code = qrcode(0, "M");
    code.addData(text);
    code.make();
    const n = code.getModuleCount();
    let path = "";
    for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) if (code.isDark(y, x)) path += `M${x + margin} ${y + margin}h1v1h-1z`;
    return { size: n + 2 * margin, path };
  });
</script>

<svg class="qr" viewBox="0 0 {drawing.size} {drawing.size}" role="img" aria-label={label} shape-rendering="crispEdges">
  <rect width="100%" height="100%" fill="#fff" /><path d={drawing.path} fill="#000" />
</svg>
