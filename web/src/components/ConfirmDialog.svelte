<!-- Demande de confirmation avant une action destructrice ; action est le libellé du bouton (« Supprimer » par défaut). -->
<script lang="ts">
  import { locale, translator } from "../lib/i18n";

  let { message, action = "", onconfirm, oncancel }: { message: string; action?: string; onconfirm: () => void; oncancel: () => void } = $props();
  let t = $derived(translator($locale));

  /** Place le focus sur Annuler à l'ouverture. */
  function focus(node: HTMLElement) {
    node.focus();
  }
</script>

<svelte:window onkeydown={(e) => e.key === "Escape" && oncancel()} />
<div class="overlay">
  <div class="panel small" role="alertdialog" aria-modal="true" aria-label={message}>
    <p>{message}</p>
    <div class="actions">
      <button type="button" class="quiet" {@attach focus} onclick={oncancel}>{t("common.cancel")}</button>
      <button type="button" class="danger" onclick={onconfirm}>{action || t("common.confirm")}</button>
    </div>
  </div>
</div>
