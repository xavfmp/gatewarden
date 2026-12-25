<!-- Demande de confirmation avant une action destructrice ; action est le libellé du bouton
     (« Supprimer » par défaut), children des champs à remplir d'abord. -->
<script lang="ts">
  import type { Snippet } from "svelte";
  import { locale, translator } from "../lib/i18n";

  let { message, action = "", onconfirm, oncancel, children }: { message: string; action?: string; onconfirm: () => void; oncancel: () => void; children?: Snippet } = $props();
  let t = $derived(translator($locale));

  /** Place le clavier sur le premier champ à l'ouverture, à défaut sur Annuler. */
  function focus(node: HTMLElement) {
    node.querySelector<HTMLElement>("input, button")?.focus();
  }
</script>

<svelte:window onkeydown={(e) => e.key === "Escape" && oncancel()} />
<div class="overlay">
  <div class="panel small" role="alertdialog" aria-modal="true" aria-label={message} {@attach focus}>
    <p>{message}</p>
    {#if children}
      <!-- Un formulaire, pour valider avec Entrée. -->
      <form novalidate onsubmit={(e) => { e.preventDefault(); onconfirm(); }}>
        {@render children()}
        {@render buttons("submit")}
      </form>
    {:else}
      {@render buttons("button", onconfirm)}
    {/if}
  </div>
</div>

{#snippet buttons(type: "submit" | "button", onclick?: () => void)}
  <div class="actions">
    <button type="button" class="quiet" onclick={oncancel}>{t("common.cancel")}</button>
    <button {type} class="danger" {onclick}>{action || t("common.confirm")}</button>
  </div>
{/snippet}
