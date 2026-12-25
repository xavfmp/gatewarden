<!-- Champ d'un secret, que le serveur ne rend jamais : vide, il garde celui qui est
     enregistré (value null) ; « Retirer » l'efface (value vide). -->
<script lang="ts">
  import { locale, translator } from "../lib/i18n";

  let { id, label, kept = "", removable = false, plain = false, error = "", value = $bindable(null) }:
    { id: string; label: string; /** ce qui est enregistré, en clair ; vide : rien */ kept?: string; removable?: boolean; /** lisible pendant la saisie : une adresse */ plain?: boolean; error?: string; value?: string | null } = $props();
  let field: HTMLInputElement;

  /** Retire ou garde le secret ; le bouton disparaît, le clavier passe au champ. */
  function set(next: string | null) {
    value = next;
    field.focus();
  }
  let t = $derived(translator($locale));
</script>

<label for={id}>{label}</label>
<input {id} bind:this={field} type={plain ? "text" : "password"} autocomplete={plain ? "off" : "new-password"} spellcheck="false" value={value ?? ""} oninput={(e) => (value = e.currentTarget.value || null)}
  aria-invalid={error ? true : undefined} aria-describedby={error ? `error-${id}` : undefined} />
{#if error}<p class="error" id="error-{id}">{t(`error.${error}`)}</p>{/if}
{#if kept && value === ""}
  <p class="help">{t("alerts.removed")} <button type="button" class="link" onclick={() => set(null)}>{t("alerts.keep")}</button></p>
{:else if kept && value === null}
  <p class="help">{kept}{#if removable}{" "}<button type="button" class="link" aria-label="{t('alerts.remove')} : {label}" onclick={() => set("")}>{t("alerts.remove")}</button>{/if}</p>
{/if}
