<!-- Mot de passe du compte connecté, et son code s'il a la double authentification :
     redemandés avant une action sensible. -->
<script lang="ts">
  import { locale, translator } from "../lib/i18n";
  import { isConfirmError, session } from "../lib/session.svelte";
  import CodeField from "./CodeField.svelte";

  let { id, label, password = $bindable(""), code = $bindable(""), error = "" }:
    { id: string; label: string; password?: string; code?: string; /** dernier refus du serveur */ error?: string } = $props();
  let t = $derived(translator($locale));
  // Refusé pour une autre raison : le code, lui, a servi et ne vaut plus rien.
  $effect(() => {
    if (error && !isConfirmError(error)) code = "";
  });
  let wrong = $derived(error === "invalid_credentials");
</script>

<label for={id}>{label}</label>
<input {id} type="password" autocomplete="current-password" bind:value={password} aria-invalid={wrong ? true : undefined} aria-describedby={wrong ? `error-${id}` : undefined} />
{#if wrong}<p class="error" id="error-{id}">{t("backup.wrongPassword")}</p>{/if}
{#if session.secondFactor}<CodeField id="{id}-code" bind:value={code} {error} />{/if}
