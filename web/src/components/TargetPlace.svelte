<!--
  Où se trouve la cible d'un site ou d'un stream : joignable d'ici, ou par un
  connecteur. children sont les champs de la cible, dont l'aide dépend de ce choix.
  Rien de plus ne s'affiche tant qu'aucun connecteur n'existe.
-->
<script lang="ts">
  import type { Snippet } from "svelte";
  import { ApiError, api, type Connector } from "../lib/api";
  import { locale, translator } from "../lib/i18n";

  let { connectors, connectorId = $bindable(), protocol, targetHost, targetPort, error = "", children }:
    { connectors: Connector[]; connectorId: number | null; protocol: "tcp" | "udp"; targetHost: string; targetPort: number | string; error?: string; children: Snippet } = $props();
  let t = $derived(translator($locale));
  // Ce qui a été essayé : un résultat ne vaut plus dès que la saisie change.
  let subject = $derived(JSON.stringify([connectorId, protocol, targetHost, targetPort]));
  let result = $state<{ subject: string; key: string; ok: boolean } | null>(null);
  let trying = $state(false);

  /** Demande au connecteur de joindre la cible saisie. */
  async function attempt() {
    const asked = subject;
    trying = true;
    try {
      const { code } = await api<{ code: string }>("POST", `/api/connectors/${connectorId}/test`, { protocol, targetHost, targetPort: Number(targetPort) });
      result = { subject: asked, key: code ? `error.${code}` : `target.ok.${protocol}`, ok: !code };
    } catch (e) {
      const { code, fields } = e as ApiError;
      result = { subject: asked, key: `error.${fields[0]?.code ?? code}`, ok: false };
    } finally {
      trying = false;
    }
  }
</script>

{#if connectors.length}
  <label for="connectorId">{t("target.place")}</label>
  <select id="connectorId" bind:value={connectorId} aria-invalid={error ? true : undefined} aria-describedby={error ? "error-connectorId" : undefined}>
    <option value={null}>{t("target.direct")}</option>
    {#each connectors as c (c.id)}<option value={c.id}>{t(c.enabled ? "target.through" : "target.throughOff", { name: c.name })}</option>{/each}
  </select>
  {#if error}<p class="error" id="error-connectorId">{t(`error.${error}`)}</p>{/if}
{/if}
{@render children()}
{#if connectorId !== null && connectors.length}
  <p class="help">{t("target.help")}</p>
  <div class="try">
    <button type="button" class="quiet" disabled={trying} onclick={attempt}>{t(trying ? "target.trying" : "target.try")}</button>
    <span role="status">{#if result?.subject === subject}<span class={result.ok ? "ok" : "bad"}>{t(result.key)}</span>{/if}</span>
  </div>
{/if}
