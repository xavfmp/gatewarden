<!-- Adresses que CrowdSec ne refuse jamais : la liste, un ajout et un retrait. onchange relit list, tenue par la page. -->
<script lang="ts">
  import { ApiError, api, type AllowedAddress } from "../lib/api";
  import { locale, translator } from "../lib/i18n";
  import ConfirmDialog from "./ConfirmDialog.svelte";

  let { list, onchange }: { list: AllowedAddress[]; onchange: () => void } = $props();
  let t = $derived(translator($locale));
  let address = $state("");
  let note = $state("");
  let busy = $state(false);
  let failure = $state<ApiError | null>(null);
  let removing = $state<AllowedAddress | null>(null);
  let errors = $derived(Object.fromEntries((failure?.fields ?? []).map((f) => [f.field, f.code])));

  /** Exécute un changement, puis fait relire la liste. */
  async function change(method: "POST" | "DELETE", path: string, body?: object): Promise<boolean> {
    busy = true;
    failure = null;
    try {
      await api(method, path, body);
      onchange();
      return true;
    } catch (e) {
      failure = e as ApiError;
      return false;
    } finally {
      busy = false;
    }
  }

  /** Ajoute l'adresse saisie. */
  async function add(event: SubmitEvent) {
    event.preventDefault();
    if (await change("POST", "/api/security/allowed", { address, note })) address = note = "";
  }

  /** Retire l'adresse confirmée. */
  function remove() {
    const { id } = removing!;
    removing = null;
    change("DELETE", `/api/security/allowed/${id}`);
  }
</script>

<section class="panel allowed">
  <h3>{t("allowed.title")}</h3>
  <p class="help">{t("allowed.help")}</p>
  {#if failure && !failure.fields.length}<div class="alert" role="alert"><p>{t(`error.${failure.code}`)}</p>{#if failure.detail}<pre>{failure.detail}</pre>{/if}</div>{/if}
  {#if list.length}
    <table class="list">
      <thead><tr><th>{t("allowed.address")}</th><th>{t("allowed.note")}</th><th><span class="unseen">{t("hosts.actions")}</span></th></tr></thead>
      <tbody>
        {#each list as a (a.id)}
          <tr>
            <td><strong>{a.address}</strong></td>
            <td class="wrap">{a.note}</td>
            <td class="buttons"><button type="button" class="quiet" disabled={busy} aria-label={t("allowed.removeOne", { address: a.address })} onclick={() => (removing = a)}>{t("allowed.remove")}</button></td>
          </tr>
        {/each}
      </tbody>
    </table>
  {/if}
  <form onsubmit={add}>
    <div class="row">
      <div class="grow">
        <label for="allowedAddress">{t("allowed.address")}</label>
        <input id="allowedAddress" bind:value={address} required placeholder="203.0.113.7" autocomplete="off" aria-invalid={errors.address ? true : undefined} aria-describedby={errors.address ? "error-allowedAddress" : undefined} />
      </div>
      <div class="grow">
        <label for="allowedNote">{t("allowed.note")}</label>
        <input id="allowedNote" bind:value={note} maxlength="100" placeholder={t("allowed.notePlaceholder")} autocomplete="off" />
      </div>
      <button type="submit" disabled={busy}>{t("allowed.add")}</button>
    </div>
    {#if errors.address}<p class="error" id="error-allowedAddress">{t(`error.${errors.address}`)}</p>{/if}
  </form>
</section>

{#if removing}
  <ConfirmDialog message={t("allowed.removeConfirm", { address: removing.address })} action={t("allowed.remove")} onconfirm={remove} oncancel={() => (removing = null)} />
{/if}

<style>
  .allowed { margin: 1.5rem 0; }
  table { margin-top: 1rem; }
  /* Une longue adresse IPv6 passe à la ligne plutôt que de sortir du cadre. */
  td:first-child { white-space: normal; overflow-wrap: anywhere; }
  h3 { margin-top: 0; }
  form { margin-top: 1rem; }
  .row { align-items: end; }
</style>
