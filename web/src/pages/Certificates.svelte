<!-- Certificats : état de chaque nom servi en HTTPS, et certificats importés. -->
<script lang="ts">
  import CertificateForm from "../components/CertificateForm.svelte";
  import ConfirmDialog from "../components/ConfirmDialog.svelte";
  import { ApiError, api, type Certificate, type CustomCertificate } from "../lib/api";
  import { locale, translator } from "../lib/i18n";

  let t = $derived(translator($locale));
  let certificates = $state<Certificate[] | null>(null);
  let imported = $state<CustomCertificate[]>([]);
  let editing = $state<CustomCertificate | null | undefined>(undefined); // undefined : fiche fermée
  let deleting = $state<CustomCertificate | null>(null);
  let error = $state<ApiError | null>(null);

  /** Relit les deux listes. */
  async function load() {
    try {
      [certificates, imported] = await Promise.all([
        api<Certificate[]>("GET", "/api/certificates"),
        api<CustomCertificate[]>("GET", "/api/certificates/custom"),
      ]);
    } catch (e) {
      error = e as ApiError;
    }
  }
  load();

  /** Ferme la fiche et relit les listes. */
  function close() {
    editing = undefined;
    error = null;
    load();
  }

  /** Supprime le certificat confirmé. */
  async function remove() {
    const target = deleting!;
    deleting = null;
    error = null;
    try {
      await api("DELETE", `/api/certificates/custom/${target.id}`);
    } catch (e) {
      error = e as ApiError;
    }
    await load();
  }

  /** Classe de couleur d'un état. */
  const tone = (state: Certificate["state"]) => (state === "valid" ? "ok" : state === "pending" ? "meta" : "bad");
</script>

{#if editing !== undefined}
  <CertificateForm certificate={editing} onsaved={close} oncancel={close} />
{:else}
  <h1>{t("nav.certificates")}</h1>
  {#if error}
    <div class="alert" role="alert">{t(`error.${error.code}`)}</div>
  {/if}
  {#if certificates === null}
    {#if !error}<p>{t("common.loading")}</p>{/if}
  {:else}
    {#if certificates.length === 0}
      <p class="empty">{t("certificates.empty")}</p>
    {:else}
      <div class="scroll box">
        <table class="list">
          <thead><tr><th>{t("certificates.domain")}</th><th>{t("certificates.state")}</th><th>{t("certificates.expires")}</th><th>{t("certificates.issuer")}</th></tr></thead>
          <tbody>
            {#each certificates as c (c.domain)}
              <tr>
                <td>{c.domain}</td>
                <td class={tone(c.state)}>{t(`certState.${c.state}`)}{#if c.error}<small>{c.error}</small>{/if}</td>
                <td>{c.notAfter ? new Date(c.notAfter * 1000).toLocaleString($locale) : ""}</td>
                <td>{c.issuer || t(`tls.${c.mode}`)}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}

    <div class="heading add">
      <h2>{t("import.title")}</h2>
      <button type="button" onclick={() => (editing = null)}>{t("import.new")}</button>
    </div>
    <p class="help">{t("import.help")}</p>
    {#if imported.length > 0}
      <div class="scroll box add">
        <table class="list">
          <thead><tr><th>{t("import.name")}</th><th>{t("hosts.domains")}</th><th>{t("certificates.state")}</th><th>{t("certificates.expires")}</th><th>{t("import.use")}</th><th><span class="unseen">{t("hosts.actions")}</span></th></tr></thead>
          <tbody>
            {#each imported as c (c.id)}
              <tr>
                <td><strong>{c.name}</strong></td>
                <td class="target wrap">{c.names.join(", ")}</td>
                <td class={tone(c.state)}>{t(`certState.${c.state}`)}</td>
                <td>{new Date(c.notAfter * 1000).toLocaleDateString($locale)}</td>
                <td class="wrap">{c.hosts.join(", ") || t("import.unused")}</td>
                <td class="buttons">
                  <button type="button" class="quiet" onclick={() => (editing = c)}>{t("import.replace")}</button>
                  <button type="button" class="quiet" onclick={() => (deleting = c)}>{t("hosts.delete")}</button>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
  {/if}
{/if}

{#if deleting}
  <ConfirmDialog message={t("import.deleteConfirm", { name: deleting.name })} onconfirm={remove} oncancel={() => (deleting = null)} />
{/if}
