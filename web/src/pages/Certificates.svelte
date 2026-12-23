<!-- Certificats : état et échéance de chaque nom servi en HTTPS. -->
<script lang="ts">
  import { ApiError, api, type Certificate } from "../lib/api";
  import { locale, translator } from "../lib/i18n";

  let t = $derived(translator($locale));
  let certificates = $state<Certificate[] | null>(null);
  let error = $state("");

  api<Certificate[]>("GET", "/api/certificates")
    .then((list) => (certificates = list))
    .catch((e: ApiError) => (error = e.code));
</script>

<h1>{t("nav.certificates")}</h1>
{#if error}
  <div class="alert" role="alert">{t(`error.${error}`)}</div>
{:else if certificates === null}
  <p>{t("common.loading")}</p>
{:else if certificates.length === 0}
  <p class="empty">{t("certificates.empty")}</p>
{:else}
  <div class="scroll">
    <table>
      <thead><tr><th>{t("certificates.domain")}</th><th>{t("certificates.state")}</th><th>{t("certificates.expires")}</th><th>{t("certificates.issuer")}</th></tr></thead>
      <tbody>
        {#each certificates as c (c.domain)}
          <tr>
            <td>{c.domain}</td>
            <td class={c.state === "valid" ? "ok" : c.state === "pending" ? "meta" : "bad"}>{t(`certState.${c.state}`)}{#if c.error}<small>{c.error}</small>{/if}</td>
            <td>{c.notAfter ? new Date(c.notAfter * 1000).toLocaleString($locale) : ""}</td>
            <td>{c.issuer || t(`tls.${c.mode}`)}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
{/if}
