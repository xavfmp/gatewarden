<!-- Journal : qui a changé quoi, et quand. -->
<script lang="ts">
  import { ApiError, api, type AuditEntry } from "../lib/api";
  import { locale, translator } from "../lib/i18n";

  let t = $derived(translator($locale));
  let entries = $state<AuditEntry[] | null>(null);
  let error = $state("");

  api<AuditEntry[]>("GET", "/api/audit?limit=200")
    .then((e) => (entries = e))
    .catch((e: ApiError) => (error = e.code));
</script>

<h1>{t("nav.audit")}</h1>
{#if error}
  <div class="alert" role="alert">{t(`error.${error}`)}</div>
{:else if entries === null}
  <p>{t("common.loading")}</p>
{:else if entries.length === 0}
  <p class="empty">{t("audit.empty")}</p>
{:else}
  <div class="scroll box">
    <table class="list">
      <thead><tr><th>{t("audit.when")}</th><th>{t("audit.who")}</th><th>{t("audit.action")}</th><th>{t("audit.object")}</th></tr></thead>
      <tbody>
        {#each entries as e}
          <tr><td>{new Date(e.at * 1000).toLocaleString($locale)}</td><td>{e.user}</td><td>{t(`action.${e.action}`)}</td><td>{e.object}{#if e.detail && e.detail !== e.object}<small>{e.detail}</small>{/if}</td></tr>
        {/each}
      </tbody>
    </table>
  </div>
{/if}
