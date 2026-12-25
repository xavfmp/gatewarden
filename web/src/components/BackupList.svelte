<!-- Copies rangées dans les destinations, à télécharger. Lues à la demande : une
     destination peut être lente, ou facturer chaque lecture. -->
<script lang="ts">
  import { ApiError, api, download, type Copies, type Destination } from "../lib/api";
  import { saveFile } from "../lib/backup";
  import { bytes, moment } from "../lib/format";
  import { locale, translator } from "../lib/i18n";
  import { isConfirmError } from "../lib/session.svelte";
  import ConfirmFields from "./ConfirmFields.svelte";

  let t = $derived(translator($locale));
  let copies = $state<Copies[] | null>(null);
  let error = $state(""), password = $state(""), code = $state(""), fetching = $state(""), loading = $state(false);

  /** Demande le contenu des destinations. */
  async function load() {
    loading = true;
    error = "";
    try {
      copies = await api<Copies[]>("GET", "/api/backup/files");
    } catch (e) {
      error = (e as ApiError).code;
    } finally {
      loading = false;
    }
  }

  /** Télécharge une copie, toujours chiffrée. */
  async function get(destination: Destination, name: string) {
    if (fetching) return;
    fetching = destination + name;
    error = "";
    try {
      saveFile(await download("/api/backup/files/download", { destination, name, password, code }));
      code = ""; // il ne sert qu'une fois
    } catch (e) {
      error = (e as ApiError).code;
    } finally {
      fetching = "";
    }
  }
</script>

<h3>{t("auto.copies")}</h3>
{#if !copies}
  <button type="button" class="quiet" onclick={load} disabled={loading}>{t(loading ? "common.loading" : "auto.showCopies")}</button>
{:else}
  <p class="help">{t("auto.copiesHelp")}</p>
  <ConfirmFields id="copies-password" label={t("auto.downloadPassword")} bind:password bind:code {error} />
  {#each copies as c (c.destination)}
    <h4>{t(`auto.${c.destination}`)}</h4>
    {#if c.code}<p class="error">{t(`error.${c.code}`)}</p>
    {:else if !c.files.length}<p class="help">{t("auto.noCopies")}</p>
    {:else}
      <div class="scroll tall">
        <table>
          <thead><tr><th>{t("auto.date")}</th><th class="number">{t("auto.size")}</th><th></th></tr></thead>
          <tbody>
            {#each c.files as f (f.name)}
              <tr><td>{moment(f.at * 1000, $locale)}</td><td class="number">{bytes(f.size, $locale)}</td>
                <td class="buttons"><button type="button" class="quiet" disabled={!!fetching} onclick={() => get(c.destination, f.name)}
                  aria-label={t("auto.downloadOne", { date: moment(f.at * 1000, $locale), name: t(`auto.${c.destination}`) })}>{t(fetching === c.destination + f.name ? "auto.downloading" : "auto.download")}</button></td></tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
  {/each}
{/if}
{#if error && !isConfirmError(error)}<p class="error" role="alert">{t(`error.${error}`)}</p>{/if}
