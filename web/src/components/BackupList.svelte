<!-- Copies rangées dans les destinations, à télécharger. Lues à la demande : une
     destination peut être lente, ou facturer chaque lecture. -->
<script lang="ts">
  import { ApiError, api, download, type Copies, type Destination } from "../lib/api";
  import { saveFile } from "../lib/backup";
  import { bytes, moment } from "../lib/format";
  import { locale, translator } from "../lib/i18n";

  let t = $derived(translator($locale));
  let copies = $state<Copies[] | null>(null);
  let error = $state(""), password = $state(""), fetching = $state(""), loading = $state(false);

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
      saveFile(await download("/api/backup/files/download", { destination, name, password }));
    } catch (e) {
      error = (e as ApiError).code;
    } finally {
      fetching = "";
    }
  }
  let refused = $derived(error === "invalid_credentials");
</script>

<h3>{t("auto.copies")}</h3>
{#if !copies}
  <button type="button" class="quiet" onclick={load} disabled={loading}>{t(loading ? "common.loading" : "auto.showCopies")}</button>
{:else}
  <p class="help">{t("auto.copiesHelp")}</p>
  <label for="copies-password">{t("auto.downloadPassword")}</label>
  <input id="copies-password" type="password" autocomplete="current-password" bind:value={password} aria-invalid={refused ? true : undefined} aria-describedby={refused ? "copies-error" : undefined} />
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
{#if error}<p class="error" id="copies-error" role="alert">{t(refused ? "backup.wrongPassword" : `error.${error}`)}</p>{/if}
