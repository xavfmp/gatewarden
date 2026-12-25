<!-- Demande le mot de passe, et le code, puis exécute une action sensible. Reste ouverte
     tant que le serveur refuse. -->
<script lang="ts">
  import type { ApiError } from "../lib/api";
  import { locale, translator } from "../lib/i18n";
  import { isConfirmError } from "../lib/session.svelte";
  import ConfirmDialog from "./ConfirmDialog.svelte";
  import ConfirmFields from "./ConfirmFields.svelte";

  let { message, action, run, onclose }: { message: string; action: string; run: (proof: { password: string; code: string }) => Promise<unknown>; onclose: () => void } = $props();
  let t = $derived(translator($locale));
  let password = $state(""), code = $state(""), error = $state(""), busy = $state(false);

  /** Exécute l'action, une fois à la fois. */
  async function confirm() {
    if (busy) return;
    busy = true;
    error = "";
    try {
      await run({ password, code });
      onclose();
    } catch (e) {
      error = (e as ApiError).code;
    } finally {
      busy = false;
    }
  }
</script>

<ConfirmDialog {message} {action} onconfirm={confirm} oncancel={onclose}>
  {#if error && !isConfirmError(error)}<div class="alert" role="alert">{t(`error.${error}`)}</div>{/if}
  <ConfirmFields id="confirm" label={t("backup.password")} bind:password bind:code {error} />
</ConfirmDialog>
