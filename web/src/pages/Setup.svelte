<!-- Installation neuve : création du premier compte, ou restauration d'une sauvegarde,
     avec le jeton affiché dans les journaux. -->
<script lang="ts">
  import Logo from "../components/Logo.svelte";
  import RestoreForm from "../components/RestoreForm.svelte";
  import { ApiError, api } from "../lib/api";
  import { locale, translator } from "../lib/i18n";

  let { ondone }: { ondone: () => void } = $props();
  let t = $derived(translator($locale));
  let token = $state(""), email = $state(""), password = $state(""), error = $state("");
  let restoring = $state(false);

  /** Crée le compte puis passe à la connexion. */
  async function submit(event: SubmitEvent) {
    event.preventDefault();
    error = "";
    try {
      await api("POST", "/api/setup", { token: token.trim(), email, password });
      ondone();
    } catch (e) {
      error = (e as ApiError).code;
    }
  }
</script>

{#if restoring}
<div class="panel gate">
  <p class="brand"><Logo />{t("app.name")}</p>
  <h1>{t("setup.restore")}</h1>
  <RestoreForm setup {ondone} oncancel={() => (restoring = false)} />
</div>
{:else}
<form class="panel gate" onsubmit={submit}>
  <p class="brand"><Logo />{t("app.name")}</p>
  <h1>{t("setup.title")}</h1>
  {#if error}<div class="alert" role="alert">{t(`error.${error}`)}</div>{/if}
  <label for="token">{t("field.token")}</label>
  <input id="token" bind:value={token} autocomplete="off" required />
  <p class="help">{t("setup.tokenHelp")}</p>
  <label for="email">{t("field.email")}</label>
  <input id="email" type="email" bind:value={email} autocomplete="username" required />
  <label for="password">{t("field.password")}</label>
  <input id="password" type="password" bind:value={password} autocomplete="new-password" required />
  <p class="help">{t("field.passwordHelp")}</p>
  <div class="actions"><button type="submit">{t("setup.submit")}</button></div>
  <p class="add"><button type="button" class="quiet" onclick={() => (restoring = true)}>{t("setup.restore")}</button></p>
</form>
{/if}
