<!--
  Double authentification du compte connecté : l'activer, refaire ses codes de secours, la
  retirer. Sert à « Mon compte », et à l'écran imposé quand elle est exigée de tous.
-->
<script lang="ts">
  import { tick } from "svelte";
  import { ApiError, api } from "../lib/api";
  import { saveFile } from "../lib/backup";
  import { locale, translator } from "../lib/i18n";
  import { onLeave } from "../lib/leave";
  import { isCodeError, session } from "../lib/session.svelte";
  import CodeField from "./CodeField.svelte";
  import ConfirmAction from "./ConfirmAction.svelte";
  import QrCode from "./QrCode.svelte";

  let { email, ondone = () => {} }: { email: string; /** les codes de secours sont notés */ ondone?: () => void } = $props();
  let t = $derived(translator($locale));
  let password = $state(""), code = $state(""), error = $state(""), busy = $state(false);
  let key = $state<{ secret: string; uri: string } | null>(null); // en cours d'activation
  let codes = $state<string[] | null>(null); // montrés une seule fois
  let noted = $state(false), copied = $state(false), hurried = $state(false);
  let asking = $state<"codes" | "disable" | null>(null);

  /** Exécute une étape de l'activation. */
  async function attempt(step: () => Promise<void>) {
    if (busy) return;
    busy = true;
    error = "";
    try {
      await step();
    } catch (e) {
      error = (e as ApiError).code;
      if (error === "enroll_expired" || error === "second_factor_on") key = null;
      if (error === "second_factor_on") ondone(); // activée dans un autre onglet
    } finally {
      busy = false;
    }
  }

  /** Demande une clé. Rien n'est actif avant le premier code. */
  function start(event: SubmitEvent) {
    event.preventDefault();
    attempt(async () => {
      key = await api("POST", "/api/me/second-factor", { password });
      password = "";
    });
  }

  /** Active la double authentification avec le premier code. */
  function enable(event: SubmitEvent) {
    event.preventDefault();
    attempt(async () => {
      const got = await api<{ codes: string[] }>("POST", "/api/me/second-factor/enable", { code });
      show(got.codes);
      session.secondFactor = true;
      key = null;
    });
  }

  /** Montre des codes de secours neufs. */
  function show(list: string[]) {
    codes = list;
    session.recoveryCodes = list.length;
    noted = copied = hurried = false;
    code = "";
  }

  /** Copie les codes ; sans accès au presse-papiers (page en HTTP), ils sont sélectionnés. */
  async function copy() {
    try {
      await navigator.clipboard.writeText(codes!.join("\n"));
      copied = true;
    } catch {
      document.querySelector<HTMLTextAreaElement>("#recovery-codes")?.select();
    }
  }

  /** Télécharge les codes, avec de quoi savoir plus tard à quoi ils servent. */
  function save() {
    const text = `${t("factor.fileTitle", { email, date: new Date().toLocaleDateString($locale) })}\n\n${codes!.join("\n")}\n`;
    saveFile({ blob: new Blob([text], { type: "text/plain" }), name: "gatewarden-codes.txt" });
  }

  /** Referme les codes, une fois notés. */
  function finish(event: SubmitEvent) {
    event.preventDefault();
    if (!noted) {
      hurried = true;
      return;
    }
    codes = null;
    ondone();
  }

  // On ne quitte pas la page sans avoir dit que les codes sont notés.
  $effect(() => onLeave(() => {
    hurried = !!codes && !noted;
    if (hurried) tick().then(() => document.getElementById("noted")?.focus());
    return hurried;
  }));

</script>

<svelte:window onbeforeunload={(e) => codes && !noted && e.preventDefault()} />

{#if codes}
  <form onsubmit={finish} novalidate>
    <label for="recovery-codes">{t("factor.codes")}</label>
    <textarea id="recovery-codes" class="codes" readonly rows="10" spellcheck="false" value={codes.join("\n")} {@attach (node) => node.focus()}></textarea>
    <p class="help">{t("factor.codesHelp")}</p>
    <div class="row handout"><button type="button" class="quiet" onclick={copy}>{t(copied ? "members.copied" : "members.copy")}</button>
      <button type="button" class="quiet" onclick={save}>{t("factor.download")}</button></div>
    <label class="check"><input id="noted" type="checkbox" bind:checked={noted} aria-describedby={hurried && !noted ? "error-noted" : undefined} />{t("factor.noted")}</label>
    {#if hurried && !noted}<p class="error" id="error-noted" role="alert">{t("factor.noteFirst")}</p>{/if}
    <div class="actions"><button type="submit">{t("factor.finish")}</button></div>
  </form>
{:else if key}
  <form onsubmit={enable} novalidate>
    {#if error && !isCodeError(error)}<div class="alert" role="alert">{t(`error.${error}`)}</div>{/if}
    <ol>
      <li>{t("factor.app")}</li>
      <li>{t("factor.scan")}</li>
    </ol>
    <QrCode text={key.uri} label={t("factor.qr")} />
    <p class="help">{t("factor.byHand")} <code class="key">{key.secret.match(/.{1,4}/g)!.join(" ")}</code></p>
    <CodeField id="first-code" bind:value={code} {error} recoverable={false} focused />
    <div class="actions">
      <button type="button" class="quiet" onclick={() => { key = null; code = error = ""; }}>{t("common.cancel")}</button>
      <button type="submit" disabled={busy}>{t("factor.enable")}</button>
    </div>
  </form>
{:else if session.secondFactor}
  <p class="ok">{t("factor.on")}</p>
  <p class={{ error: session.recoveryCodes <= 3 }}>{t("factor.left", { n: String(session.recoveryCodes) })}</p>
  <p class="help">{t("factor.change")}</p>
  <div class="actions">
    <button type="button" class="danger" onclick={() => (asking = "disable")}>{t("factor.disable")}</button>
    <button type="button" class="quiet" onclick={() => (asking = "codes")}>{t("factor.renew")}</button>
  </div>
{:else}
  <form onsubmit={start} novalidate>
    {#if error && error !== "invalid_credentials"}<div class="alert" role="alert">{t(`error.${error}`)}</div>{/if}
    <p>{t("factor.off")}</p>
    <label for="factor-password">{t("backup.password")}</label>
    <input id="factor-password" type="password" autocomplete="current-password" bind:value={password} aria-invalid={error === "invalid_credentials" ? true : undefined} aria-describedby={error === "invalid_credentials" ? "error-factor-password" : undefined} />
    {#if error === "invalid_credentials"}<p class="error" id="error-factor-password">{t("backup.wrongPassword")}</p>{/if}
    <div class="actions"><button type="submit" disabled={busy}>{t("factor.start")}</button></div>
  </form>
{/if}

{#if asking === "disable"}
  <ConfirmAction message={t(session.required ? "factor.disableRequired" : "factor.disableConfirm")} action={t("factor.disable")} onclose={() => (asking = null)}
    run={async (proof) => { await api("POST", "/api/me/second-factor/disable", proof); session.secondFactor = false; }} />
{:else if asking === "codes"}
  <ConfirmAction message={t("factor.renewConfirm")} action={t("factor.renew")} onclose={() => (asking = null)}
    run={async (proof) => show((await api<{ codes: string[] }>("POST", "/api/me/second-factor/codes", proof)).codes)} />
{/if}
