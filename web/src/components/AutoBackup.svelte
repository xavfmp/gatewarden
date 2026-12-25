<!-- Sauvegardes automatiques : où elles en sont, leurs réglages, et les copies rangées. -->
<script lang="ts">
  import { ApiError, api, type AutoBackup, type Destination } from "../lib/api";
  import { bytes, moment, timeZone } from "../lib/format";
  import { locale, translator } from "../lib/i18n";
  import BackupList from "./BackupList.svelte";
  import ConfirmDialog from "./ConfirmDialog.svelte";
  import SecretField from "./SecretField.svelte";

  let t = $derived(translator($locale));
  const names: Destination[] = ["folder", "sftp", "s3", "webdav"];
  type Form = Pick<AutoBackup, "hour" | "keep" | "folder" | "sftp" | "s3" | "webdav" | "version">;

  let settings = $state<AutoBackup | null>(null);
  let form = $state<Form | null>(null);
  // Secrets saisis ; null : ne pas y toucher.
  const untouched = { passphrase: null, s3Secret: null, webdavPassword: null } as Record<string, string | null>;
  let secrets = $state({ ...untouched });
  let again = $state(""), password = $state("");
  let errors = $state<Record<string, string>>({});
  let failure = $state(""), saved = $state(false), busy = $state(false);
  let results = $state<Partial<Record<Destination, ApiError | "sending" | "ok" | "keep">>>({});
  let runError = $state(""), proof = $state(""), proved = $state<"" | "yes" | "no" | string>("");
  let showing = $state(false); // réglages dépliés
  let renewing = $state(false), renewed = $state(false);

  /** Prépare la saisie. */
  function prepare(s: AutoBackup) {
    form = { hour: s.hour, version: s.version, keep: { ...s.keep }, folder: { ...s.folder }, sftp: { ...s.sftp, port: s.sftp.port || 22 }, s3: { ...s.s3 }, webdav: { ...s.webdav } };
  }

  /** Lit l'état ; la saisie en cours n'est pas touchée. */
  async function load() {
    try {
      settings = await api<AutoBackup>("GET", "/api/backup/auto");
      if (!form) {
        prepare(settings);
        showing = !Object.keys(settings.states).length; // ensuite, à la main seulement
      }
      failure = "";
    } catch (e) {
      if (!settings) failure = (e as ApiError).code;
    }
  }
  $effect(() => {
    load();
  });
  // Pendant une sauvegarde, l'état est relu jusqu'à sa fin ; moins souvent tant qu'une copie
  // est attendue.
  let pace = $derived(settings?.running ? 2000 : settings && Object.values(settings.states).some((s) => s.due) ? 15000 : 0);
  $effect(() => {
    if (!pace) return;
    const timer = setInterval(load, pace);
    return () => clearInterval(timer);
  });

  let enabled = $derived(names.filter((n) => settings?.states[n]));
  // Ce qui aura lieu avant la prochaine nuit : un nouvel essai, ou une première copie.
  let waiting = $derived.by(() => {
    const due = Object.values(settings?.states ?? {}).filter((s) => s.due);
    return due.some((s) => s.code) ? "retrying" : due.length ? "soon" : "";
  });
  // Le serveur ne garde un secret que pour la même destination : ne pas promettre autre chose.
  const originOf = (address: string) => (URL.canParse(address) ? new URL(address).origin : "");
  let secretKept = $derived(!!settings?.hasS3Secret && form!.s3.accessKey.trim() === settings.s3.accessKey && originOf(form!.s3.endpoint.trim()) === originOf(settings.s3.endpoint));
  let passwordKept = $derived(!!settings?.hasWebdavPassword && form!.webdav.username.trim() === settings.webdav.username && originOf(form!.webdav.url.trim()) === originOf(settings.webdav.url));
  let copies = $derived(form ? Math.max(1, Number(form.keep.days) + Number(form.keep.weeks) + Number(form.keep.months)) : 0);

  /** Corps envoyé au serveur. */
  function body(extra: object = {}) {
    const f = form!;
    return { ...f, zone: timeZone(), sftp: { ...f.sftp, port: Number(f.sftp.port) },
      keep: { all: f.keep.all, days: Number(f.keep.days), weeks: Number(f.keep.weeks), months: Number(f.keep.months) }, ...secrets, ...extra };
  }
  const explain = (e: ApiError) => (errors = Object.fromEntries(e.fields.map((f) => [f.field, f.code])));

  /** Enregistre. */
  async function save(event: SubmitEvent) {
    event.preventDefault();
    if (busy) return;
    failure = "";
    errors = {};
    saved = false;
    // Un champ vidé vaudrait zéro, et ferait effacer des copies.
    if ([form!.keep.days, form!.keep.weeks, form!.keep.months].some((n) => n === null || (n as unknown) === "")) {
      errors = { keep: "invalid_keep" };
      return;
    }
    if (secrets.passphrase && secrets.passphrase !== again) {
      errors = { again: "passphrase_mismatch" };
      return;
    }
    busy = true;
    try {
      settings = await api<AutoBackup>("PUT", "/api/backup/auto", body({ password }));
      prepare(settings);
      secrets = { ...untouched };
      again = password = "";
      saved = true;
    } catch (e) {
      const err = e as ApiError;
      explain(err);
      if (err.code === "invalid_credentials") errors = { account: "wrong" };
      failure = err.code;
    } finally {
      busy = false;
    }
  }

  /** Essaie une destination avec la saisie, sans rien enregistrer. */
  async function test(name: Destination) {
    errors = {};
    results[name] = "sending";
    try {
      const { warning } = await api<{ warning: string }>("POST", "/api/backup/auto/test", body({ destination: name }));
      results[name] = warning ? "keep" : "ok";
    } catch (e) {
      explain(e as ApiError);
      results[name] = e as ApiError;
    }
  }

  /** Accepte la clé que le serveur SSH vient de présenter, puis recommence l'essai. */
  function accept(key: string) {
    form!.sftp.hostKey = key;
    test("sftp");
  }

  /** Une clé acceptée ne vaut que pour ce serveur. */
  function moved() {
    const s = settings!.sftp;
    form!.sftp.hostKey = form!.sftp.host.trim() === s.host && Number(form!.sftp.port) === s.port ? s.hostKey : "";
    delete results.sftp;
  }

  /** Crée la clé de Gatewarden, ou la remplace. */
  async function createKey(renew: boolean) {
    renewing = renewed = false;
    errors = {};
    failure = "";
    try {
      settings!.publicKey = (await api<{ publicKey: string }>("POST", "/api/backup/auto/key", { renew, password })).publicKey;
      renewed = renew;
    } catch (e) {
      failure = (e as ApiError).code;
      if (failure === "invalid_credentials") errors = { account: "wrong" };
    }
  }

  /** Lance une sauvegarde, avec les réglages enregistrés. */
  async function run() {
    runError = "";
    try {
      await api("POST", "/api/backup/auto/run", {});
      settings!.running = true;
    } catch (e) {
      runError = (e as ApiError).code;
    }
  }

  /** Dit si la phrase notée ailleurs est la bonne. */
  async function check() {
    proved = "";
    try {
      await api("POST", "/api/backup/auto/check", { passphrase: proof });
      proof = "";
      proved = "yes";
    } catch (e) {
      const { code } = e as ApiError;
      proved = code === "backup_passphrase" ? "no" : code;
    }
  }

  /** Attributs reliant un champ à son message d'erreur. */
  const invalid = (field: string) => (errors[field] ? { "aria-invalid": true, "aria-describedby": `error-${field}` } : {});
</script>

{#snippet problem(field: string)}
  {#if errors[field]}<p class="error" id="error-{field}">{t(errors[field] === "wrong" ? "backup.wrongPassword" : `error.${errors[field]}`)}</p>{/if}
{/snippet}

{#snippet trial(name: Destination)}
  {const result = $derived(results[name])}
  <div class="try">
    <button type="button" class="quiet" disabled={busy || result === "sending"} onclick={() => test(name)}>{t("auto.test")}</button>
    <div role="status">
      {#if result === "sending"}<span class="help">{t("auto.testing")}</span>
      {:else if result === "ok"}<span class="ok">{t("auto.tested")}</span>
      {:else if result === "keep"}<span class="help">{t("auto.testedKeep")}</span>
      {:else if result && !result.host}<span class="error">{t(`error.${result.code}`)}{#if result.detail}{" "}({result.detail}){/if}</span>{/if}
    </div>
  </div>
{/snippet}

<section class="panel wide auto" aria-labelledby="auto-title">
  <h2 id="auto-title">{t("auto.title")}</h2>
  <p>{t("auto.intro")}</p>
  {#if failure && !form}<div class="alert" role="alert">{t(`error.${failure}`)}</div>{/if}
  {#if settings && form}
    {#if enabled.length}
      <div class="scroll">
        <table>
          <thead><tr><th>{t("auto.destination")}</th><th>{t("auto.last")}</th><th>{t("auto.state")}</th></tr></thead>
          <tbody>
            {#each enabled as name (name)}
              {const s = $derived(settings.states[name]!)}
              <tr>
                <td>{t(`auto.${name}`)}</td>
                <td>{s.okAt ? moment(s.okAt * 1000, $locale) : t("auto.never")}{#if s.okAt}<small>{bytes(s.okSize, $locale)}</small>{/if}</td>
                <td class="wrap">{#if s.code}<span class="bad">{t("auto.failed", { date: moment(s.triedAt * 1000, $locale), reason: t(`error.${s.code}`) })}</span>
                  {:else if s.triedAt}<span class="ok">{t("auto.ok")}</span>{#if s.warning}<small>{t("auto.keepWarning")}</small>{/if}
                  {:else}{t("auto.waiting")}{/if}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
      <div class="try">
        <button type="button" disabled={settings.running} onclick={run}>{t(settings.running ? "auto.running" : "auto.run")}</button>
        <span class="help" role="status">{settings.running ? "" : waiting ? t(`auto.${waiting}`) : t("auto.next", { date: moment(settings.next * 1000, $locale) })}</span>
      </div>
      {#if runError}<p class="error" role="alert">{t(`error.${runError}`)}</p>{/if}
      <BackupList />
    {:else}<p class="help">{t("auto.none")}</p>{/if}

    <details bind:open={showing}>
      <summary>{t("auto.settings")}</summary>
      <form onsubmit={save} novalidate>
        <h3>{t("auto.where")}</h3>
        {#each names as name (name)}
          <fieldset class="channel">
            <legend class="unseen">{t(`auto.${name}`)}</legend>
            <label class="check"><input type="checkbox" bind:checked={form[name].enabled} />{t(`auto.${name}`)}</label>
            {#if form[name].enabled}
              <p class="help">{t(`auto.${name}Help`)}</p>
              {#if name === "sftp"}
                <div class="row">
                  <div class="grow"><label for="sftp.host">{t("auto.host")}</label><input id="sftp.host" bind:value={form.sftp.host} oninput={moved} spellcheck="false" autocapitalize="none" {...invalid("sftp.host")} /></div>
                  <div class="port"><label for="sftp.port">{t("auto.port")}</label><input id="sftp.port" type="number" min="1" max="65535" bind:value={form.sftp.port} oninput={moved} {...invalid("sftp.port")} /></div>
                </div>
                {@render problem("sftp.host")}{@render problem("sftp.port")}
                <label for="sftp.user">{t("auto.user")}</label>
                <input id="sftp.user" bind:value={form.sftp.user} autocomplete="off" spellcheck="false" autocapitalize="none" {...invalid("sftp.user")} />
                {@render problem("sftp.user")}
                <label for="sftp.dir">{t("auto.dir")}</label>
                <input id="sftp.dir" bind:value={form.sftp.dir} spellcheck="false" autocapitalize="none" {...invalid("sftp.dir")} />
                {@render problem("sftp.dir")}
                {#if settings.publicKey}
                  <label for="sftp.publicKey">{t("auto.publicKey")}</label>
                  <textarea id="sftp.publicKey" readonly rows="2" spellcheck="false" value={settings.publicKey} onfocus={(e) => e.currentTarget.select()}></textarea>
                  <p class="help">{#if renewed}{t("auto.renewed")}{:else}<button type="button" class="link" onclick={() => (renewing = true)}>{t("auto.renewKey")}</button>{/if}</p>
                {:else}
                  <p><button type="button" class="quiet" onclick={() => createKey(false)}>{t("auto.createKey")}</button></p>
                  {@render problem("sftp.key")}
                {/if}
                {#if form.sftp.hostKey && form.sftp.hostKey === settings.sftp.hostKey}<p class="help mono">{t("auto.accepted", { fingerprint: settings.fingerprint })}</p>{/if}
                {@render problem("sftp.hostKey")}
              {:else if name === "s3"}
                <label for="s3.endpoint">{t("auto.endpoint")}</label>
                <input id="s3.endpoint" bind:value={form.s3.endpoint} placeholder="https://s3.gra.io.cloud.ovh.net" spellcheck="false" autocapitalize="none" {...invalid("s3.endpoint")} />
                {@render problem("s3.endpoint")}
                <div class="row">
                  <div class="grow"><label for="s3.bucket">{t("auto.bucket")}</label><input id="s3.bucket" bind:value={form.s3.bucket} spellcheck="false" autocapitalize="none" {...invalid("s3.bucket")} /></div>
                  <div class="grow"><label for="s3.region">{t("auto.region")}</label><input id="s3.region" bind:value={form.s3.region} placeholder="gra" spellcheck="false" autocapitalize="none" {...invalid("s3.region")} /></div>
                </div>
                {@render problem("s3.bucket")}{@render problem("s3.region")}
                <label for="s3.prefix">{t("auto.prefix")}</label>
                <input id="s3.prefix" bind:value={form.s3.prefix} spellcheck="false" autocapitalize="none" {...invalid("s3.prefix")} />
                {@render problem("s3.prefix")}
                <label for="s3.accessKey">{t("auto.accessKey")}</label>
                <input id="s3.accessKey" bind:value={form.s3.accessKey} autocomplete="off" spellcheck="false" autocapitalize="none" {...invalid("s3.accessKey")} />
                {@render problem("s3.accessKey")}
                <SecretField id="s3.secret" label={t("auto.s3Secret")} kept={secretKept ? t("alerts.kept") : ""} error={errors["s3.secret"]} bind:value={secrets.s3Secret} />
              {:else if name === "webdav"}
                <label for="webdav.url">{t("auto.url")}</label>
                <input id="webdav.url" bind:value={form.webdav.url} placeholder="https://cloud.exemple.fr/remote.php/dav/files/moi/gatewarden" spellcheck="false" autocapitalize="none" {...invalid("webdav.url")} />
                {@render problem("webdav.url")}
                <label for="webdav.username">{t("auto.username")}</label>
                <input id="webdav.username" bind:value={form.webdav.username} autocomplete="off" spellcheck="false" autocapitalize="none" {...invalid("webdav.username")} />
                {@render problem("webdav.username")}
                <SecretField id="webdav.password" label={t("auto.password")} kept={passwordKept ? t("alerts.kept") : ""} error={errors["webdav.password"]} bind:value={secrets.webdavPassword} />
              {/if}
              {@render trial(name)}
              {#if name === "sftp"}
                {const seen = $derived(results.sftp instanceof ApiError ? results.sftp.host : null)}
                {#if seen}
                  <div class="alert notice" role="alert">
                    {#if form.sftp.hostKey}<p><strong>{t("auto.changedHost")}</strong></p>{/if}
                    <p class="mono">{t("auto.unknownHost", { fingerprint: seen.fingerprint })}</p>
                    <button type="button" class="quiet" onclick={() => accept(seen.key)}>{t("auto.accept")}</button>
                  </div>
                {/if}
              {/if}
            {/if}
          </fieldset>
        {/each}

        <h3>{t("auto.when")}</h3>
        <div class="row">
          <div class="port"><label for="hour">{t("auto.hour")}</label>
            <select id="hour" bind:value={form.hour} {...invalid("hour")}>{#each { length: 24 } as _, h}<option value={h}>{String(h).padStart(2, "0")}:00</option>{/each}</select></div>
          {#if !form.keep.all}
            {#each ["days", "weeks", "months"] as const as k}
              <div class="port"><label for="keep-{k}">{t(`auto.${k}`)}</label><input id="keep-{k}" type="number" min="0" bind:value={form.keep[k]} {...invalid("keep")} /></div>
            {/each}
          {/if}
        </div>
        {@render problem("keep")}
        <p class="help">{t("auto.zone", { zone: timeZone() })}</p>
        {#if !form.keep.all}<p class="help">{t("auto.keepHelp", { n: copies })}</p>{/if}
        <label class="check"><input type="checkbox" bind:checked={form.keep.all} />{t("auto.keepAll")}</label>

        <h3>{t("auto.lock")}</h3>
        <SecretField id="passphrase" label={t("auto.phrase")} kept={settings.hasPassphrase ? t("alerts.kept") : ""} error={errors.passphrase} bind:value={secrets.passphrase} />
        <p class="help">{t("auto.phraseHelp")}</p>
        {#if secrets.passphrase}
          <label for="passphrase-again">{t("auto.phraseAgain")}</label>
          <input id="passphrase-again" type="password" autocomplete="new-password" bind:value={again} {...invalid("again")} />
          {@render problem("again")}
          {#if settings.hasPassphrase}<p class="help">{t("auto.phraseChange")}</p>{/if}
        {:else if settings.hasPassphrase}
          <label for="proof">{t("auto.checkLabel")}</label>
          <div class="row">
            <input id="proof" class="grow" type="password" autocomplete="off" bind:value={proof} oninput={() => (proved = "")} />
            <button type="button" class="quiet" disabled={!proof} onclick={check}>{t("auto.check")}</button>
          </div>
          <div role="status">{#if proved === "yes"}<span class="ok">{t("auto.checked")}</span>{:else if proved === "no"}<span class="error">{t("auto.checkFailed")}</span>{:else if proved}<span class="error">{t(`error.${proved}`)}</span>{/if}</div>
        {/if}

        <label for="auto-account">{t("auto.account")}</label>
        <input id="auto-account" type="password" autocomplete="current-password" bind:value={password} {...invalid("account")} />
        {@render problem("account")}
        <div class="actions">
          <button type="submit" disabled={busy}>{t("common.save")}</button>
          <span role="status">{#if failure && !errors.account}<span class="error">{t(`error.${failure}`)}</span>{:else if saved}<span class="ok">{t("alerts.saved")}</span>{/if}</span>
        </div>
      </form>
    </details>
  {/if}
</section>

{#if renewing}<ConfirmDialog message={t("auto.renewConfirm")} action={t("auto.renewKey")} onconfirm={() => createKey(true)} oncancel={() => (renewing = false)} />{/if}
