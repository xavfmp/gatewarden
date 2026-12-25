<!-- Réglages des alertes : moyens d'envoi, ce qui alerte, sites exclus, langue. -->
<script lang="ts">
  import { untrack } from "svelte";
  import { ApiError, api, type AlertSettings, type Host } from "../lib/api";
  import { timeZone } from "../lib/format";
  import { locale, translator } from "../lib/i18n";
  import AlertChannel from "./AlertChannel.svelte";
  import SecretField from "./SecretField.svelte";

  let { settings, hosts, status, onsaved }: { settings: AlertSettings; hosts: Host[]; /** derniers envois, relus régulièrement */ status: AlertSettings["status"]; onsaved: (s: AlertSettings) => void } = $props();
  let t = $derived(translator($locale));
  const kinds = ["connector", "target", "certificate", "errors", "waf", "config", "crowdsec", "disk", "backup"];
  const ports: Record<string, number> = { tls: 465, starttls: 587, none: 25 };

  /** Nom de sujet impossible à deviner. */
  function secretTopic(): string {
    const letters = "abcdefghijkmnpqrstuvwxyz23456789";
    return "gatewarden-" + [...crypto.getRandomValues(new Uint8Array(16))].map((n) => letters[n % letters.length]).join("");
  }

  /** Prépare la saisie : les champs jamais réglés reçoivent une valeur courante. */
  function prepare(s: AlertSettings) {
    return {
      ...s,
      lang: s.lang || $locale,
      email: { ...s.email, port: s.email.port || 465, security: s.email.security || "tls", to: s.email.to.join(", ") },
      ntfy: { ...s.ntfy, server: s.ntfy.server || "https://ntfy.sh", topic: s.ntfy.topic || secretTopic() },
      webhook: { ...s.webhook },
      heartbeat: { ...s.heartbeat },
      off: [...s.off],
      ignoredHosts: [...s.ignoredHosts],
    };
  }
  let form = $state(untrack(() => prepare(settings)));
  // Secrets saisis ; null : ne pas y toucher.
  const untouched = { password: null, token: null, webhookUrl: null, authorization: null, heartbeatUrl: null } as Record<string, string | null>;
  let secrets = $state({ ...untouched });
  let errors = $state<Record<string, string>>({});
  let failure = $state<ApiError | null>(null);
  let saved = $state(false), busy = $state(false);

  // Le serveur ne garde un secret que pour la même destination : ne pas promettre autre chose.
  let passwordKept = $derived(settings.hasPassword && form.email.host.trim() === settings.email.host && Number(form.email.port) === settings.email.port
    && form.email.security === settings.email.security && form.email.username.trim() === settings.email.username);
  let tokenKept = $derived(settings.hasToken && form.ntfy.server.trim().replace(/\/$/, "") === settings.ntfy.server);
  let authorizationKept = $derived.by(() => {
    if (!settings.hasAuthorization || !secrets.webhookUrl) return settings.hasAuthorization;
    try {
      return new URL(secrets.webhookUrl).origin === settings.webhookOrigin;
    } catch {
      return false;
    }
  });
  let proxies = $derived(hosts.filter((h) => h.kind === "proxy" && h.enabled));
  let uncounted = $derived(proxies.filter((h) => h.log === "off").map((h) => h.domains[0]));

  /** Suit le port habituel du chiffrement choisi, sauf port particulier. */
  function secure(security: string) {
    if (Object.values(ports).includes(Number(form.email.port))) form.email.port = ports[security];
    form.email.security = security;
  }

  /** Ajoute ou retire value de list. */
  const toggle = <T,>(list: T[], value: T, on: boolean): T[] => (on ? [...list.filter((x) => x !== value), value] : list.filter((x) => x !== value));

  /** Corps envoyé au serveur. */
  function body(extra: object = {}) {
    return { lang: form.lang, zone: timeZone(), off: form.off, ignoredHosts: form.ignoredHosts, wafThreshold: Number(form.wafThreshold), version: form.version,
      email: { ...form.email, port: Number(form.email.port), to: form.email.to.split(/[,;\s]+/).filter(Boolean) },
      ntfy: form.ntfy, webhook: form.webhook, heartbeat: form.heartbeat, ...secrets, ...extra };
  }

  /** Retient les champs refusés. */
  function explain(e: ApiError) {
    errors = Object.fromEntries(e.fields.map((f) => [f.field, f.code]));
  }

  /** Enregistre. */
  async function save(event: SubmitEvent) {
    event.preventDefault();
    busy = true;
    failure = null;
    errors = {};
    saved = false;
    try {
      const out = await api<AlertSettings>("PUT", "/api/alerts/settings", body());
      onsaved(out);
      form = prepare(out);
      secrets = { ...untouched };
      saved = true;
    } catch (e) {
      failure = e as ApiError;
      explain(failure);
    } finally {
      busy = false;
    }
  }

  /** Essaie un moyen d'envoi avec la saisie, sans rien enregistrer. */
  const tester = (channel: string) => async (): Promise<ApiError | null> => {
    errors = {};
    try {
      await api("POST", "/api/alerts/test", body({ channel }));
      return null;
    } catch (e) {
      explain(e as ApiError);
      return e as ApiError;
    }
  };

  /** Attributs reliant un champ à son message d'erreur. */
  function invalid(field: string) {
    return errors[field] ? { "aria-invalid": true, "aria-describedby": `error-${field}` } : {};
  }
</script>

{#snippet problem(field: string)}
  {#if errors[field]}<p class="error" id="error-{field}">{t(`error.${errors[field]}`)}</p>{/if}
{/snippet}

<form class="alerting" onsubmit={save} novalidate>
  <section class="panel" aria-labelledby="alert-channels">
    <h2 id="alert-channels">{t("alerts.channels")}</h2>
    <AlertChannel name="email" bind:enabled={form.email.enabled} status={status.email} {busy} test={tester("email")}>
      <div class="row">
        <div class="grow"><label for="email.host">{t("alerts.host")}</label><input id="email.host" bind:value={form.email.host} placeholder="smtp.exemple.fr" spellcheck="false" {...invalid("email.host")} /></div>
        <div><label for="email.security">{t("alerts.security")}</label>
          <select id="email.security" value={form.email.security} onchange={(e) => secure(e.currentTarget.value)} {...invalid("email.security")}>
            {#each Object.keys(ports) as s}<option value={s}>{t(`alerts.security.${s}`)}</option>{/each}
          </select></div>
        <div class="port"><label for="email.port">{t("alerts.port")}</label><input id="email.port" type="number" min="1" max="65535" bind:value={form.email.port} {...invalid("email.port")} /></div>
      </div>
      {@render problem("email.host")}{@render problem("email.security")}{@render problem("email.port")}
      <label for="email.username">{t("alerts.username")}</label>
      <input id="email.username" bind:value={form.email.username} autocomplete="off" spellcheck="false" autocapitalize="none" />
      <p class="help">{t("alerts.usernameHelp")}</p>
      {#if form.email.username.trim()}
        <SecretField id="email.password" label={t("alerts.password")} kept={passwordKept ? t("alerts.kept") : ""} error={errors["email.password"]} bind:value={secrets.password} />
      {/if}
      <label for="email.from">{t("alerts.from")}</label>
      <input id="email.from" type="email" bind:value={form.email.from} spellcheck="false" {...invalid("email.from")} />
      {@render problem("email.from")}
      <label for="email.to">{t("alerts.to")}</label>
      <input id="email.to" bind:value={form.email.to} spellcheck="false" autocapitalize="none" {...invalid("email.to")} />
      <p class="help">{t("alerts.toHelp")}</p>
      {@render problem("email.to")}
    </AlertChannel>

    <AlertChannel name="ntfy" bind:enabled={form.ntfy.enabled} status={status.ntfy} {busy} test={tester("ntfy")}>
      <label for="ntfy.server">{t("alerts.server")}</label>
      <input id="ntfy.server" bind:value={form.ntfy.server} spellcheck="false" {...invalid("ntfy.server")} />
      {@render problem("ntfy.server")}
      <label for="ntfy.topic">{t("alerts.topic")}</label>
      <input id="ntfy.topic" bind:value={form.ntfy.topic} spellcheck="false" autocapitalize="none" {...invalid("ntfy.topic")} />
      {@render problem("ntfy.topic")}
      <SecretField id="ntfy.token" label={t("alerts.token")} kept={tokenKept ? t("alerts.kept") : ""} removable error={errors["ntfy.token"]} bind:value={secrets.token} />
    </AlertChannel>

    <AlertChannel name="webhook" bind:enabled={form.webhook.enabled} status={status.webhook} {busy} test={tester("webhook")}>
      <SecretField id="webhook.url" plain label={t("alerts.url")} kept={settings.webhookOrigin ? t("alerts.urlKept", { host: settings.webhookOrigin }) : ""} removable error={errors["webhook.url"]} bind:value={secrets.webhookUrl} />
      <SecretField id="webhook.authorization" label={t("alerts.authorization")} kept={authorizationKept ? t("alerts.kept") : ""} removable error={errors["webhook.authorization"]} bind:value={secrets.authorization} />
    </AlertChannel>

    <AlertChannel name="heartbeat" bind:enabled={form.heartbeat.enabled} status={status.heartbeat} {busy} test={tester("heartbeat")}>
      <SecretField id="heartbeat.url" plain label={t("alerts.url")} kept={settings.heartbeatOrigin ? t("alerts.urlKept", { host: settings.heartbeatOrigin }) : ""} removable error={errors["heartbeat.url"]} bind:value={secrets.heartbeatUrl} />
    </AlertChannel>
  </section>

  <section class="panel" aria-labelledby="alert-what">
    <h2 id="alert-what">{t("alerts.what")}</h2>
    {#each kinds as kind}
      <label class="check kind"><input type="checkbox" checked={!form.off.includes(kind)} onchange={(e) => (form.off = toggle(form.off, kind, !e.currentTarget.checked))} />
        <span>{t(`alerts.kind.${kind}`)}<small>{t(`alerts.when.${kind}`)}</small></span></label>
    {/each}
    {#if uncounted.length}<p class="help">{t("alerts.uncounted", { sites: uncounted.join(", ") })}</p>{/if}
    <label for="wafThreshold">{t("alerts.threshold")}</label>
    <input id="wafThreshold" class="short" type="number" min="1" max="100000" bind:value={form.wafThreshold} {...invalid("wafThreshold")} />
    {@render problem("wafThreshold")}

    <h3 id="alert-hosts">{t("alerts.hosts")}</h3>
    <p class="help">{t("alerts.hostsHelp")}</p>
    <div class="picks" role="group" aria-labelledby="alert-hosts">
      {#each proxies as h (h.id)}
        <label class="check"><input type="checkbox" checked={form.ignoredHosts.includes(h.id)} onchange={(e) => (form.ignoredHosts = toggle(form.ignoredHosts, h.id, e.currentTarget.checked))} />{h.domains[0]}</label>
      {:else}<p class="help">{t("alerts.noHosts")}</p>{/each}
    </div>

    <label for="alert-lang">{t("alerts.lang")}</label>
    <select id="alert-lang" class="short" bind:value={form.lang}><option value="fr">Français</option><option value="en">English</option></select>
    <p class="help">{t("alerts.zone", { zone: timeZone() })}</p>
  </section>
  <div class="bar">
    <div role="status">{#if failure}<span class="error">{t(`error.${failure.code}`)}</span>{:else if saved}<span class="ok">{t("alerts.saved")}</span>{/if}</div>
    <button type="submit" disabled={busy}>{t("common.save")}</button>
  </div>
</form>
