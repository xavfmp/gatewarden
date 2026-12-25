<!-- Vue d'ensemble : trafic de la période, sites les plus demandés, ce qui demande une action, état des services. -->
<script lang="ts">
  import Spark from "../components/Spark.svelte";
  import Traffic from "../components/Traffic.svelte";
  import { ApiError, api, type AlertList, type AutoBackup, type Certificate, type Connector, type Host, type LogSettings, type SecurityStatus, type Stats } from "../lib/api";
  import { certificateOf } from "../lib/certificates";
  import type { Period } from "../lib/chart";
  import { connectorState, loadConnectors } from "../lib/connectors";
  import { integer, timeZone } from "../lib/format";
  import { locale, translator } from "../lib/i18n";
  import { allSites, logWarnings, requestsLink } from "../lib/requests";
  import { warnings } from "../lib/security";
  import { session } from "../lib/session.svelte";
  import { local } from "../lib/backup";
  import { failing } from "../lib/traffic";

  let t = $derived(translator($locale));
  const choices: Period[] = ["24h", "7d", "30d"];
  let period = $state<Period>("24h");
  let shown = $state<Period>("24h"); // période des chiffres affichés, le temps d'en lire d'autres
  let data = $state<{ hosts: Host[]; certificates: Certificate[]; caddy: boolean; lastError: string } | null>(null);
  let security = $state<SecurityStatus | null>(null);
  let log = $state<LogSettings | null>(null);
  let traffic = $state<Stats | null>(null);
  let day = $state<Stats | null>(null); // dernières 24 heures, pour les alertes, quelle que soit la période vue
  let connectors = $state<Connector[]>([]);
  let alerts = $state<AlertList | null>(null);
  let backups = $state<AutoBackup | null>(null);
  let error = $state(""), trafficError = $state("");

  // Relecture toute seule, page visible seulement. Une lecture coûte quelques millisecondes
  // au serveur, un quart de seconde pour 30 jours et 50 sites.
  const refreshPeriod = 30_000;
  let updated = $state(0); // dernière lecture réussie, millisecondes Unix
  let reading = false, tried = 0; // une relecture à la fois

  /** Lit tout sauf le trafic. Un échec laisse ce qui est affiché, et le dit. */
  async function load() {
    // À part : CrowdSec en panne met trois secondes à ne pas répondre.
    const extras = [
      api<SecurityStatus>("GET", "/api/security/status").then((s) => (security = s)).catch(() => {}),
      // Sans journal, le reste du tableau de bord vaut toujours.
      api<LogSettings>("GET", "/api/logs/settings").then((s) => (log = s)).catch(() => {}),
      api<AlertList>("GET", "/api/alerts").then((a) => (alerts = a)).catch(() => {}),
      api<AutoBackup>("GET", "/api/backup/auto").then((b) => (backups = b)).catch(() => {}),
    ];
    const list = loadConnectors(); // vide en cas d'échec : à n'afficher que si le reste répond
    try {
      const [hosts, status, certificates] = await Promise.all([api<Host[]>("GET", "/api/hosts"), api<{ caddy: boolean; lastError: string }>("GET", "/api/status"), api<Certificate[]>("GET", "/api/certificates")]);
      data = { hosts, certificates, ...status };
      connectors = await list;
      updated = Date.now();
      error = "";
    } catch (e) {
      error = (e as ApiError).code;
    }
    await Promise.all(extras);
  }

  /** Relit tout, si la dernière lecture date et que quelqu'un regarde. */
  async function refresh() {
    if (document.hidden || reading || Date.now() - tried < refreshPeriod) return;
    reading = true;
    tried = Date.now();
    // Les alertes portent sur 24 heures, même quand on regarde un mois.
    await Promise.all([load(), read(period), period !== "24h" && readDay()]);
    reading = false;
  }

  $effect(() => {
    tried = Date.now();
    load();
    const timer = setInterval(refresh, 1000);
    return () => clearInterval(timer);
  });

  const statsOf = (wanted: Period) => api<Stats>("GET", `/api/stats?period=${wanted}&tz=${encodeURIComponent(timeZone())}`);

  /** Relit les dernières 24 heures, pour les alertes. */
  const readDay = () => statsOf("24h").then((s) => (day = s)).catch(() => {});

  /** Lit le trafic de la période choisie. */
  async function read(wanted: Period) {
    period = wanted;
    try {
      const stats = await statsOf(wanted);
      if (wanted === "24h") day = stats;
      if (wanted !== period) return;
      traffic = stats;
      shown = wanted;
      trafficError = "";
    } catch (e) {
      if (wanted === period) trafficError = (e as ApiError).code;
    }
  }
  read("24h");

  type Task = { tone: "bad" | "warn"; text: string; detail?: string; link?: string; href?: string };

  /** Ce qui demande une action, le plus grave d'abord. */
  let tasks = $derived.by((): Task[] => {
    const out: Task[] = [];
    if (data?.lastError) out.push({ tone: "bad", text: t("dashboard.lastError"), detail: data.lastError });
    // Muets, alors que des sites en dépendent.
    for (const c of connectors.filter((c) => c.enabled && c.users.length && !c.status.connected)) {
      out.push({ tone: "bad", text: t("dashboard.connector", { name: c.name, state: connectorState(c, $locale).text, users: c.users.join(", ") }), link: t("nav.connectors"), href: "#/connectors" });
    }
    for (const a of (alerts?.open ?? []).filter((a) => a.kind === "target")) {
      out.push({ tone: "bad", text: t("dashboard.target", { site: a.subject, reason: t(`alerts.detail.${a.detail}`) }), link: t("nav.alerts"), href: "#/alerts" });
    }
    for (const c of data?.certificates ?? []) {
      if (c.state === "valid" || c.state === "pending") continue;
      out.push({ tone: c.state === "expiring" ? "warn" : "bad", text: t("dashboard.certificate", { domain: c.domain, state: t(`certState.${c.state}`) }), link: t("nav.certificates"), href: "#/certificates" });
    }
    if (day) {
      for (const s of failing(day)) {
        out.push({ tone: "bad", text: t("dashboard.failing", { site: s.site, n: integer(s.serverErrors, $locale) }), link: t("dashboard.seeRequests"), href: errorsOf(s.site, day) });
      }
    }
    if (security) for (const key of warnings(security)) out.push({ tone: "warn", text: t(key, { address: security.crowdsec.sharedAddress }), link: t("nav.security"), href: "#/security" });
    if (backups?.states) {
      const states = Object.entries(backups.states);
      const see = { link: t("nav.backup"), href: "#/backup" };
      if (!states.length) out.push({ tone: "warn", text: t("dashboard.noBackup"), ...see });
      for (const [name, s] of states) if (s.code) out.push({ tone: "bad", text: t("dashboard.backupFailed", { name: t(`auto.${name}`) }), detail: t(`error.${s.code}`), ...see });
    }
    // Inutile de le rappeler à qui passe par un tunnel : le mot de passe ne voyage pas.
    const account = { link: t("account.title"), href: "#/account" };
    if (!session.secondFactor && !local(location.hostname)) out.push({ tone: "warn", text: t("dashboard.noSecondFactor"), ...account });
    if (session.secondFactor && session.recoveryCodes <= 3) out.push({ tone: "warn", text: t("dashboard.fewCodes", { n: String(session.recoveryCodes) }), ...account });
    if (log) for (const w of logWarnings(log)) out.push({ tone: "warn", text: t(w.key, { ...w.params }) });
    return out.sort((a, b) => Number(a.tone === "warn") - Number(b.tone === "warn"));
  });

  /** Requêtes en erreur d'un site, depuis le début de ces statistiques. */
  const errorsOf = (site: string, stats: Stats) => requestsLink({ site, status: "5xx", from: String(stats.bars[0].at * 1000) });

  // Un site supprimé garde ses statistiques, mais n'a plus de certificat.
  let busiest = $derived((traffic?.sites ?? []).slice(0, 7).map((s) => {
    const host = data?.hosts.find((h) => h.domains[0] === s.site);
    return { s, certificate: host && certificateOf(host, data!.certificates, $locale) };
  }));
  let kinds = $derived(([["proxy", "#/hosts"], ["redirect", "#/redirects"], ["notfound", "#/notfound"]] as const)
    .map(([kind, href]) => ({ kind, href, n: (data?.hosts ?? []).filter((h) => h.enabled && h.kind === kind).length })));
  let used = $derived(connectors.filter((c) => c.enabled));
  let up = $derived(used.filter((c) => c.status.connected).length);
  let protectedSites = $derived(security ? security.waf.protected + security.waf.observing : 0);
</script>

<div class="heading">
  <h1>{t("nav.dashboard")}</h1>
  <div class="tools">
    {#if updated}<span class="help">{t("dashboard.updated", { time: new Date(updated).toLocaleTimeString($locale) })}</span>{/if}
    <div class="choice" role="group" aria-label={t("stats.period")}>
      {#each choices as p}<button type="button" aria-pressed={period === p} onclick={() => read(p)}>{t(`stats.period.${p}`)}</button>{/each}
    </div>
  </div>
</div>

{#if error}
  <div class="alert" role="alert">{t(`error.${error}`)}</div>
{/if}
{#if data}
  {#if trafficError && !error}
    <div class="alert" role="alert"><p>{t(`error.${trafficError}`)}</p></div>
  {:else if data.hosts.length === 0}
    <div class="box start">
      <h2>{t("dashboard.welcome")}</h2>
      <p>{t("dashboard.welcomeHelp")}</p>
      <a class="button" href="#/hosts">{t("hosts.add")}</a>
    </div>
  {:else if traffic?.total.requests}
    <div class={{ stale: shown !== period }} aria-busy={shown !== period}><Traffic stats={traffic} period={shown} /></div>
  {:else if traffic}
    <p class="box start">{t("stats.empty")}</p>
  {/if}

  <div class="columns">
    <div>
      {#if traffic?.sites.length}
        <section class="box">
          <h2>{t("dashboard.top")}</h2>
          <div class="scroll">
            <table>
              <thead><tr><th>{t("hosts.domain")}</th><th>{t("hosts.traffic")}</th><th class="number">{t("nav.requests")}</th><th class="number">{t("hosts.errors")}</th><th class="number">{t("hosts.certificate")}</th></tr></thead>
              <tbody>
                {#each busiest as { s, certificate } (s.site)}
                  <tr>
                    <td><a class="name" href="#/stats?{new URLSearchParams({ ...(shown === '24h' ? {} : { period: shown }), site: s.site })}">{s.site}</a></td>
                    <td><Spark values={s.bars} /></td>
                    <td class="number">{integer(s.requests, $locale)}</td>
                    <td class="number">{#if s.serverErrors}<a class="bad" href={errorsOf(s.site, traffic)}>{integer(s.serverErrors, $locale)}</a>{:else}0{/if}</td>
                    <td class={["number", certificate?.tone]}>{certificate?.text ?? ""}</td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        </section>
      {/if}
    </div>
    <div>
      <section class="box">
        <h2>{t("dashboard.tasks")}</h2>
        {#if tasks.length}
          <ul class="tasks">
            {#each tasks as task}
              <li class={task.tone}>{task.text}{#if task.href}{" "}<a href={task.href}>{task.link}</a>{/if}{#if task.detail}<pre>{task.detail}</pre>{/if}</li>
            {/each}
          </ul>
        {:else}
          <p class="empty">{t("dashboard.nothing")}</p>
        {/if}
        {#if alerts?.channels === 0}<p class="empty">{t("dashboard.noAlerts")} <a href="#/alerts">{t("dashboard.setAlerts")}</a></p>{/if}
      </section>
      <section class="box">
        <h2>{t("hosts.state")}</h2>
        <dl class="states">
          <div><dt>{t("dashboard.caddy")}</dt><dd class={data.caddy ? "ok" : "bad"}>{t(data.caddy ? "dashboard.running" : "dashboard.stopped")}</dd></div>
          {#if security && security.crowdsec.state !== "disabled"}
            <div><dt>CrowdSec</dt><dd class={security.crowdsec.state === "ok" ? "ok" : "bad"}><a href="#/security">{t(security.crowdsec.state === "ok" ? "dashboard.running" : "dashboard.unreachable")}</a></dd></div>
          {/if}
          {#if used.length}
            <div><dt>{t("nav.connectors")}</dt><dd class={up === used.length ? "ok" : "bad"}><a href="#/connectors">{t("dashboard.outOf", { n: up, of: used.length })}</a></dd></div>
          {/if}
          {#each kinds as { kind, href, n }}
            {#if kind === "proxy" || n}<div><dt>{t(`dashboard.${kind}`)}</dt><dd><a {href}>{n}</a></dd></div>{/if}
          {/each}
          {#if protectedSites}<div><dt>{t("dashboard.waf")}</dt><dd><a href="#/security">{protectedSites}</a></dd></div>{/if}
        </dl>
      </section>
    </div>
  </div>
{:else if !error}
  <p>{t("common.loading")}</p>
{/if}
