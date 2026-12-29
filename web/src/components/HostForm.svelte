<!--
  Fiche d'un hôte, en onglets. kind choisit la variante et donc les champs. host est null pour une création. La saisie est
  conservée tant que l'enregistrement n'a pas réussi.
-->
<script lang="ts">
  import { untrack } from "svelte";
  import { ApiError, api, type Connector, type CustomCertificate, type DnsAccount, type Host, type HostKind, type Member } from "../lib/api";
  import { locale, translator } from "../lib/i18n";
  import AccessTab from "./AccessTab.svelte";
  import ConfirmDialog from "./ConfirmDialog.svelte";
  import NotFoundPage from "./NotFoundPage.svelte";
  import SecurityTab from "./SecurityTab.svelte";
  import TargetPlace from "./TargetPlace.svelte";

  let { kind = "proxy", host, accounts = [], certificates = [], connectors = [], crowdsec = null, members = null, portal = null, passkeys = 0, onsaved, oncancel }:
    { kind?: HostKind; host: Host | null; accounts?: DnsAccount[]; certificates?: CustomCertificate[]; connectors?: Connector[]; crowdsec?: boolean | null; members?: Member[] | null; portal?: boolean | null; passkeys?: number; onsaved: () => void; oncancel: () => void } = $props();
  let t = $derived(translator($locale));

  // Copie de travail, prise à l'ouverture de la fiche.
  const start: Host = untrack(() => host) ?? {
    id: 0, kind: untrack(() => kind), redirectUrl: "", redirectCode: 301, keepPath: true, domains: [], scheme: "http", targetHost: "", targetPort: 80, connectorId: null, tls: "acme",
    forceHttps: true, hsts: false, http3: true, skipTargetVerify: false, enabled: true, version: 0, dnsAccountId: null, certificateId: null,
    waf: "off", wafBodyMib: 1, wafFileMib: 100, wafMethods: false, wafBinary: false, wafExclusions: [], wafPaths: [], crowdsec: false, crowdsecPaths: [],
    access: "public", accessGroups: [], accessMembers: [], accessPasskey: false, accessPaths: [], log: "full",
    pageTitle: "", pageMessage: "", pageHtml: "",
  };
  let form = $state({ ...start });
  let domains = $state(start.domains.join(", "));
  let exclusions = $state((start.wafExclusions ?? []).join(", "));
  let wafPaths = $state((start.wafPaths ?? []).join("\n"));
  let crowdsecPaths = $state((start.crowdsecPaths ?? []).join("\n"));
  let otherGroups = $state("");
  let paths = $state((start.accessPaths ?? []).join("\n"));
  let confirming = $state(false); // changement de nom du portail
  let tab = $state<"details" | "ssl" | "security" | "access">("details");
  let errors = $state<Record<string, string>>({});
  let failure = $state<ApiError | null>(null);
  let busy = $state(false);

  // Du plus détaillé au plus discret. Les adresses du portail portent des jetons de
  // connexion : leurs valeurs ne sont jamais gardées.
  const logLevels = ["values", "full", "stats", "off"] as const;

  // Textes propres à la variante.
  let texts = $derived(({ proxy: "host", redirect: "redirect", notfound: "notfoundHost", portal: "portal" } as const)[kind]);
  const redirectCodes = [301, 302, 308, 307];
  // Une redirection ou un 404 n'a rien à protéger.
  let tabs = $derived(kind === "proxy" ? (["details", "ssl", "access", "security"] as const) : (["details", "ssl"] as const));
  const securityFields = ["waf", "wafBodyMib", "wafFileMib", "wafExclusions", "wafPaths", "crowdsec", "crowdsecPaths"];
  const accessFields = ["access", "accessGroups", "accessMembers", "accessPaths"];
  const sslFields = ["tls", "dnsAccountId", "certificateId", "forceHttps", "hsts", "http3"];

  /** Domaines saisis. */
  function names() {
    return domains.split(",").map((d) => d.trim()).filter(Boolean);
  }

  /** Lignes non vides de text. */
  function lines(text: string) {
    return text.split("\n").map((line) => line.trim()).filter(Boolean);
  }

  /** Enregistre, après confirmation si des passkeys doivent y rester : elles ne
   *  valent que pour le nom actuel du portail. */
  function submit(event: SubmitEvent) {
    event.preventDefault();
    if (kind === "portal" && host && passkeys > 0 && names().join().toLowerCase() !== start.domains.join()) confirming = true;
    else save();
  }

  /** Envoie la fiche ; les options liées au certificat tombent sans certificat. */
  async function save() {
    busy = true;
    errors = {};
    failure = null;
    const tls = form.tls !== "none";
    const body = {
      ...form,
      domains: names(),
      targetPort: Number(form.targetPort),
      dnsAccountId: form.tls === "acme" ? form.dnsAccountId : null,
      certificateId: form.tls === "custom" ? form.certificateId : null,
      forceHttps: tls && form.forceHttps,
      hsts: tls && form.hsts,
      http3: tls && form.http3,
      skipTargetVerify: form.scheme === "https" && form.skipTargetVerify,
      wafBodyMib: Number(form.wafBodyMib),
      wafFileMib: Number(form.wafFileMib),
      accessGroups: [...(form.accessGroups ?? []), ...otherGroups.split(",").map((g) => g.trim()).filter(Boolean)],
      accessPaths: lines(paths),
      wafPaths: lines(wafPaths),
      crowdsecPaths: lines(crowdsecPaths),
      // Une saisie qui n'est pas un nombre devient 0, que le serveur refuse.
      wafExclusions: exclusions.split(/[\s,;]+/).filter(Boolean).map((id) => (/^\d{1,9}$/.test(id) ? Number(id) : 0)),
    };
    try {
      await api(host ? "PUT" : "POST", host ? `/api/hosts/${host.id}` : "/api/hosts", body);
      onsaved();
    } catch (e) {
      failure = e as ApiError;
      errors = Object.fromEntries(failure.fields.map((f) => [f.field, f.code]));
      const first = failure.fields[0];
      if (first) tab = sslFields.includes(first.field) ? "ssl" : securityFields.includes(first.field) ? "security" : accessFields.includes(first.field) ? "access" : "details";
    } finally {
      busy = false;
    }
  }

  /** Attributs reliant un champ à son message d'erreur. */
  function invalid(field: string) {
    return errors[field] ? { "aria-invalid": true, "aria-describedby": `error-${field}` } : {};
  }
</script>

{#snippet problem(field: string)}
  {#if errors[field]}<p class="error" id="error-{field}">{t(`error.${errors[field]}`)}</p>{/if}
{/snippet}

<form class="panel" onsubmit={submit} novalidate>
  <h2>{t(`${texts}.${host ? "editTitle" : "new"}`)}</h2>
  <div class="tabs" role="tablist">
    {#each tabs as name}
      <button type="button" role="tab" aria-selected={tab === name} onclick={() => (tab = name)}>{t(`host.tab.${name}`)}</button>
    {/each}
  </div>

  {#if failure}
    <div class="alert" role="alert">
      <p>{t(`error.${failure.code}`)}</p>
      {#if failure.detail}<pre>{failure.detail}</pre>{/if}
    </div>
  {/if}

  <div hidden={tab !== "details"}>
    <label for="domains">{t("host.domains")}</label>
    <input id="domains" bind:value={domains} placeholder="app.exemple.fr" aria-label={t("host.domains")} {...invalid("domains")} />
    <p class="help">{t("host.domainsHelp")}</p>
    {@render problem("domains")}

    {#if kind === "proxy"}
      <TargetPlace {connectors} bind:connectorId={form.connectorId} protocol="tcp" targetHost={form.targetHost} targetPort={form.targetPort} error={errors.connectorId}>
        <div class="row">
          <div>
            <label for="scheme">{t("host.scheme")}</label>
            <select id="scheme" bind:value={form.scheme}><option value="http">http</option><option value="https">https</option></select>
          </div>
          <div class="grow">
            <label for="targetHost">{t("host.targetHost")}</label>
            <input id="targetHost" bind:value={form.targetHost} placeholder="192.168.1.10" {...invalid("targetHost")} />
          </div>
          <div class="port">
            <label for="targetPort">{t("host.targetPort")}</label>
            <input id="targetPort" type="number" min="1" max="65535" bind:value={form.targetPort} {...invalid("targetPort")} />
          </div>
        </div>
        {@render problem("targetHost")}
        {@render problem("targetPort")}
      </TargetPlace>

      {#if form.scheme === "https"}
        <label class="check"><input type="checkbox" bind:checked={form.skipTargetVerify} />{t("host.skipVerify")}</label>
      {/if}
    {:else if kind === "redirect"}
      <label for="redirectUrl">{t("redirect.url")}</label>
      <input id="redirectUrl" type="url" bind:value={form.redirectUrl} placeholder="https://www.exemple.fr" {...invalid("redirectUrl")} />
      {@render problem("redirectUrl")}
      <label for="redirectCode">{t("redirect.code")}</label>
      <select id="redirectCode" bind:value={form.redirectCode} {...invalid("redirectCode")}>
        {#each redirectCodes as code}<option value={code}>{t(`redirect.code.${code}`)}</option>{/each}
      </select>
      {@render problem("redirectCode")}
      <label class="check"><input type="checkbox" bind:checked={form.keepPath} />{t("redirect.keepPath")}</label>
      <p class="help">{t("redirect.keepPathHelp")}</p>
    {:else if kind === "portal"}
      <p class="help">{t("portal.help")}</p>
      <label class="check"><input type="checkbox" bind:checked={form.crowdsec} disabled={crowdsec === false && !form.crowdsec} />{t("security.crowdsecOn")}</label>
      {#if crowdsec === false}<p class="help">{t("security.crowdsecMissing")}</p>{/if}
    {:else}
      <p class="help">{t("notfoundHost.help")}</p>
      <NotFoundPage bind:form {errors} />
    {/if}
    <label for="log">{t("host.log")}</label>
    <select id="log" bind:value={form.log} aria-describedby="log-help" {...invalid("log")}>
      {#each logLevels.filter((l) => l !== "values" || kind !== "portal") as level}<option value={level}>{t(`host.log.${level}`)}</option>{/each}
    </select>
    <p class="help" id="log-help">{t(`host.logHelp.${form.log}`)}{#if host && logLevels.indexOf(form.log) > logLevels.indexOf(start.log) && start.log !== "stats"}{" "}{t("host.logKept")}{/if}</p>
    {@render problem("log")}
    <label class="check"><input type="checkbox" bind:checked={form.enabled} />{t("host.enabled")}</label>
    {@render problem("enabled")}
    {@render problem("kind")}
    {#if kind === "proxy"}<p class="help">{t("host.websocket")}</p>{/if}
  </div>

  <div hidden={tab !== "ssl"}>
    <label for="tls">{t("host.tls")}</label>
    <select id="tls" bind:value={form.tls} {...invalid("tls")}>
      {#each ["acme", "custom", "internal", "none"] as mode}<option value={mode}>{t(`tls.${mode}`)}</option>{/each}
    </select>
    {@render problem("tls")}
    {#if form.tls === "acme"}
      <label for="validation">{t("host.validation")}</label>
      <select id="validation" bind:value={form.dnsAccountId} {...invalid("dnsAccountId")}>
        <option value={null}>{t("host.validationHttp")}</option>
        {#each accounts as a (a.id)}<option value={a.id}>{t("host.validationDns", { name: a.name })}</option>{/each}
      </select>
      <p class="help">{t("host.validationHelp")} <a href="#/dns" target="_blank">{t("nav.dns")}</a></p>
      {@render problem("dnsAccountId")}
    {/if}
    {#if form.tls === "custom"}
      <label for="certificateId">{t("host.certificate")}</label>
      <select id="certificateId" bind:value={form.certificateId} {...invalid("certificateId")}>
        <option value={null}>{t("host.certificateChoose")}</option>
        {#each certificates as c (c.id)}
          <option value={c.id}>{t("host.certificateOption", { name: c.name, names: c.names.join(", "), date: new Date(c.notAfter * 1000).toLocaleDateString($locale) })}</option>
        {/each}
      </select>
      <p class="help">{t("host.certificateHelp")} <a href="#/certificates" target="_blank">{t("nav.certificates")}</a></p>
      {@render problem("certificateId")}
    {/if}
    {#if form.tls !== "none"}
      <label class="check"><input type="checkbox" bind:checked={form.forceHttps} />{t("host.forceHttps")}</label>
      {@render problem("forceHttps")}
      <label class="check"><input type="checkbox" bind:checked={form.http3} />{t("host.http3")}</label>
      <label class="check"><input type="checkbox" bind:checked={form.hsts} />{t("host.hsts")}</label>
    {/if}
  </div>

  {#if kind === "proxy"}
    <div hidden={tab !== "access"}><AccessTab bind:form bind:otherGroups bind:paths {members} {portal} {errors} /></div>
    <div hidden={tab !== "security"}><SecurityTab bind:form bind:exclusions bind:paths={wafPaths} bind:quietPaths={crowdsecPaths} {crowdsec} {errors} /></div>
  {/if}

  <div class="actions">
    <button type="button" class="quiet" onclick={oncancel}>{t("common.cancel")}</button>
    <button type="submit" disabled={busy}>{t("common.save")}</button>
  </div>
</form>

{#if confirming}
  <ConfirmDialog message={t("portal.changeConfirm", { n: passkeys })} action={t("portal.changeAction")} onconfirm={() => { confirming = false; save(); }} oncancel={() => (confirming = false)} />
{/if}
