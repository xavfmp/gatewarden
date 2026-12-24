<!-- Membres : page de connexion, liste, invitations et durée des sessions. -->
<script lang="ts">
  import ConfirmDialog from "../components/ConfirmDialog.svelte";
  import HostForm from "../components/HostForm.svelte";
  import MemberForm from "../components/MemberForm.svelte";
  import { ApiError, api, type CustomCertificate, type Directory, type DnsAccount, type Host, type Member, type PortalSettings, type SecurityStatus } from "../lib/api";
  import { locale, translator } from "../lib/i18n";

  let t = $derived(translator($locale));
  let members = $state<Member[] | null>(null);
  let portal = $state<Host | null | undefined>(undefined); // undefined : pas encore lu ; null : aucun
  let accounts = $state<DnsAccount[]>([]);
  let certificates = $state<CustomCertificate[]>([]);
  let crowdsec = $state<boolean | null>(null);
  let directory = $state<Directory | null>(null);
  let search = $state("");
  let error = $state<ApiError | null>(null);
  let editing = $state<Member | null | undefined>(undefined); // undefined : fiche fermée
  let editingPortal = $state(false);
  let deleting = $state<Member | null>(null);
  let invitation = $state<{ name: string; url: string; expiresAt: number } | null>(null);
  let copied = $state(false);
  let settings = $state<{ idle: number; lifetime: number; remember: number; version: number } | null>(null); // heures, jours, jours
  let settingsError = $state(""), saved = $state(false);

  let shown = $derived((members ?? []).filter((m) => `${m.name} ${m.displayName} ${m.groups.join(" ")}`.toLowerCase().includes(search.toLowerCase())));
  let passkeys = $derived((members ?? []).reduce((n, m) => n + m.passkeys, 0));

  /** Relit les membres et la page de connexion. */
  async function load() {
    try {
      const [list, hosts] = await Promise.all([api<Member[]>("GET", "/api/members"), api<Host[]>("GET", "/api/hosts")]);
      members = list;
      portal = hosts.find((h) => h.kind === "portal") ?? null;
    } catch (e) {
      error = e as ApiError;
    }
  }
  load();

  /** Retient les durées, dans les unités affichées. */
  function show(p: PortalSettings) {
    settings = { idle: p.idle / 3600, lifetime: p.lifetime / 86400, remember: p.remember / 86400, version: p.version };
  }
  api<PortalSettings>("GET", "/api/portal/settings").then(show).catch(() => {});

  api<Directory>("GET", "/api/directory").then((d) => (directory = d)).catch(() => {});

  /** Ouvre la fiche de la page de connexion, avec les choix qu'elle propose. */
  function editPortal() {
    editingPortal = true;
    api<DnsAccount[]>("GET", "/api/dns/accounts").then((list) => (accounts = list)).catch(() => {});
    api<CustomCertificate[]>("GET", "/api/certificates/custom").then((list) => (certificates = list)).catch(() => {});
    api<SecurityStatus>("GET", "/api/security/status").then((s) => (crowdsec = s.crowdsec.state !== "disabled")).catch(() => {});
  }

  /** Crée un lien d'invitation pour m et l'affiche. */
  async function invite(m: Member) {
    error = null;
    copied = false;
    try {
      invitation = { name: m.displayName, ...(await api<{ url: string; expiresAt: number }>("POST", `/api/members/${m.id}/invite`)) };
    } catch (e) {
      error = e as ApiError;
    }
  }

  /** Un membre qui vient d'être ajouté n'a encore aucun moyen de se connecter. */
  async function finished(m: Member) {
    const created = editing === null;
    editing = undefined;
    await load();
    if (created && portal?.enabled) await invite(m);
  }

  /** Copie le lien ; sans accès au presse-papiers, il reste sélectionnable. */
  async function copy() {
    try {
      await navigator.clipboard.writeText(invitation!.url);
      copied = true;
    } catch {
      document.querySelector<HTMLInputElement>("#invitation")?.select();
    }
  }

  /** Supprime le membre confirmé. */
  async function remove() {
    const target = deleting!;
    deleting = null;
    error = null;
    try {
      await api("DELETE", `/api/members/${target.id}?version=${target.version}`);
    } catch (e) {
      error = e as ApiError;
    }
    await load();
  }

  /** Enregistre les durées. */
  async function saveSettings(event: SubmitEvent) {
    event.preventDefault();
    settingsError = "";
    saved = false;
    const s = settings!;
    try {
      show(await api<PortalSettings>("PUT", "/api/portal/settings", {
        idle: Math.round(s.idle * 3600), lifetime: Math.round(s.lifetime * 86400), remember: Math.round(s.remember * 86400), version: s.version,
      }));
      saved = true;
    } catch (e) {
      const failure = e as ApiError;
      settingsError = failure.fields[0]?.code ?? failure.code;
    }
  }

  /** Date et heure d'un instant, en secondes Unix. */
  function moment(at: number): string {
    return new Date(at * 1000).toLocaleString($locale, { dateStyle: "medium", timeStyle: "short" });
  }
</script>

{#if editingPortal}
  <HostForm kind="portal" host={portal ?? null} {accounts} {certificates} {crowdsec} {passkeys} oncancel={() => (editingPortal = false)} onsaved={() => { editingPortal = false; load(); }} />
{:else if editing !== undefined}
  <MemberForm member={editing} oncancel={() => { editing = undefined; load(); }} onsaved={finished} />
{:else}
  <div class="heading">
    <h1>{t("nav.members")}</h1>
    <button type="button" onclick={() => (editing = null)}>{t("members.add")}</button>
  </div>
  <p class="help">{t("members.help")}</p>
  {#if error}
    <div class="alert" role="alert"><p>{t(`error.${error.code}`)}</p>{#if error.detail}<pre>{error.detail}</pre>{/if}</div>
  {/if}

  {#if directory?.enabled && directory.status.code}
    <div class="alert" role="alert"><p>{t("directory.down", { date: moment(directory.status.since) })}</p><pre>{directory.status.detail}</pre></div>
  {/if}

  {#if invitation}
    <div class="panel notice">
      <label for="invitation">{t("members.invite")}</label>
      <p class="help">{t("members.inviteHelp", { name: invitation.name, date: moment(invitation.expiresAt) })}</p>
      <input id="invitation" readonly value={invitation.url} onfocus={(e) => e.currentTarget.select()} />
      <div class="actions">
        <button type="button" class="quiet" onclick={() => (invitation = null)}>{t("members.close")}</button>
        <button type="button" onclick={copy}>{t(copied ? "members.copied" : "members.copy")}</button>
      </div>
    </div>
  {/if}

  {#if portal !== undefined}
    <h2>{t("members.portal")}</h2>
    {#if portal}
      <ul class="routes">
        <li class={{ off: !portal.enabled }}>
          <div class="route"><strong>{portal.domains[0]}</strong></div>
          {#if !portal.enabled}<span class="meta">{t("members.portalOff")}</span>{/if}
          <button type="button" class="quiet" onclick={editPortal} aria-label="{t('hosts.edit')} {portal.domains[0]}">{t("hosts.edit")}</button>
        </li>
      </ul>
    {:else}
      <p>{t("members.portalMissing")}</p>
      <button type="button" onclick={editPortal}>{t("members.portalCreate")}</button>
    {/if}
  {/if}

  <h2 class="next">{t("nav.members")}</h2>
  {#if members === null}
    <p>{t("common.loading")}</p>
  {:else if members.length === 0}
    <p class="empty">{t("members.empty")}</p>
  {:else}
    <div class="tools"><input class="search" type="search" bind:value={search} placeholder={t("members.search")} aria-label={t("members.search")} /></div>
    <div class="scroll box">
      <table class="list">
        <thead><tr><th>{t("streams.name")}</th><th>{t("members.groups")}</th><th>{t("members.means")}</th><th>{t("members.last")}</th><th><span class="unseen">{t("hosts.actions")}</span></th></tr></thead>
        <tbody>
          {#each shown as m (m.id)}
            <tr class={{ off: !m.enabled }}>
              <td><strong>{m.name}</strong>{#if m.displayName !== m.name}<small>{m.displayName}</small>{/if}{#if !m.enabled}<small>{t("hosts.disabled")}</small>{/if}</td>
              <td class="wrap">{m.groups.join(", ")}</td>
              <td>
                {#if m.source === "ldap"}<span class="line">{t("members.ldap")}</span>{/if}
                {#if m.passkeys > 0}<span class="line">{t("members.passkeys", { n: m.passkeys })}</span>{/if}
                {#if m.hasPassword}<span class="line">{t("members.password")}</span>{/if}
                {#if m.source === "local" && !m.hasPassword && m.passkeys === 0}<span class="meta">{t("members.noMeans")}</span>{/if}
              </td>
              <td>{m.lastLogin ? moment(m.lastLogin) : t("members.never")}</td>
              <td class="buttons">
                {#if m.source === "local"}<button type="button" class="quiet" disabled={!m.enabled} onclick={() => invite(m)}>{t("members.invite")}</button>{/if}
                <button type="button" class="quiet" onclick={() => (editing = m)}>{t("hosts.edit")}</button>
                <button type="button" class="quiet" onclick={() => (deleting = m)}>{t("hosts.delete")}</button>
              </td>
            </tr>
          {:else}
            <tr><td class="empty" colspan="5">{t("hosts.noMatch")}</td></tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}

  {#if directory}
    <h2 class="next">{t("members.directory")}</h2>
    <p>{directory.enabled ? t("members.directoryOn", { url: directory.url }) : t("members.directoryOff")} <a href="#/directory">{t("members.directoryOpen")}</a></p>
  {/if}

  {#if settings}
    <form class="panel add" onsubmit={saveSettings}>
      <h2>{t("portal.settings")}</h2>
      {#if settingsError}<div class="alert" role="alert">{t(`error.${settingsError}`)}</div>{/if}
      <label for="idle">{t("portal.idle")}</label>
      <input id="idle" type="number" min="0.25" max="720" step="any" bind:value={settings.idle} required />
      <label for="lifetime">{t("portal.lifetime")}</label>
      <input id="lifetime" type="number" min="0" max="90" step="any" bind:value={settings.lifetime} required />
      <label for="remember">{t("portal.remember")}</label>
      <input id="remember" type="number" min="0" max="365" step="any" bind:value={settings.remember} required />
      <p class="help">{t("portal.settingsHelp")}</p>
      <div class="actions">{#if saved}<span class="ok" role="status">{t("portal.saved")}</span>{/if}<button type="submit">{t("common.save")}</button></div>
    </form>
  {/if}
{/if}

{#if deleting}
  <ConfirmDialog message={t(deleting.source === "ldap" ? "members.deleteLdapConfirm" : "members.deleteConfirm", { name: deleting.name })} onconfirm={remove} oncancel={() => (deleting = null)} />
{/if}
