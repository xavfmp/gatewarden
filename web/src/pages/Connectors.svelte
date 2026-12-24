<!--
  Connecteurs : petits conteneurs lancés près de services distants, qui appellent
  Gatewarden. Le fichier à lancer contient un secret, montré une seule fois.
-->
<script lang="ts">
  import ConfirmDialog from "../components/ConfirmDialog.svelte";
  import ConnectorState from "../components/ConnectorState.svelte";
  import { ApiError, api, type Connector, type ConnectorList } from "../lib/api";
  import { locale, translator } from "../lib/i18n";
  import { onLeave } from "../lib/leave";

  let t = $derived(translator($locale));
  let list = $state<ConnectorList | null>(null);
  let error = $state<ApiError | null>(null);
  let errors = $state<Record<string, string>>({});
  // Fiche ouverte : id 0 pour un nouveau. endpoint n'est demandé que s'il manque.
  let form = $state<{ id: number; name: string; enabled: boolean; version: number; endpoint: string; ask: boolean } | null>(null);
  let address = $state<string | null>(null); // adresse publique en cours de modification
  let issued = $state<{ id: number; name: string; compose: string } | null>(null);
  let taken = $state(false); // le fichier a été copié ou téléchargé
  let copied = $state(false);
  let leaving = $state<string | null>(null); // où aller après confirmation ; "" : fermer
  let deleting = $state<Connector | null>(null);
  let renewing = $state<Connector | null>(null);
  let busy = $state(false);
  let waiting = $derived(list?.connectors.find((c) => c.id === issued?.id)); // celui qu'on vient de créer
  let troubled = $derived(list?.connectors.some((c) => c.enabled && !c.status.connected));

  /** Relit la liste. L'échec d'une relecture automatique ne remplace pas la page. */
  async function load(quiet = false) {
    try {
      list = await api<ConnectorList>("GET", "/api/connectors");
    } catch (e) {
      if (!quiet) error = e as ApiError;
    }
  }
  load();

  // Un connecteur se connecte, ou se tait, sans qu'on touche à la page.
  $effect(() => {
    const timer = setInterval(() => document.hidden || load(true), 4000);
    return () => clearInterval(timer);
  });

  /** Lance action une seule fois à la fois, et montre son échec. */
  async function attempt(action: () => Promise<void>) {
    if (busy) return;
    busy = true;
    error = null;
    errors = {};
    try {
      await action();
    } catch (e) {
      error = e as ApiError;
      errors = Object.fromEntries(error.fields.map((f) => [f.field, f.code]));
    } finally {
      busy = false;
    }
    await load(true);
  }

  /** Ouvre la fiche, vide ou sur un connecteur existant. */
  function open(c: Connector | null) {
    error = null;
    errors = {};
    form = { id: c?.id ?? 0, name: c?.name ?? "", enabled: c?.enabled ?? true, version: c?.version ?? 0, endpoint: "", ask: !c && !list!.settings.endpoint };
  }

  /** Enregistre l'adresse publique. */
  async function saveAddress(endpoint: string) {
    list!.settings = await api("PUT", "/api/connectors/settings", { endpoint, version: list!.settings.version });
  }

  /** Montre le fichier d'un connecteur, une seule fois. */
  function show(r: { connector: Connector; compose: string }) {
    issued = { id: r.connector.id, name: r.connector.name, compose: r.compose };
    taken = copied = false;
  }

  /** Enregistre la fiche ; la saisie reste en cas d'échec. */
  function save(event: SubmitEvent) {
    event.preventDefault();
    attempt(async () => {
      const { id, name, enabled, version, endpoint, ask } = form!;
      if (id) {
        await api("PUT", `/api/connectors/${id}`, { name, enabled, version });
      } else {
        if (ask && !list!.settings.endpoint) await saveAddress(endpoint);
        show(await api("POST", "/api/connectors", { name, lang: $locale }));
      }
      form = null;
    });
  }

  /** Supprime le connecteur confirmé. */
  function remove() {
    const { id, version } = deleting!;
    deleting = null;
    attempt(async () => {
      await api("DELETE", `/api/connectors/${id}?version=${version}`);
    });
  }

  /** Demande un nouveau jeton pour le connecteur confirmé. */
  function renew() {
    const { id, version } = renewing!;
    renewing = null;
    attempt(async () => show(await api("POST", `/api/connectors/${id}/renew`, { version, lang: $locale })));
  }

  /** Copie le fichier ; sans accès au presse-papiers, il est sélectionné. */
  async function copy() {
    try {
      await navigator.clipboard.writeText(issued!.compose);
      taken = copied = true;
    } catch {
      document.querySelector<HTMLTextAreaElement>("#compose")?.select();
    }
  }

  /** Télécharge le fichier. */
  function download() {
    const url = URL.createObjectURL(new Blob([issued!.compose], { type: "application/yaml" }));
    Object.assign(document.createElement("a"), { href: url, download: "docker-compose.yml" }).click();
    setTimeout(() => URL.revokeObjectURL(url), 10_000);
    taken = true;
  }

  /** Retient un départ vers une autre page tant que le fichier n'est pas pris. */
  function guard(event: MouseEvent) {
    const href = (event.target as Element).closest?.("a")?.getAttribute("href");
    if (!issued || taken || !href?.startsWith("#")) return;
    event.preventDefault();
    leaving = href;
  }

  // De même pour le bouton Précédent et une adresse saisie.
  $effect(() => onLeave((target) => {
    if (!issued || taken) return false;
    leaving = target;
    return true;
  }));

  /** Quitte sans le fichier. */
  function leave() {
    const target = leaving!;
    leaving = issued = null;
    if (target) location.hash = target;
  }

  /** Attributs reliant un champ à son message d'erreur. */
  function invalid(field: string) {
    return errors[field] ? { "aria-invalid": true, "aria-describedby": `error-${field}` } : {};
  }
</script>

<svelte:window onclickcapture={guard} onbeforeunload={(e) => issued && !taken && e.preventDefault()} />

{#snippet problem(field: string)}
  {#if errors[field]}<p class="error" id="error-{field}">{t(`error.${errors[field]}`)}</p>{/if}
{/snippet}

<div class="heading">
  <h1>{t("nav.connectors")}</h1>
  {#if list?.port && !form && !issued}<button type="button" onclick={() => open(null)}>{t("connectors.add")}</button>{/if}
</div>
<p class="help">{t("connectors.help")}</p>
{#if list?.error}<div class="alert" role="alert"><p>{t(`error.${list.error}`, { port: String(list.port) })}</p></div>{/if}
{#if error}
  <div class="alert" role="alert"><p>{t(`error.${error.code}`)}</p>{#if error.detail}<pre>{error.detail}</pre>{/if}</div>
{/if}

{#if list === null}
  {#if !error}<p>{t("common.loading")}</p>{/if}
{:else if issued}
  <div class="panel notice wide">
    <h2>{t("connectors.issued", { name: issued.name })}</h2>
    <ol>
      <li>{t("connectors.step1")}</li>
      <li>{t("connectors.step2")} <code>docker compose up -d</code></li>
    </ol>
    <label for="compose">docker-compose.yml</label>
    <textarea id="compose" readonly rows="14" spellcheck="false" wrap="off" value={issued.compose}></textarea>
    <p class="help">{t("connectors.once")}</p>
    <p role="status">{t("connectors.stateNow")} {#if waiting}<ConnectorState connector={waiting} />{/if}</p>
    <div class="actions">
      <button type="button" class="quiet first" onclick={() => (taken ? (issued = null) : (leaving = ""))}>{t("members.close")}</button>
      <button type="button" class="quiet" onclick={download}>{t("connectors.download")}</button>
      <button type="button" onclick={copy}>{t(copied ? "members.copied" : "members.copy")}</button>
    </div>
  </div>
{:else if form}
  <form class="panel" onsubmit={save} novalidate>
    <h2>{t(form.id ? "connectors.edit" : "connectors.new")}</h2>
    <label for="name">{t("streams.name")}</label>
    <input id="name" bind:value={form.name} autocomplete="off" {...invalid("name")} />
    <p class="help">{t("connectors.nameHelp")}</p>
    {@render problem("name")}
    {#if form.ask}
      <label for="endpoint">{t("connectors.endpoint")}</label>
      <input id="endpoint" bind:value={form.endpoint} autocomplete="off" autocapitalize="none" placeholder="vpn.exemple.fr" {...invalid("endpoint")} />
      <p class="help">{t("connectors.endpointHelp", { port: String(list.port) })}</p>
      {@render problem("endpoint")}
    {/if}
    {#if form.id}
      <label class="check"><input type="checkbox" bind:checked={form.enabled} />{t("connectors.enabledLabel")}</label>
      {#if !form.enabled}<p class="help">{t("connectors.disableHelp")}</p>{/if}
    {/if}
    <div class="actions">
      <button type="button" class="quiet" onclick={() => { form = null; error = null; }}>{t("common.cancel")}</button>
      <button type="submit" disabled={busy}>{t(form.id ? "common.save" : "connectors.create")}</button>
    </div>
  </form>
{:else}
  {#if !list.port}
    <div class="panel">
      <h2>{t("connectors.closedTitle")}</h2>
      <p>{t("connectors.closedHelp")}</p>
      <pre>COMPOSE_FILE=docker-compose.yml:docker-compose.connectors.yml
GATEWARDEN_WIREGUARD_PORT=51820</pre>
      <p>{t("connectors.closedApply")}</p>
    </div>
  {:else if list.connectors.length === 0}
    <p class="empty">{t("connectors.empty")}</p>
  {/if}
  {#if list.connectors.length}
    <div class="scroll box add">
      <table class="list">
        <thead><tr><th>{t("streams.name")}</th><th>{t("hosts.state")}</th><th>{t("connectors.serves")}</th><th><span class="unseen">{t("hosts.actions")}</span></th></tr></thead>
        <tbody>
          {#each list.connectors as c (c.id)}
            <tr class={{ off: !c.enabled }}>
              <td><strong>{c.name}</strong></td>
              <td>
                <ConnectorState connector={c} />{#if c.status.connected}<small class="target">{c.status.address}</small>{/if}
                {#if c.status.duplicate}<small>{t("connectors.duplicateHelp")}</small>{/if}
                {#if c.outdated}<small><strong>{t("connectors.outdated")}</strong> {t("connectors.outdatedHelp", { image: list.image })} <code>docker compose up -d</code></small>{/if}
              </td>
              <td class="wrap">{c.users.join(", ") || t("connectors.unused")}</td>
              <td class="buttons">
                <button type="button" class="quiet" onclick={() => open(c)} aria-label="{t('hosts.edit')} {c.name}">{t("hosts.edit")}</button>
                {#if list.port}<button type="button" class="quiet" onclick={() => (renewing = c)} aria-label={t("connectors.renewOf", { name: c.name })}>{t("connectors.renew")}</button>{/if}
                <button type="button" class="quiet" onclick={() => (deleting = c)} aria-label="{t('hosts.delete')} {c.name}">{t("hosts.delete")}</button>
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
    {#if troubled && list.port}<p class="help">{t("connectors.trouble", { port: String(list.port) })} <code>docker compose logs connector</code></p>{/if}
  {/if}
  {#if list.port && list.settings.endpoint}
    <h2 class="next">{t("connectors.endpoint")}</h2>
    {#if address === null}
      <p><span class="target">{list.settings.endpoint}</span> <button type="button" class="quiet" onclick={() => (address = list!.settings.endpoint)} aria-label="{t('hosts.edit')} {t('connectors.endpoint')}">{t("hosts.edit")}</button></p>
    {:else}
      <form class="panel" novalidate onsubmit={(e) => { e.preventDefault(); attempt(async () => { await saveAddress(address!); address = null; }); }}>
        <label for="address">{t("connectors.endpoint")}</label>
        <input id="address" bind:value={address} autocomplete="off" autocapitalize="none" {...invalid("endpoint")} />
        <p class="help">{t("connectors.endpointHelp", { port: String(list.port) })} {t("connectors.endpointChange")}</p>
        {@render problem("endpoint")}
        <div class="actions">
          <button type="button" class="quiet" onclick={() => { address = null; error = null; errors = {}; }}>{t("common.cancel")}</button>
          <button type="submit" disabled={busy}>{t("common.save")}</button>
        </div>
      </form>
    {/if}
  {/if}
{/if}

{#if leaving !== null}
  <ConfirmDialog message={t("connectors.leaveConfirm")} action={t("connectors.leave")} onconfirm={leave} oncancel={() => (leaving = null)} />
{:else if deleting}
  <ConfirmDialog message={t("connectors.deleteConfirm", { name: deleting.name })} onconfirm={remove} oncancel={() => (deleting = null)} />
{:else if renewing}
  <ConfirmDialog message={t("connectors.renewConfirm", { name: renewing.name })} action={t("connectors.renew")} onconfirm={renew} oncancel={() => (renewing = null)} />
{/if}
