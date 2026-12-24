<!--
  Streams : ports TCP et UDP relayés tels quels. Docker doit publier les ports à
  l'avance ; sans plage ouverte, la page explique comment faire.
-->
<script lang="ts">
  import ConfirmDialog from "../components/ConfirmDialog.svelte";
  import TargetPlace from "../components/TargetPlace.svelte";
  import { ApiError, api, type Connector, type Stream } from "../lib/api";
  import { loadConnectors } from "../lib/connectors";
  import { locale, translator } from "../lib/i18n";

  type Ports = { first: number; last: number } | null;

  let t = $derived(translator($locale));
  let ports = $state<Ports>(null);
  let streams = $state<Stream[] | null>(null);
  let connectors = $state<Connector[]>([]);
  let error = $state<ApiError | null>(null);
  let errors = $state<Record<string, string>>({});
  let form = $state<Stream | null>(null); // id 0 pour un nouveau, null si la fiche est fermée
  let wasEnabled = $state(false);
  let busy = $state(false);
  let deleting = $state<Stream | null>(null);

  /** Relit les streams et la plage ouverte. */
  async function load() {
    loadConnectors().then((list) => (connectors = list));
    try {
      ({ ports, streams } = await api<{ ports: Ports; streams: Stream[] }>("GET", "/api/streams"));
    } catch (e) {
      error = e as ApiError;
    }
  }
  load();

  /** Dit si Docker publie ce port. */
  const published = (port: number) => ports !== null && port >= ports.first && port <= ports.last;

  /** Premier port libre de la plage pour un nouveau stream. */
  function freePort(): number {
    let port = ports!.first;
    while (port < ports!.last && streams!.some((s) => s.listenPort === port)) port++;
    return port;
  }

  /** Ouvre la fiche, vide ou sur un stream existant. */
  function open(stream: Stream | null) {
    error = null;
    errors = {};
    wasEnabled = stream?.enabled ?? false;
    form = stream
      ? { ...stream }
      : { id: 0, name: "", protocol: "tcp", listenPort: freePort(), targetHost: "", targetPort: 0, connectorId: null, enabled: true, version: 0 };
  }

  /** Ferme la fiche et relit la liste : elle a pu changer entre-temps. */
  function close() {
    form = null;
    error = null;
    load();
  }

  /** Enregistre la fiche ; la saisie reste en cas d'échec. */
  async function save(event: SubmitEvent) {
    event.preventDefault();
    if (busy) return;
    busy = true;
    error = null;
    errors = {};
    const body = { ...form!, listenPort: Number(form!.listenPort), targetPort: Number(form!.targetPort) };
    try {
      await api(body.id ? "PUT" : "POST", body.id ? `/api/streams/${body.id}` : "/api/streams", body);
      form = null;
      await load();
    } catch (e) {
      error = e as ApiError;
      errors = Object.fromEntries(error.fields.map((f) => [f.field, f.code]));
    } finally {
      busy = false;
    }
  }

  /** Supprime le stream confirmé. */
  async function remove() {
    const target = deleting!;
    deleting = null;
    error = null;
    try {
      await api("DELETE", `/api/streams/${target.id}?version=${target.version}`);
    } catch (e) {
      error = e as ApiError;
    }
    await load();
  }

  /** Attributs reliant un champ à son message d'erreur. */
  function invalid(field: string) {
    return errors[field] ? { "aria-invalid": true, "aria-describedby": `error-${field}` } : {};
  }
</script>

{#snippet problem(field: string)}
  {#if errors[field]}<p class="error" id="error-{field}">{t(`error.${errors[field]}`)}</p>{/if}
{/snippet}

<div class="heading">
  <h1>{t("nav.streams")}</h1>
  {#if ports && !form}<button type="button" onclick={() => open(null)}>{t("streams.add")}</button>{/if}
</div>
{#if error}
  <div class="alert" role="alert"><p>{t(`error.${error.code}`)}</p>{#if error.detail}<pre>{error.detail}</pre>{/if}</div>
{/if}

{#if form}
  <form class="panel" onsubmit={save} novalidate>
    <h2>{t(form.id ? "streams.edit" : "streams.new")}</h2>
    <label for="name">{t("streams.name")}</label>
    <input id="name" bind:value={form.name} autocomplete="off" {...invalid("name")} />
    {@render problem("name")}
    <div class="row">
      <div>
        <label for="protocol">{t("streams.protocol")}</label>
        <select id="protocol" bind:value={form.protocol} {...invalid("protocol")}><option value="tcp">TCP</option><option value="udp">UDP</option></select>
      </div>
      <div class="port">
        <label for="listenPort">{t("streams.listenPort")}</label>
        <input id="listenPort" type="number" min={ports?.first} max={ports?.last} bind:value={form.listenPort} {...invalid("listenPort")} />
      </div>
    </div>
    {#if ports}<p class="help">{t("streams.range", { first: String(ports.first), last: String(ports.last) })}</p>{/if}
    {@render problem("listenPort")}
    <TargetPlace {connectors} bind:connectorId={form.connectorId} protocol={form.protocol} targetHost={form.targetHost} targetPort={form.targetPort} error={errors.connectorId}>
      <div class="row">
        <div class="grow">
          <label for="targetHost">{t("host.targetHost")}</label>
          <input id="targetHost" bind:value={form.targetHost} placeholder="192.168.1.10" {...invalid("targetHost")} />
        </div>
        <div class="port">
          <label for="targetPort">{t("host.targetPort")}</label>
          <input id="targetPort" type="number" min="1" max="65535" value={form.targetPort || ""} oninput={(e) => (form!.targetPort = Number(e.currentTarget.value))} {...invalid("targetPort")} />
        </div>
      </div>
      {@render problem("targetHost")}
      {@render problem("targetPort")}
    </TargetPlace>
    <label class="check"><input type="checkbox" bind:checked={form.enabled} />{t("streams.enabledLabel")}</label>
    {#if wasEnabled && !form.enabled}<p class="help">{t("streams.disableHelp")}</p>{/if}
    <div class="actions">
      <button type="button" class="quiet" onclick={close}>{t("common.cancel")}</button>
      <button type="submit" disabled={busy}>{t("common.save")}</button>
    </div>
  </form>
{:else if streams === null}
  {#if !error}<p>{t("common.loading")}</p>{/if}
{:else}
  <p class="help">{t("streams.help")}</p>
  {#if !ports}
    <div class="panel add">
      <h2>{t("streams.closedTitle")}</h2>
      <p>{t("streams.closedHelp")}</p>
      <pre>COMPOSE_FILE=docker-compose.yml:docker-compose.streams.yml
GATEWARDEN_STREAM_PORTS=20000-20019</pre>
      <p>{t("streams.closedApply")}</p>
    </div>
  {:else if streams.length === 0}
    <p class="empty">{t("streams.empty")}</p>
  {/if}
  {#if streams.length > 0}
    <div class="scroll box add">
      <table class="list">
        <thead><tr><th>{t("streams.name")}</th><th>{t("streams.listenPort")}</th><th>{t("hosts.target")}</th><th>{t("hosts.state")}</th><th><span class="unseen">{t("hosts.actions")}</span></th></tr></thead>
        <tbody>
          {#each streams as s (s.id)}
            <tr class={{ off: !s.enabled }}>
              <td><strong>{s.name}</strong></td>
              <td class="target">{s.protocol.toUpperCase()} {s.listenPort}</td>
              <td>
                <span class="target">{s.targetHost.includes(":") ? `[${s.targetHost}]` : s.targetHost}:{s.targetPort}</span>
                {#if s.connectorId}<small><a href="#/connectors">{t("hosts.through", { name: connectors.find((c) => c.id === s.connectorId)?.name ?? "" })}</a></small>{/if}
              </td>
              <td>{#if s.enabled && !published(s.listenPort)}<span class="bad" title={t("error.port_not_open")}>{t("streams.unpublished")}</span>{:else}{t(s.enabled ? "hosts.enabled" : "hosts.disabled")}{/if}</td>
              <td class="buttons">
                <button type="button" class="quiet" onclick={() => open(s)}>{t("hosts.edit")}</button>
                <button type="button" class="quiet" onclick={() => (deleting = s)}>{t("hosts.delete")}</button>
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
{/if}

{#if deleting}
  <ConfirmDialog message={t("streams.deleteConfirm", { name: deleting.name })} onconfirm={remove} oncancel={() => (deleting = null)} />
{/if}
