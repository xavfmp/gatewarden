<!-- Fiche d'un membre ; member est null pour une création. La saisie est conservée tant que l'enregistrement n'a pas réussi. -->
<script lang="ts">
  import { untrack } from "svelte";
  import { ApiError, api, type Member, type Passkey } from "../lib/api";
  import { locale, translator } from "../lib/i18n";
  import ConfirmDialog from "./ConfirmDialog.svelte";

  let { member, onsaved, oncancel }: { member: Member | null; onsaved: (saved: Member) => void; oncancel: () => void } = $props();
  let t = $derived(translator($locale));

  const start = untrack(() => member);
  const ldap = start?.source === "ldap"; // son nom et ses groupes viennent de l'annuaire
  let name = $state(start?.name ?? ""), displayName = $state(start?.displayName ?? ""), email = $state(start?.email ?? "");
  let groups = $state(start?.groups.join(", ") ?? "");
  let enabled = $state(start?.enabled ?? true);
  let passkeys = $state<Passkey[]>([]);
  let removing = $state<Passkey | null>(null);
  let errors = $state<Record<string, string>>({});
  let failure = $state("");
  let closed = $state(false); // sessions fermées à l'instant
  let busy = $state(false);

  /** Relit les passkeys du membre. */
  async function loadPasskeys() {
    if (start) passkeys = await api<Passkey[]>("GET", `/api/members/${start.id}/passkeys`);
  }
  loadPasskeys().catch((e) => (failure = (e as ApiError).code));

  /** Exécute une action et montre son échec. */
  async function run(action: () => Promise<unknown>) {
    if (busy) return;
    busy = true;
    errors = {};
    failure = "";
    try {
      await action();
    } catch (e) {
      const error = e as ApiError;
      failure = error.code;
      errors = Object.fromEntries(error.fields.map((f) => [f.field, f.code]));
    }
    busy = false;
  }

  /** Enregistre le membre. */
  function save(event: SubmitEvent) {
    event.preventDefault();
    const body = { name, displayName, email, groups: groups.split(",").map((g) => g.trim()).filter(Boolean), enabled, version: start?.version ?? 0 };
    run(async () => onsaved(await api<Member>(start ? "PUT" : "POST", start ? `/api/members/${start.id}` : "/api/members", body)));
  }

  /** Retire la passkey confirmée. */
  function removePasskey() {
    const target = removing!;
    removing = null;
    run(async () => {
      await api("DELETE", `/api/members/${start!.id}/passkeys/${target.id}`);
      await loadPasskeys();
    });
  }

  /** Attributs reliant un champ à son message d'erreur. */
  function invalid(field: string) {
    return errors[field] ? { "aria-invalid": true, "aria-describedby": `error-${field}` } : {};
  }
</script>

{#snippet problem(field: string)}
  {#if errors[field]}<p class="error" id="error-{field}">{t(`error.${errors[field]}`)}</p>{/if}
{/snippet}

<form class="panel" onsubmit={save} novalidate>
  <h2>{start ? t("member.editTitle", { name: start.name }) : t("member.new")}</h2>
  {#if failure}<div class="alert" role="alert">{t(`error.${failure}`)}</div>{/if}
  {#if ldap}<p class="help">{t("member.ldapHelp")}</p>{/if}

  <label for="name">{t("member.name")}</label>
  <input id="name" bind:value={name} disabled={ldap} autocapitalize="none" autocomplete="off" spellcheck="false" {...invalid("name")} />
  <p class="help">{t("member.nameHelp")}</p>
  {@render problem("name")}
  <label for="displayName">{t("member.displayName")}</label>
  <input id="displayName" bind:value={displayName} disabled={ldap} autocomplete="off" {...invalid("displayName")} />
  {@render problem("displayName")}
  <label for="email">{t("member.email")}</label>
  <input id="email" type="email" bind:value={email} disabled={ldap} autocomplete="off" {...invalid("email")} />
  {@render problem("email")}
  <label for="groups">{t("member.groups")}</label>
  <input id="groups" bind:value={groups} disabled={ldap} autocomplete="off" {...invalid("groups")} />
  <p class="help">{t("member.groupsHelp")}</p>
  {@render problem("groups")}
  <label class="check"><input type="checkbox" bind:checked={enabled} />{t("member.enabled")}</label>

  {#if passkeys.length > 0}
    <h3>{t("member.passkeysTitle")}</h3>
    <ul class="plain">
      {#each passkeys as k (k.id)}
        <li><span>{k.name} <span class="meta">{t("member.passkeyAdded", { date: new Date(k.createdAt * 1000).toLocaleDateString($locale) })}</span></span>
          <button type="button" class="quiet" onclick={() => (removing = k)} aria-label="{t('hosts.delete')} {k.name}">{t("hosts.delete")}</button></li>
      {/each}
    </ul>
  {/if}

  <div class="actions">
    {#if start}
      <button type="button" class="quiet first" disabled={busy} onclick={() => run(async () => { await api("POST", `/api/members/${start.id}/logout`); closed = true; })}>{t(closed ? "member.loggedOut" : "member.logout")}</button>
    {/if}
    <button type="button" class="quiet" onclick={oncancel}>{t("common.cancel")}</button>
    <button type="submit" disabled={busy}>{t("common.save")}</button>
  </div>
</form>

{#if removing}
  <ConfirmDialog message={t("member.passkeyRemoveConfirm", { name: removing.name })} onconfirm={removePasskey} oncancel={() => (removing = null)} />
{/if}
