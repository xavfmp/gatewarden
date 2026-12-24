<!--
  Onglet Accès de la fiche d'un proxy : qui peut ouvrir le site. members est null si
  la liste n'est pas connue, portal dit s'il y a une page de connexion active.
-->
<script lang="ts">
  import { untrack } from "svelte";
  import type { Host, Member } from "../lib/api";
  import { locale, translator } from "../lib/i18n";

  let { form = $bindable(), otherGroups = $bindable(), paths = $bindable(), members, portal, errors }:
    { form: Host; otherGroups: string; paths: string; members: Member[] | null; portal: boolean | null; errors: Record<string, string> } = $props();
  let t = $derived(translator($locale));

  // Les groupes déjà choisis restent proposés, même si plus personne ne les porte.
  const chosen = untrack(() => form.accessGroups ?? []);
  let groups = $derived([...new Set([...chosen, ...(members ?? []).flatMap((m) => m.groups)])].sort((a, b) => a.localeCompare(b)));

  /** Dit si la règle saisie admet m. */
  function admitted(m: Member): boolean {
    return form.access === "members" || form.accessMembers.includes(m.id) || m.groups.some((g) => form.accessGroups.includes(g));
  }
  let withoutPasskey = $derived(form.accessPasskey ? (members ?? []).filter((m) => m.enabled && m.passkeys === 0 && admitted(m)) : []);

  /** Une connexion exige HTTPS : on le règle avec elle. */
  function changed() {
    if (form.access !== "public") form.forceHttps = true;
  }

  /** Attributs reliant un champ à son message d'erreur. */
  function invalid(field: string) {
    return errors[field] ? { "aria-invalid": true, "aria-describedby": `error-${field}` } : {};
  }
</script>

{#snippet problem(field: string)}
  {#if errors[field]}<p class="error" id="error-{field}">{t(`error.${errors[field]}`)}</p>{/if}
{/snippet}

<label for="access">{t("access.who")}</label>
<select id="access" bind:value={form.access} onchange={changed} {...invalid("access")}>
  {#each ["public", "members", "selected"] as mode}<option value={mode}>{t(`access.${mode}`)}</option>{/each}
</select>
{@render problem("access")}

{#if form.access !== "public"}
  <p class="help">{t("access.help")}</p>
  {#if portal === false}
    <p class="error">{t("access.needsPortal")} <a href="#/members" target="_blank">{t("nav.members")}</a></p>
  {/if}

  {#if form.access === "selected"}
    <fieldset>
      <legend>{t("access.groups")}</legend>
      {#each groups as g (g)}
        <label class="check"><input type="checkbox" value={g} bind:group={form.accessGroups} />{g}</label>
      {:else}
        <p class="help">{t("access.noGroups")}</p>
      {/each}
    </fieldset>
    <label for="otherGroups">{t("access.otherGroups")}</label>
    <input id="otherGroups" bind:value={otherGroups} {...invalid("accessGroups")} />
    <p class="help">{t("access.otherGroupsHelp")}</p>
    {@render problem("accessGroups")}
    <fieldset>
      <legend>{t("access.people")}</legend>
      {#each members ?? [] as m (m.id)}
        <label class="check"><input type="checkbox" value={m.id} bind:group={form.accessMembers} />{m.displayName === m.name ? m.name : `${m.displayName} (${m.name})`}</label>
      {:else}
        <p class="help">{t("access.noPeople")}</p>
      {/each}
    </fieldset>
    {@render problem("accessMembers")}
  {/if}

  <label class="check"><input type="checkbox" bind:checked={form.accessPasskey} />{t("access.passkey")}</label>
  <p class="help">{t("access.passkeyHelp")}</p>
  {#if withoutPasskey.length > 0}
    <p class="error">{t("access.withoutPasskey", { names: withoutPasskey.map((m) => m.name).join(", ") })}</p>
  {/if}

  <details open={paths !== "" || !!errors.accessPaths}>
    <summary>{t("access.advanced")}</summary>
    <label for="accessPaths">{t("access.paths")}</label>
    <textarea id="accessPaths" rows="3" bind:value={paths} placeholder="/api/" {...invalid("accessPaths")}></textarea>
    <p class="help">{t("access.pathsHelp")}</p>
    {@render problem("accessPaths")}
  </details>
{/if}
