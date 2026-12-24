<!-- Annuaire LDAP, facultatif : réglages et essai. -->
<script lang="ts">
  import { ApiError, api, type Directory, type Member } from "../lib/api";
  import { locale, translator } from "../lib/i18n";

  let t = $derived(translator($locale));
  let form = $state<Directory | null>(null);
  let password = $state("");
  let name = $state(""); // personne de l'essai
  let found = $state<Member | null>(null);
  let error = $state<ApiError | null>(null);
  let errors = $state<Record<string, string>>({});
  let saved = $state(false);
  let busy = $state(false);

  api<Directory>("GET", "/api/directory").then((d) => (form = d)).catch((e) => (error = e));

  // Ce qui change d'un annuaire à l'autre ; l'adresse et la base restent à saisir.
  const common = { attrDisplay: "cn", attrMail: "mail", attrGroups: "memberOf", groupFilter: "" };
  const models: Record<string, Partial<Directory>> = {
    LLDAP: { ...common, attrId: "entryUUID", attrName: "uid", filter: "(&(objectClass=person)(|(uid=%s)(mail=%s)))" },
    OpenLDAP: { ...common, attrId: "entryUUID", attrName: "uid", filter: "(&(objectClass=inetOrgPerson)(|(uid=%s)(mail=%s)))", attrGroups: "", groupFilter: "(|(member=%s)(uniqueMember=%s))" },
    "Active Directory": { ...common, attrId: "objectGUID", attrName: "sAMAccountName", attrDisplay: "displayName",
      filter: "(&(objectCategory=person)(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(|(sAMAccountName=%s)(mail=%s)))" },
  };
  const advanced = ["filter", "attrId", "attrName", "attrDisplay", "attrMail", "attrGroups", "groupFilter"] as const;

  /** Applique un modèle. */
  function choose(event: Event & { currentTarget: HTMLSelectElement }) {
    Object.assign(form!, models[event.currentTarget.value]);
  }

  /** Envoie la saisie à path et montre les refus. */
  async function send<T>(method: string, path: string, extra: object): Promise<T | null> {
    if (busy) return null;
    busy = true;
    error = found = null;
    errors = {};
    saved = false;
    let out: T | null = null;
    try {
      out = await api<T>(method, path, { ...form, password, ...extra });
    } catch (e) {
      error = e as ApiError;
      errors = Object.fromEntries(error.fields.map((f) => [f.field, f.code]));
    }
    busy = false;
    return out;
  }

  /** Enregistre les réglages. */
  async function save(event: SubmitEvent) {
    event.preventDefault();
    const out = await send<Directory>("PUT", "/api/directory", {});
    if (!out) return;
    form = out;
    password = "";
    saved = true;
  }

  /** Cherche une personne avec la saisie. */
  async function test() {
    found = await send<Member>("POST", "/api/directory/test", { name });
  }

  /** Attributs reliant un champ à son message d'erreur. */
  function invalid(field: string) {
    return errors[field] ? { "aria-invalid": true, "aria-describedby": `error-${field}` } : {};
  }
</script>

{#snippet problem(field: string)}
  {#if errors[field]}<p class="error" id="error-{field}">{t(`error.${errors[field]}`)}</p>{/if}
{/snippet}

<h1>{t("directory.title")}</h1>
<p class="help">{t("directory.help")}</p>
{#if error}
  <div class="alert" role="alert"><p>{t(`error.${error.code}`)}</p>{#if error.detail}<pre>{error.detail}</pre>{/if}</div>
{/if}
{#if form}
  <form class="panel" onsubmit={save} novalidate>
    <label class="check"><input type="checkbox" bind:checked={form.enabled} />{t("directory.enabled")}</label>
    {#if !form.enabled}
      <p class="help">{t("directory.disableHelp")}</p>
    {:else}
      <label for="model">{t("directory.model")}</label>
      <select id="model" onchange={choose}>
        <option value="">{t("directory.modelNone")}</option>
        {#each Object.keys(models) as m}<option>{m}</option>{/each}
      </select>
      <label for="url">{t("directory.url")}</label>
      <input id="url" bind:value={form.url} spellcheck="false" {...invalid("url")} />
      <p class="help">{t("directory.urlHelp")}</p>
      {@render problem("url")}
      <label class="check"><input type="checkbox" bind:checked={form.startTls} />{t("directory.startTls")}</label>
      {@render problem("startTls")}
      {#if form.url.trim().startsWith("ldap://") && !form.startTls}<p class="error">{t("directory.clear")}</p>{/if}
      <label for="bindDn">{t("directory.bindDn")}</label>
      <input id="bindDn" bind:value={form.bindDn} spellcheck="false" autocomplete="off" {...invalid("bindDn")} />
      <p class="help">{t("directory.bindDnHelp")}</p>
      <label for="password">{t("directory.password")}</label>
      <input id="password" type="password" bind:value={password} autocomplete="new-password" {...invalid("password")} />
      {#if form.hasPassword}<p class="help">{t("directory.passwordKept")}</p>{/if}
      {@render problem("password")}
      <label for="base">{t("directory.base")}</label>
      <input id="base" bind:value={form.base} spellcheck="false" placeholder="dc=exemple,dc=fr" {...invalid("base")} />
      {@render problem("base")}
      <label for="ca">{t("directory.ca")}</label>
      <textarea id="ca" rows="3" bind:value={form.ca} {...invalid("ca")}></textarea>
      <p class="help">{t("directory.caHelp")}</p>
      {@render problem("ca")}

      <details open={advanced.some((f) => errors[f])}>
        <summary>{t("directory.advanced")}</summary>
        {#each advanced as field}
          <label for={field}>{t(`directory.${field}`)}</label>
          <input id={field} bind:value={form[field]} spellcheck="false" {...invalid(field)} />
          {#if field === "filter" || field === "groupFilter"}<p class="help">{t(`directory.${field}Help`)}</p>{/if}
          {@render problem(field)}
        {/each}
      </details>

      <h3>{t("directory.test")}</h3>
      <label for="name">{t("directory.testName")}</label>
      <input id="name" bind:value={name} autocapitalize="none" autocomplete="off" {...invalid("name")} />
      {@render problem("name")}
      <p class="help">{t("directory.testHelp")}</p>
      {#if found}
        <div role="status"><p class="ok">{t("directory.found", { name: found.name, displayName: found.displayName })}</p>
          <p>{found.groups.length ? t("directory.foundGroups", { groups: found.groups.join(", ") }) : t("directory.foundNoGroups")}</p></div>
      {/if}
      <div class="actions"><button type="button" class="quiet" disabled={busy} onclick={test}>{t("directory.test")}</button></div>
    {/if}
    <div class="actions">{#if saved}<span class="ok" role="status">{t("directory.saved")}</span>{/if}<button type="submit" disabled={busy}>{t("common.save")}</button></div>
  </form>
{/if}
