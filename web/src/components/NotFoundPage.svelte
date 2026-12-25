<!--
  Page d'un domaine en 404 : celle de base, avec ses textes, ou une page HTML à soi, qui
  part du modèle. L'aperçu vient du serveur : c'est la page que verront les visiteurs. Il
  s'affiche dans un cadre isolé, sans scripts ni ressources extérieures.
-->
<script lang="ts">
  import { ApiError, api, type Host } from "../lib/api";
  import { locale, translator } from "../lib/i18n";

  let { form = $bindable(), errors }: { form: Host; errors: Record<string, string> } = $props();
  let t = $derived(translator($locale));

  let own = $state(form.pageHtml !== "");
  let draft = ""; // page à soi, gardée le temps d'un retour à la page de base
  let preview = $state("");
  let failure = $state("");

  /** Page que donnent ces réglages. */
  async function render(pageHtml: string) {
    const { pageTitle, pageMessage } = form;
    return (await api<{ html: string }>("POST", "/api/notfound/page", { pageTitle, pageMessage, pageHtml })).html;
  }

  /** Passe d'une page à l'autre ; la page à soi part du modèle, textes compris. */
  async function choose(event: Event) {
    const select = event.currentTarget as HTMLSelectElement;
    if (select.value === "base") {
      draft = form.pageHtml;
      form.pageHtml = "";
      own = false;
      return;
    }
    try {
      form.pageHtml = draft || (await render(""));
      own = true;
    } catch (e) {
      select.value = "base";
      failure = (e as ApiError).code;
    }
  }

  // Aperçu, peu après la dernière frappe. Une réponse dépassée est ignorée.
  $effect(() => {
    const html = form.pageHtml;
    void [form.pageTitle, form.pageMessage];
    let stale = false;
    const timer = setTimeout(async () => {
      try {
        const page = await render(html);
        if (!stale) [preview, failure] = [page, ""];
      } catch (e) {
        if (!stale) failure = (e as ApiError).code;
      }
    }, 300);
    return () => {
      stale = true;
      clearTimeout(timer);
    };
  });

  /** Attributs reliant un champ à son message d'erreur. */
  function invalid(field: string) {
    return errors[field] ? { "aria-invalid": true, "aria-describedby": `error-${field}` } : {};
  }
</script>

{#snippet problem(field: string)}
  {#if errors[field]}<p class="error" id="error-{field}">{t(`error.${errors[field]}`)}</p>{/if}
{/snippet}

<label for="page">{t("page.kind")}</label>
<select id="page" value={own ? "own" : "base"} onchange={choose}>
  <option value="base">{t("page.base")}</option>
  <option value="own">{t("page.own")}</option>
</select>
{#if own}
  <label for="pageHtml">{t("page.html")}</label>
  <textarea id="pageHtml" rows="14" maxlength="65536" spellcheck="false" bind:value={form.pageHtml} {...invalid("pageHtml")}></textarea>
  <p class="help">{t("page.htmlHelp")}</p>
  {@render problem("pageHtml")}
{:else}
  <label for="pageTitle">{t("page.title")}</label>
  <input id="pageTitle" maxlength="120" placeholder="Page introuvable" bind:value={form.pageTitle} {...invalid("pageTitle")} />
  {@render problem("pageTitle")}
  <label for="pageMessage">{t("page.message")}</label>
  <textarea id="pageMessage" class="prose" rows="3" maxlength="2000" bind:value={form.pageMessage} {...invalid("pageMessage")}></textarea>
  <p class="help">{t("page.textsHelp")}</p>
  {@render problem("pageMessage")}
{/if}
<p class="label">{t("page.preview")}</p>
{#if failure}<p class="error" role="alert">{t(`error.${failure}`)}</p>{/if}
<iframe class="preview" title={t("page.preview")} sandbox="" srcdoc={preview}></iframe>
