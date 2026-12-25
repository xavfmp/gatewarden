<!-- Cadre de l'application : navigation latérale rangée par usage, page, pied de page. -->
<script lang="ts">
  import type { Snippet } from "svelte";
  import Logo from "./Logo.svelte";
  import { locale, setLocale, translator } from "../lib/i18n";

  let { route, email, version, source, onlogout, children }: { route: string; email: string; version: string; source: string; onlogout: () => void; children: Snippet } = $props();
  let t = $derived(translator($locale));
  const groups = [
    ["", [["#/", "nav.dashboard"]]],
    ["publish", [["#/hosts", "nav.hosts"], ["#/redirects", "nav.redirects"], ["#/notfound", "nav.notfound"], ["#/streams", "nav.streams"], ["#/connectors", "nav.connectors"]]],
    ["encrypt", [["#/certificates", "nav.certificates"], ["#/dns", "nav.dns"]]],
    ["observe", [["#/requests", "nav.requests"], ["#/stats", "nav.stats"], ["#/alerts", "nav.alerts"]]],
    ["protect", [["#/security", "nav.security"], ["#/members", "nav.members"]]],
    ["manage", [["#/users", "nav.users"], ["#/audit", "nav.audit"], ["#/backup", "nav.backup"]]],
  ] as const;
</script>

<div class="layout">
  <nav>
    <p class="brand"><Logo />{t("app.name")}</p>
    {#each groups as [group, pages]}
      {#if group}<p class="group" id="nav-{group}">{t(`nav.group.${group}`)}</p>{/if}
      <ul aria-labelledby={group ? `nav-${group}` : undefined}>
        {#each pages as [href, key]}
          <li><a {href} aria-current={route === href || (route === "#/directory" && href === "#/members") ? "page" : undefined}>{t(key)}</a></li>
        {/each}
      </ul>
    {/each}
    <div class="account">
      <a href="#/account" aria-current={route === "#/account" ? "page" : undefined}>{email}</a>
      <div class="session">
        <select aria-label={t("nav.language")} value={$locale} onchange={(e) => setLocale(e.currentTarget.value as "fr" | "en")}>
          <option value="fr">Français</option>
          <option value="en">English</option>
        </select>
        <button type="button" class="quiet" onclick={onlogout}>{t("nav.logout")}</button>
      </div>
    </div>
  </nav>
  <main>{@render children()}</main>
  <!-- L'adresse du code vient du serveur : qui publie une version modifiée y met la
       sienne (AGPL, article 13). Le lien GitHub mène toujours au projet d'origine. -->
  <footer>
    <span>{t("app.name")} {version}</span>
    <a href="https://www.gnu.org/licenses/agpl-3.0.html" target="_blank" rel="noreferrer">{t("footer.licence")}</a>
    {#if source}<a href={source} target="_blank" rel="noreferrer">{t("footer.source")}</a>{/if}
    <a href="https://github.com/xavfmp/gatewarden" target="_blank" rel="noreferrer">GitHub</a>
  </footer>
</div>
