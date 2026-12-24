<!-- Cadre de l'application : navigation latérale (en haut sur téléphone). -->
<script lang="ts">
  import type { Snippet } from "svelte";
  import { locale, setLocale, translator } from "../lib/i18n";

  let { route, email, version, source, onlogout, children }: { route: string; email: string; version: string; source: string; onlogout: () => void; children: Snippet } = $props();
  let t = $derived(translator($locale));
  const pages = [["#/", "nav.dashboard"], ["#/hosts", "nav.hosts"], ["#/redirects", "nav.redirects"], ["#/notfound", "nav.notfound"], ["#/streams", "nav.streams"], ["#/connectors", "nav.connectors"], ["#/certificates", "nav.certificates"], ["#/dns", "nav.dns"], ["#/requests", "nav.requests"], ["#/stats", "nav.stats"], ["#/security", "nav.security"], ["#/members", "nav.members"], ["#/users", "nav.users"], ["#/audit", "nav.audit"], ["#/backup", "nav.backup"]] as const;
</script>

<div class="layout">
  <nav>
    <p class="brand">{t("app.name")}</p>
    <ul>
      {#each pages as [href, key]}
        <li><a {href} aria-current={route === href || (route === "#/directory" && href === "#/members") ? "page" : undefined}>{t(key)}</a></li>
      {/each}
    </ul>
    <div class="account">
      <a href="#/account" aria-current={route === "#/account" ? "page" : undefined}>{email}</a>
      <select aria-label={t("nav.language")} value={$locale} onchange={(e) => setLocale(e.currentTarget.value as "fr" | "en")}>
        <option value="fr">Français</option>
        <option value="en">English</option>
      </select>
      <button type="button" class="quiet" onclick={onlogout}>{t("nav.logout")}</button>
      <small>{t("nav.version", { version })} {#if source}<a href={source} target="_blank" rel="noreferrer">{t("nav.source")}</a>{/if}</small>
    </div>
  </nav>
  <main>{@render children()}</main>
</div>
