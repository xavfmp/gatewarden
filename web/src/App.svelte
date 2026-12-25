<!-- Choisit l'écran : initialisation, connexion ou application. -->
<script lang="ts">
  import Logo from "./components/Logo.svelte";
  import SecondFactor from "./components/SecondFactor.svelte";
  import Layout from "./components/Layout.svelte";
  import { ApiError, api, onUnauthorized, setCsrf, type Session } from "./lib/api";
  import { locale, translator } from "./lib/i18n";
  import { retained } from "./lib/leave";
  import { remember, session as factor } from "./lib/session.svelte";
  import Account from "./pages/Account.svelte";
  import Alerts from "./pages/Alerts.svelte";
  import Audit from "./pages/Audit.svelte";
  import Backup from "./pages/Backup.svelte";
  import Certificates from "./pages/Certificates.svelte";
  import DnsAccounts from "./pages/DnsAccounts.svelte";
  import Connectors from "./pages/Connectors.svelte";
  import Dashboard from "./pages/Dashboard.svelte";
  import Hosts from "./pages/Hosts.svelte";
  import Directory from "./pages/Directory.svelte";
  import Members from "./pages/Members.svelte";
  import Login from "./pages/Login.svelte";
  import Requests from "./pages/Requests.svelte";
  import Security from "./pages/Security.svelte";
  import Setup from "./pages/Setup.svelte";
  import Stats from "./pages/Stats.svelte";
  import Streams from "./pages/Streams.svelte";
  import Users from "./pages/Users.svelte";

  let t = $derived(translator($locale));
  let screen = $state<"loading" | "setup" | "login" | "app">("loading");
  let email = $state(""), version = $state(""), source = $state("");
  let hash = $state(location.hash || "#/");
  let route = $derived(hash.split("?")[0]); // le reste : les filtres de la page

  $effect(() => {
    document.documentElement.lang = $locale;
  });

  /** Ouvre l'application avec la session donnée. */
  function enter(session: Session) {
    ({ email, version, source } = session);
    setCsrf(session.csrf);
    remember(session);
    screen = "app";
  }

  // Exigée de tous, et pas encore activée : rien d'autre n'est possible. L'écran reste jusqu'à
  // ce que les codes de secours soient notés.
  let enrolling = $state(false);
  $effect(() => {
    if (screen !== "app") enrolling = false;
    else if (factor.required && !factor.secondFactor) enrolling = true;
  });

  /** Détermine l'écran de départ. */
  async function boot() {
    onUnauthorized(() => (screen = "login"));
    try {
      const { needed } = await api<{ needed: boolean }>("GET", "/api/setup");
      if (needed) screen = "setup";
      else enter(await api("GET", "/api/me"));
    } catch {
      screen = "login";
    }
  }
  boot();

  /** Change de page, sauf si celle qui est ouverte le retient. */
  function navigate() {
    const target = location.hash || "#/";
    if (target !== hash && retained(target)) history.pushState(null, "", hash);
    else hash = target;
  }

  /** Après une restauration, les comptes et les sessions sont ceux de la sauvegarde. */
  function restored() {
    setCsrf("");
    location.hash = "#/";
    screen = "login";
  }

  let logoutError = $state("");

  /** Ferme la session. On ne l'annonce que si le serveur l'a fermée : sinon elle
   *  resterait ouverte à l'insu de l'utilisateur. */
  async function logout() {
    logoutError = "";
    try {
      await api("POST", "/api/logout", {});
    } catch (e) {
      const code = (e as ApiError).code;
      if (code !== "unauthorized") {
        logoutError = code;
        return;
      }
    }
    setCsrf("");
    screen = "login";
  }
</script>

<svelte:window onhashchange={navigate} />

{#if screen === "setup"}
  <Setup ondone={() => (screen = "login")} />
{:else if screen === "login"}
  <Login ondone={enter} />
{:else if screen === "app" && enrolling}
  <div class="panel gate enroll">
    <p class="brand"><Logo />{t("app.name")}</p>
    <h1>{t("factor.title")}</h1>
    <p>{t("factor.mustEnroll")}</p>
    <SecondFactor {email} ondone={() => (enrolling = false)} />
    {#if logoutError}<div class="alert" role="alert">{t(`error.${logoutError}`)}</div>{/if}
    <p class="add"><button type="button" class="quiet" onclick={logout}>{t("nav.logout")}</button></p>
  </div>
{:else if screen === "app"}
  <Layout {route} {email} {version} {source} onlogout={logout}>
    {#if logoutError}<div class="alert" role="alert">{t(`error.${logoutError}`)}</div>{/if}
    {#if route === "#/hosts"}<Hosts />{:else if route === "#/redirects"}<Hosts kind="redirect" />{:else if route === "#/notfound"}<Hosts kind="notfound" />{:else if route === "#/streams"}<Streams />{:else if route === "#/connectors"}<Connectors />{:else if route === "#/requests"}<Requests {hash} />{:else if route === "#/stats"}<Stats {hash} />{:else if route === "#/alerts"}<Alerts />{:else if route === "#/security"}<Security {hash} />{:else if route === "#/audit"}<Audit />{:else if route === "#/certificates"}<Certificates />{:else if route === "#/dns"}<DnsAccounts />{:else if route === "#/backup"}<Backup onrestored={restored} />{:else if route === "#/account"}<Account {email} />{:else if route === "#/members"}<Members />{:else if route === "#/directory"}<Directory />{:else if route === "#/users"}<Users {email} />{:else}<Dashboard />{/if}
  </Layout>
{:else}
  <p class="gate">{t("common.loading")}</p>
{/if}
