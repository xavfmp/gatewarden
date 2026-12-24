<!--
  Portail des membres. L'adresse dit quoi faire :
    #invite=<jeton>          choisir son moyen de connexion ;
    ?to=<adresse>&state=…    se connecter, puis ouvrir ce site ;
    …&switch=1               se connecter avec un autre compte ;
    …&need=passkey           ce site exige une passkey ;
    rien                     se connecter, puis « Mon compte ».
-->
<script lang="ts">
  import Account from "./Account.svelte";
  import Invite from "./Invite.svelte";
  import Login from "./Login.svelte";
  import { call, codeOf, nav, PortalError } from "./api";
  import { errorText, t } from "./texts";

  const query = new URLSearchParams(location.search);
  const token = new URLSearchParams(location.hash.slice(1)).get("invite") ?? "";
  const to = query.get("to") ?? "";
  const need = query.get("need") === "passkey";
  const switching = query.has("switch");

  let view = $state<"wait" | "login" | "invite" | "account">("wait");
  let failure = $state("");

  /** Nom du site demandé, pour l'afficher. */
  function site(): string {
    try {
      return new URL(to).host;
    } catch {
      return "";
    }
  }

  /** Dit si un membre est connecté dans ce navigateur. */
  async function signedIn(): Promise<boolean> {
    try {
      await call("GET", "/api/me");
      return true;
    } catch (e) {
      if (e instanceof PortalError && e.code === "unauthorized") return false;
      throw e;
    }
  }

  /** Continue après une connexion. Le serveur vérifie l'adresse to. */
  async function proceed() {
    // La connexion a réussi : sans session, c'est que le cookie a été refusé.
    if (!(await signedIn())) {
      failure = "cookies";
      view = "login";
    } else if (to) {
      nav.go(`/go?${new URLSearchParams({ to, state: query.get("state") ?? "" })}`);
    } else {
      view = "account";
    }
  }

  /** Choisit la première vue. */
  async function start() {
    if (token) view = "invite";
    else if (need || switching || !(await signedIn())) view = "login";
    else await proceed();
  }
  start().catch((e) => {
    failure = codeOf(e);
    view = "login";
  });
</script>

{#if failure}<div class="alert" role="alert"><p>{errorText(failure)}</p></div>{/if}
{#if view === "login"}
  <Login site={site()} passkeyOnly={need} note={switching ? t("switched") : ""} onsignedin={proceed} />
{:else if view === "invite"}
  <Invite {token} onsignedin={() => nav.go("/")} />
{:else if view === "account"}
  <Account onsignedout={() => { failure = ""; view = "login"; }} />
{:else}
  <p>{t("loading")}</p>
{/if}
