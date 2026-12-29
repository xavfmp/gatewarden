/** Parcours d'un membre dans un vrai navigateur. Lancé par run.sh. */
import { spawn, execFileSync } from "node:child_process";
import { createHmac } from "node:crypto";
import { existsSync, writeFileSync } from "node:fs";
import { request as plain } from "node:http";
import { request } from "node:https";
import { setTimeout as sleep } from "node:timers/promises";

const ADMIN = "http://gatewarden:81", PORTAL = "https://auth.portal.test", SITE = "https://photos.site.test/headers";
const ROOT = "/data/caddy/pki/authorities/local/root.crt";

/** Attend que check renvoie une valeur vraie. */
async function until(what, check, seconds = 15) {
  for (const end = Date.now() + seconds * 1000; ; await sleep(100)) {
    const value = await check();
    if (value) return value;
    if (Date.now() > end) throw new Error(`attendu : ${what}`);
  }
}

// --- Réglage par l'API d'administration -------------------------------------
let cookies = "", csrf = "";
async function api(method, path, body) {
  const r = await fetch(ADMIN + path, { method, headers: { "Content-Type": "application/json", Cookie: cookies, "X-CSRF-Token": csrf }, body: JSON.stringify(body) });
  for (const c of r.headers.getSetCookie()) cookies = c.split(";")[0];
  const out = await r.json();
  if (!r.ok) throw new Error(`${method} ${path} : ${JSON.stringify(out)}`);
  return out;
}
const account = { email: "essai@exemple.test", password: "mot de passe du banc" };
await until("interface", () => fetch(`${ADMIN}/api/health`).then((r) => r.ok, () => false));
await api("POST", "/api/setup", { token: process.env.SETUP_TOKEN, ...account });
csrf = (await api("POST", "/api/login", account)).csrf;
const host = { tls: "internal", forceHttps: true, enabled: true };
await api("POST", "/api/hosts", { ...host, kind: "portal", domains: ["auth.portal.test"] });
await api("POST", "/api/hosts", { ...host, kind: "proxy", domains: ["photos.site.test"], scheme: "http", targetHost: "app", targetPort: 8080, access: "members", accessPasskey: true });
await api("POST", "/api/members", { name: "alice", displayName: "Alice" });
const { url: invitation } = await api("POST", "/api/members/1/invite");

// --- Navigateur, qui reconnaît l'autorité interne ---------------------------
await until("autorité interne", () => existsSync(ROOT));
execFileSync("sh", ["-c", `mkdir -p $HOME/.pki/nssdb && certutil -d sql:$HOME/.pki/nssdb -N --empty-password && certutil -d sql:$HOME/.pki/nssdb -A -t C,, -n gw -i ${ROOT}`]);
const chromium = spawn("chromium", ["--headless=new", "--no-sandbox", "--disable-gpu", "--remote-debugging-port=9222", "--lang=fr", "--accept-lang=fr", "about:blank"], { stdio: "ignore" });
const pages = await until("Chromium", () => fetch("http://127.0.0.1:9222/json").then((r) => r.json(), () => null), 30);
const socket = new WebSocket(pages.find((p) => p.type === "page").webSocketDebuggerUrl);
await new Promise((ok) => (socket.onopen = ok));
const waiting = new Map(), problems = [];
let last = 0;
socket.onmessage = ({ data }) => {
  const m = JSON.parse(data);
  if (m.id) {
    const { ok, no } = waiting.get(m.id);
    m.error ? no(new Error(m.error.message)) : ok(m.result);
  } else if (m.method === "Runtime.exceptionThrown") problems.push(m.params.exceptionDetails.exception?.description);
  else if (m.method === "Log.entryAdded" && /Content Security Policy/.test(m.params.entry.text)) problems.push(m.params.entry.text);
};
const cdp = (method, params = {}) => new Promise((ok, no) => { waiting.set(++last, { ok, no }); socket.send(JSON.stringify({ id: last, method, params })); });
const run = async (expression) => {
  const { result, exceptionDetails } = await cdp("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true, userGesture: true });
  if (exceptionDetails) throw new Error(exceptionDetails.exception?.description);
  return result.value;
};
const text = () => run("document.body?.innerText ?? ''").catch(() => "");
const open = (url) => cdp("Page.navigate", { url });
const sees = (what) => until(what, async () => (await text()).includes(what));
const button = (name) => until(`bouton ${name}`, () => run(`(() => { const b = [...document.querySelectorAll("button")].find((b) => b.innerText === ${JSON.stringify(name)} && !b.disabled); b?.click(); return !!b; })()`).catch(() => false));
/** Capture la page et vérifie qu'elle ne déborde pas : le portail sur ordinateur et sur
 *  téléphone, l'administration sur un grand écran et dans une fenêtre étroite. */
async function shot(name) {
  for (const width of name.startsWith("admin") ? [1440, 1024] : [1280, 375]) {
    await cdp("Emulation.setDeviceMetricsOverride", { width, height: 900, deviceScaleFactor: 1, mobile: width < 700 });
    if (await run(`document.documentElement.scrollWidth > ${width}`)) problems.push(`${name} déborde à ${width} px`);
    writeFileSync(`/shots/${name}-${width}.png`, Buffer.from((await cdp("Page.captureScreenshot")).data, "base64"));
  }
}
try {
  for (const domain of ["Page", "Runtime", "Log", "WebAuthn", "Network"]) await cdp(`${domain}.enable`);
  const { authenticatorId } = await cdp("WebAuthn.addVirtualAuthenticator", { options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } });

  await open(invitation);
  await sees("Bienvenue, Alice");
  await shot("invitation");
  await button("Créer une passkey");
  await sees("Mon compte");
  await sees("Chrome, Linux");
  await shot("compte");
  console.log("invitation et création : ok");

  await button("Se déconnecter");
  // Le navigateur propose lui-même la passkey dans le champ du nom : l'authentificateur
  // virtuel accepte aussitôt, et le membre se retrouve connecté sans rien toucher.
  await sees("Mon compte");
  console.log("proposition automatique : ok");

  // Personne ne touche l'appareil : la page attend, avec ses deux moyens de connexion.
  await cdp("WebAuthn.setAutomaticPresenceSimulation", { authenticatorId, enabled: false });
  await cdp("Network.clearBrowserCookies");
  await open(SITE);
  await sees("Pour ouvrir photos.site.test");
  await shot("connexion");
  // L'appareil ne reconnaît pas la personne.
  await cdp("WebAuthn.setUserVerified", { authenticatorId, isUserVerified: false });
  await cdp("WebAuthn.setAutomaticPresenceSimulation", { authenticatorId, enabled: true });
  await button("Se connecter avec une passkey");
  await sees("Aucune passkey n’a été utilisée");
  console.log("refus de l'appareil expliqué : ok");
  await cdp("WebAuthn.setUserVerified", { authenticatorId, isUserVerified: true });
  await open(SITE);
  await sees("Remote-User: alice");
  console.log("site ouvert : ok");

  // --- Administration : chaque page des membres, puis la fiche d'un site ouverte
  // et réglée au clavier.
  const [name, value] = cookies.split("=");
  await cdp("Network.setCookie", { url: ADMIN, name, value, httpOnly: true, sameSite: "Strict" });
  await cdp("Emulation.setDeviceMetricsOverride", { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });
  await open(`${ADMIN}/#/members`);
  await sees("alice");
  await shot("admin-membres");
  await button("Ajouter un membre");
  await sees("Nouveau membre");
  await shot("admin-membre");
  await open(`${ADMIN}/?1#/directory`);
  await sees("Utiliser un annuaire LDAP");
  await run("document.querySelector('input[type=checkbox]').click()");
  await sees("Partir d’un modèle");
  await shot("admin-annuaire");
  await open(`${ADMIN}/?2#/hosts`);
  await sees("photos.site.test");
  /** Avance avec Tab jusqu'au bouton label (sur la ligne du site row), puis valide. */
  const press = async (label, row = "") => {
    const key = (key, code, more) => Promise.all(["keyDown", "keyUp"].map((type) => cdp("Input.dispatchKeyEvent", { type, key, code: key, windowsVirtualKeyCode: code, ...more })));
    for (let i = 0; !(await run(`(() => { const e = document.activeElement; return e.innerText.trim() === ${JSON.stringify(label)} && (e.closest("tr, li, article")?.innerText ?? "").includes(${JSON.stringify(row)}); })()`)); i++) {
      if (i > 80) throw new Error(`${label} hors de portée du clavier`);
      await key("Tab", 9);
    }
    await key("Enter", 13, { text: "\r" });
  };
  await press("Modifier", "photos.site.test");
  await sees("Détails");
  await press("Accès");
  await sees("Exiger une passkey");
  await shot("admin-acces");
  console.log("administration, au clavier aussi : ok");

  // --- Requêtes et statistiques, avec un peu de trafic.
  const hit = (path) => new Promise((ok, no) => request({ host: "photos.site.test", path, rejectUnauthorized: false, headers: { "User-Agent": "robot <b>curieux</b>" } }, (r) => r.resume().on("end", ok)).on("error", no).end());
  for (let i = 0; i < 30; i++) await hit(`/dossier-${i}/un-chemin-assez-long-pour-ne-pas-tenir-sur-un-telephone/index.html?jeton=secret`);
  await until("requêtes enregistrées", async () => (await api("GET", "/api/requests?text=dossier-29")).requests.length);
  await open(`${ADMIN}/?3#/requests`);
  await sees("Connexion demandée");
  await sees("jeton=…");
  if ((await text()).includes("secret")) problems.push("valeur d'un paramètre affichée");
  await sees("Plus de 5");
  await shot("admin-requetes");
  await press("GET /dossier-29/un-chemin-assez-long-pour-ne-pas-tenir-sur-un-telephone/index.html?jeton=…");
  await sees("réservé aux membres");
  await shot("admin-requete");
  await run("scrollTo(0, 0)"); // plus bas, le direct attend la fin de la lecture
  await button("Suivre en direct");
  await hit("/en-direct");
  await sees("/en-direct");
  await button("Réglages");
  await sees("Effacer la fin des adresses");
  await shot("admin-journal");
  await open(`${ADMIN}/?4#/stats`);
  await sees("Navigateurs et robots");
  await shot("admin-statistiques");
  await run("document.querySelector('.tops').scrollIntoView()");
  await shot("admin-classements");
  await open(`${ADMIN}/?5#/`);
  await sees("Sites les plus demandés");
  await shot("admin-tableau");
  await cdp("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: "dark" }] });
  await shot("admin-tableau-sombre");
  await cdp("Emulation.setEmulatedMedia", { features: [] });
  console.log("requêtes, direct et statistiques : ok");

  // --- Requêtes signalées : une caméra qui insiste, et un robot qui essaie tout.
  const guarded = { kind: "proxy", scheme: "http", targetHost: "app", targetPort: 8080, tls: "none", enabled: true };
  await api("POST", "/api/hosts", { ...guarded, domains: ["camera.site.test"], waf: "observe" });
  await api("POST", "/api/hosts", { ...guarded, domains: ["blog.site.test"], waf: "block" });
  const send = (name, path, type, body) => new Promise((ok, no) => plain({ host: "gatewarden", path, method: body ? "POST" : "GET",
    headers: { Host: name, "User-Agent": "essai", Accept: "*/*", ...(type && { "Content-Type": type }) } }, (r) => r.resume().on("end", ok)).on("error", no).end(body));
  const attacks = ["/?q=1%27%20OR%20%271%27=%271", "/?q=%3Cscript%3Ealert(1)%3C/script%3E", "/?f=../../../etc/passwd", "/?c=;cat%20/etc/passwd"];
  for (let i = 0; i < 40; i++) await send("blog.site.test", `/page-${i % 28}${attacks[i % 4]}`);
  for (let i = 0; i < 24; i++) await send("camera.site.test", "/api/envoi.php?cle=secret", "image/jpeg", Buffer.from(Array.from({ length: 40_000 }, (_, n) => (n * n * 31 + n * i * 7 + (n >> 3)) & 255)));
  await until("requêtes signalées", async () => (await api("GET", "/api/security/events")).length === 64);
  await open(`${ADMIN}/?6#/security`);
  await sees("/api/envoi.php");
  await shot("admin-securite");
  await press("camera.site.test\n/api/envoi.php");
  await sees("sans écarter de règle");
  await shot("admin-securite-detail");
  if ((await text()).includes("secret")) problems.push("valeur d'un paramètre affichée");
  console.log("requêtes signalées, au clavier aussi : ok");

  // La page d'un visiteur bloqué, sur ordinateur et sur téléphone.
  await open("http://blog.site.test/?q=%3Cscript%3Ealert(1)%3C/script%3E");
  await sees("Requête bloquée");
  await shot("bloque");
  await cdp("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: "dark" }] });
  await shot("bloque-sombre");
  await cdp("Emulation.setEmulatedMedia", { features: [] });
  console.log("page de refus : ok");

  // --- CrowdSec n'est pas sur ce banc : ses réponses sont imitées, pour la mise en page.
  const reasons = ["crowdsecurity/http-probing", "crowdsecurity/http-crawl-non_statics", "crowdsecurity/CVE-2017-9841", "crowdsecurity/http-bad-user-agent"];
  const bans = Array.from({ length: 45 }, (_, i) => ({ address: i % 9 ? `198.51.100.${i}` : `2001:db8:85a3:8d3:1319:8a2e:370:${7000 + i}`, reason: reasons[(i * i) % 4], until: Date.now() / 1000 + 9000 }));
  const { identifier } = await cdp("Page.addScriptToEvaluateOnNewDocument", { source: `{ const real = fetch; window.fetch = async (path, o) => {
    if (path === "/api/security/bans") return new Response(${JSON.stringify(JSON.stringify([...bans, { ...bans[0], reason: "manual ban" }]))});
    const r = await real(path, o);
    return path === "/api/security/status" ? new Response(JSON.stringify({ ...await r.json(), crowdsec: { state: "ok", protected: 1, active: 15234, populated: true, sharedAddress: "" } })) : r;
  }; }` });
  await open(`${ADMIN}/?7#/security`);
  await sees("Adresses bannies ici");
  await press("2001:db8:85a3:8d3:1319:8a2e:370:7000");
  await sees("cscli decisions delete");
  await sees("/page-11/"); // la liste du dessus, qui pousserait celle-ci
  await run("document.querySelector('h2.next').scrollIntoView()");
  await shot("admin-crowdsec");
  // Autorisée pour toujours, l'adresse rejoint la liste du bas.
  await button("Toujours autoriser");
  await sees("Retirer");
  await run("document.querySelector('.allowed').scrollIntoView()");
  if (await run("(() => { const p = document.querySelector('.allowed'); return p.scrollWidth > p.clientWidth; })()")) problems.push("adresses autorisées hors du cadre");
  await shot("admin-adresses-autorisees");
  await cdp("Page.removeScriptToEvaluateOnNewDocument", { identifier });
  console.log("adresses bannies, au clavier aussi : ok");

  // --- Connecteur : créé, lancé avec le fichier affiché, puis employé par un site.
  /** Coche au clavier la case nommée label. */
  const focusCheck = async (label) => {
    await run(`[...document.querySelectorAll("label.check")].find((l) => l.innerText.trim() === ${JSON.stringify(label)}).querySelector("input").focus()`);
    for (const type of ["keyDown", "keyUp"]) await cdp("Input.dispatchKeyEvent", { type, key: " ", code: "Space", windowsVirtualKeyCode: 32, text: type === "keyDown" ? " " : undefined });
  };
  const fill = (selector, value) => run(`(() => { const e = document.querySelector(${JSON.stringify(selector)}); e.value = ${JSON.stringify(value)}; e.dispatchEvent(new Event("input", { bubbles: true })); e.dispatchEvent(new Event("change", { bubbles: true })); })()`);
  await open(`${ADMIN}/?6#/connectors`);
  await sees("Aucun connecteur");
  await press("Ajouter un connecteur");
  await fill("#name", "maison");
  await fill("#endpoint", "gatewarden");
  await shot("admin-connecteur");
  await button("Créer");
  await sees("Lancez le connecteur");
  await sees("Pas encore connecté");
  await shot("admin-connecteur-fichier");
  await press("Hôtes proxy"); // depuis les boutons, le clavier fait le tour de la page
  await sees("Quitter quand même");
  await shot("admin-connecteur-quitter");
  await button("Annuler");
  await run("location.hash = '#/hosts'"); // comme le bouton Précédent
  await sees("Quitter quand même");
  await button("Annuler");
  await sees("Lancez le connecteur");
  const token = /GATEWARDEN_TOKEN: (\S+)/.exec(await run("document.querySelector('#compose').value"))[1];
  writeFileSync("/handed/token", token);
  await until("connecteur connecté", async () => !(await text()).includes("Pas encore connecté") && (await text()).includes("Connecté"), 40);
  await button("Fermer");
  await button("Quitter quand même");
  await open(`${ADMIN}/?7#/hosts`);
  await sees("photos.site.test");
  await press("Modifier", "photos.site.test");
  await sees("Où est la cible ?");
  await run(`(() => { const e = document.querySelector("#connectorId"); e.selectedIndex = 1; e.dispatchEvent(new Event("change", { bubbles: true })); })()`);
  await fill("#targetPort", "9");
  await press("Essayer");
  await sees("rien n’écoute sur ce port");
  await fill("#targetPort", "8080");
  await press("Essayer");
  await sees("La cible répond.");
  await shot("admin-cible");
  await button("Enregistrer");
  await sees("par maison");
  await shot("admin-sites");
  await open(`${ADMIN}/?8#/connectors`);
  await sees("photos.site.test");
  await shot("admin-connecteurs");
  await open(`${ADMIN}/?9#/streams`); // aucun port publié ici : le mode d'emploi
  await sees("Aucun port n’est ouvert");
  await shot("admin-streams-fermes");
  console.log("connecteur, au clavier aussi : ok");

  // Domaine en 404 : textes, aperçu, puis page à soi, et ce qu'en voit un visiteur.
  await open(`${ADMIN}/?10#/notfound`);
  await button("Ajouter un domaine");
  await sees("Page affichée");
  await fill("#domains", "ferme.site.test");
  await run(`(() => { const e = document.querySelector("#tls"); e.value = "none"; e.dispatchEvent(new Event("change", { bubbles: true })); })()`);
  const shown = (what) => until(`aperçu : ${what}`, () => run(`document.querySelector("iframe.preview").srcdoc.includes(${JSON.stringify(what)})`));
  await shown("Page not found");
  await shot("admin-404");
  await fill("#pageTitle", "Site fermé pour travaux");
  await fill("#pageMessage", "Réouverture en mai.");
  await shown("Site fermé pour travaux");
  await run(`(() => { const e = document.querySelector("#page"); e.value = "own"; e.dispatchEvent(new Event("change", { bubbles: true })); })()`);
  await until("modèle", () => run(`document.querySelector("#pageHtml")?.value.includes("Réouverture en mai.")`));
  await run(`document.querySelector("iframe.preview").scrollIntoView({ block: "end" })`);
  await shot("admin-404-html");
  await button("Enregistrer");
  await until("fiche enregistrée", async () => !(await run(`!!document.querySelector("#pageHtml")`)));
  await open("http://ferme.site.test/");
  await sees("Réouverture en mai.");
  await shot("ferme");
  console.log("page d'un domaine en 404 : ok");

  // Supervision : activée, le jeton est montré avec les adresses à lire.
  await cdp("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false }); // sinon, changer de taille annule le défilement
  await open(`${ADMIN}/?10b#/alerts`);
  await sees("Comment vous prévenir");
  await sees("La supervision est désactivée.");
  await button("Activer la supervision");
  await sees("il ne sera plus affiché");
  await run(`document.querySelector("[aria-label='Jeton de supervision']").textContent = "jeton-d-exemple"; document.querySelector("[aria-label='Jeton de supervision']").scrollIntoView({ block: "center" })`);
  await shot("admin-supervision");
  console.log("supervision : ok");

  // Alertes : l'état, puis chaque moyen d'envoi ouvert, et un essai qui échoue.
  await open(`${ADMIN}/?11#/alerts`);
  await sees("Aucun problème en cours.");
  await sees("Personne n’est prévenu");
  await shot("admin-alertes");
  for (const name of ["Par e-mail", "Par ntfy, sur téléphone", "Par webhook", "Signe de vie"]) await focusCheck(name);
  await fill("[id='email.host']", "app");
  await fill("[id='email.from']", "gatewarden@exemple.test");
  await fill("[id='email.to']", "essai@exemple.test");
  await button("Envoyer un essai");
  await sees("Connexion refusée : rien n’écoute sur ce port");
  await run(`document.querySelector("#alert-channels").scrollIntoView()`);
  await shot("admin-alertes-reglages");
  await cdp("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: "dark" }] });
  await run(`document.querySelector("#alert-what").scrollIntoView()`);
  await shot("admin-alertes-sombre");
  await cdp("Emulation.setEmulatedMedia", { features: [] });
  console.log("alertes : ok");

  // Sauvegardes automatiques : réglées vers le dossier monté, faites, listées, téléchargées.
  await open(`${ADMIN}/?12#/backup`);
  await sees("Aucune destination activée");
  for (const name of ["SFTP (comme scp)", "Stockage S3", "WebDAV"]) await focusCheck(name);
  await button("Créer la clé de Gatewarden");
  await until("clé de Gatewarden", () => run(`document.querySelector("[id='sftp.publicKey']")?.value.startsWith("ssh-ed25519 ")`));
  await shot("admin-sauvegarde-reglages");
  await run(`document.querySelector("[id='s3.endpoint']").scrollIntoView()`);
  await shot("admin-sauvegarde-s3");
  for (const name of ["SFTP (comme scp)", "Stockage S3", "WebDAV", "Dossier de la machine"]) await focusCheck(name);
  await press("Essayer");
  await sees("Fichier d’essai écrit, relu et effacé.");
  await fill("#passphrase", "phrase secrète du banc");
  await fill("#passphrase-again", "phrase secrète du banc");
  await fill("#auto-account", account.password);
  await run(`document.querySelector("#hour").scrollIntoView()`);
  await shot("admin-sauvegarde-quand");
  await press("Enregistrer");
  await sees("Une première copie part d’ici quelques minutes.");
  await press("Sauvegarder maintenant");
  await until("première sauvegarde", () => run(`[...document.querySelectorAll(".auto td .ok")].length === 1`), 30);
  await press("Voir les copies");
  await sees("Pour restaurer, téléchargez une copie");
  await run(`document.querySelector("#auto-title").scrollIntoView()`);
  await shot("admin-sauvegarde");
  await cdp("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: "dark" }] });
  await shot("admin-sauvegarde-sombre");
  await cdp("Emulation.setEmulatedMedia", { features: [] });
  console.log("sauvegardes automatiques, au clavier aussi : ok");

  // Double authentification : activée en lisant le QR code à l'écran, puis connexion avec.
  /** Code du téléphone, period périodes de 30 secondes plus tard. */
  const totp = (secret, period = 0) => {
    const bits = [...secret].map((c) => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c).toString(2).padStart(5, "0")).join("");
    const counter = Buffer.alloc(8);
    counter.writeBigInt64BE(BigInt(Math.floor(Date.now() / 30000) + period));
    const sum = createHmac("sha1", Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)))).update(counter).digest();
    return String((sum.readUInt32BE(sum[19] & 15) & 0x7fffffff) % 1e6).padStart(6, "0");
  };
  /** Tape au clavier dans le champ qui l'a, puis valide. */
  const type = async (value) => {
    await cdp("Input.insertText", { text: value });
    for (const type of ["keyDown", "keyUp"]) await cdp("Input.dispatchKeyEvent", { type, key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, text: type === "keyDown" ? "\r" : undefined });
  };
  const focus = (selector) => until(selector, () => run(`(document.querySelector(${JSON.stringify(selector)})?.focus(), document.activeElement?.matches(${JSON.stringify(selector)}))`));
  const holds = (selector) => until(`clavier dans ${selector}`, () => run(`!!document.activeElement?.matches(${JSON.stringify(selector)})`));
  /** Lit le QR code sur l'image de la page, comme le ferait un téléphone. */
  const scan = async () => {
    await run("document.querySelector('.qr').scrollIntoView({ block: 'center' })");
    writeFileSync("/tmp/qr.png", Buffer.from((await cdp("Page.captureScreenshot")).data, "base64"));
    return execFileSync("zbarimg", ["-q", "--raw", "/tmp/qr.png"]).toString().trim();
  };
  await cdp("Emulation.setDeviceMetricsOverride", { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });
  await open(`${ADMIN}/?13#/`);
  await sees("L’administration est ouverte au réseau, et votre mot de passe suffit");
  await open(`${ADMIN}/?14#/account`);
  await sees("Un mot de passe volé ne suffira plus");
  await shot("admin-compte");
  await focus("#factor-password");
  await type(account.password);
  await holds("#first-code");
  await shot("admin-double-qr");
  const uri = new URL(await scan());
  const secret = uri.searchParams.get("secret");
  if (uri.protocol !== "otpauth:" || !decodeURIComponent(uri.pathname).endsWith(`Gatewarden:${account.email}`)) throw new Error(`QR code : ${uri}`);
  if ((await run("document.querySelector('.key').textContent")).replaceAll(" ", "") !== secret) throw new Error("clé affichée différente du QR code");
  await cdp("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: "dark" }] });
  if (await scan() !== String(uri)) throw new Error("QR code illisible en thème sombre");
  await shot("admin-double-qr-sombre");
  await cdp("Emulation.setEmulatedMedia", { features: [] });
  await focus("#first-code");
  await type("000000");
  await sees("Heure du serveur");
  await run("document.querySelector('#first-code').select()");
  await type(totp(secret));
  await sees("Vos codes de secours");
  const recovery = (await run("document.querySelector('#recovery-codes').value")).split("\n");
  await shot("admin-double-codes");
  await run("location.hash = '#/hosts'"); // la page retient tant que les codes ne sont pas notés
  await sees("puis cochez cette case");
  await focusCheck("J’ai noté ces codes");
  await press("Terminer");
  await sees("Codes de secours restants : 10");
  await shot("admin-double-active");

  await button("Se déconnecter");
  await focus("#email");
  await cdp("Input.insertText", { text: account.email });
  await focus("#password");
  await type(account.password);
  await holds("#code");
  await shot("admin-double-connexion");
  await type(totp(secret, 1)); // celui de l'activation a servi ; le suivant est admis en avance
  await sees("Se déconnecter");
  await open(`${ADMIN}/?15#/users`);
  await sees("Double authentification de tous");
  await shot("admin-utilisateurs");
  await press("L’exiger de tous");
  await holds("#confirm");
  await cdp("Input.insertText", { text: account.password });
  await press("Utiliser un code de secours");
  await holds("#confirm-code");
  await cdp("Input.insertText", { text: recovery[0] });
  await shot("admin-double-confirmation");
  await press("L’exiger de tous");
  await sees("Exigée de tous les administrateurs.");
  console.log("double authentification, QR code relu et clavier : ok");

  if (problems.length) throw new Error(problems.join("\n"));
  console.log("aucune erreur de script ni de politique de contenu");
} catch (e) {
  console.error(e, "\npage :", await run("location.href"), "\n", await text(), "\n", problems);
  process.exitCode = 1;
  await shot("echec").catch(() => {});
}
chromium.kill();
socket.close();
