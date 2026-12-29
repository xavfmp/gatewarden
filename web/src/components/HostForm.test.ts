/** Formulaire d'hôte : erreurs au bon endroit, saisie conservée. */
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/svelte";
import { afterEach, describe, expect, it, vi } from "vitest";
import { setLocale } from "../lib/i18n";
import HostForm from "./HostForm.svelte";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

/** Affiche le formulaire, remplit domaine et cible, et enregistre. */
async function submit(status: number, body: unknown) {
  setLocale("fr");
  const spy = vi.fn().mockResolvedValue(new Response(JSON.stringify(body), { status }));
  vi.stubGlobal("fetch", spy);
  const onsaved = vi.fn();
  render(HostForm, { props: { host: null, onsaved, oncancel: () => {} } });
  await fireEvent.input(screen.getByLabelText("Noms de domaine"), { target: { value: "a.fr, b.fr" } });
  await fireEvent.input(screen.getByLabelText("Adresse de la cible"), { target: { value: "app" } });
  await fireEvent.click(screen.getByRole("button", { name: "Enregistrer" }));
  return { spy, onsaved };
}

describe("HostForm", () => {
  it("ouvre la page DNS à part, sans perdre la saisie", async () => {
    setLocale("fr");
    render(HostForm, { props: { host: null, onsaved: () => {}, oncancel: () => {} } });
    await fireEvent.click(screen.getByRole("tab", { name: "SSL" }));
    expect(screen.getByRole("link", { name: "DNS" }).getAttribute("target")).toBe("_blank");
  });

  it("propose la validation DNS avec Let's Encrypt, et l'oublie sinon", async () => {
    setLocale("fr");
    const spy = vi.fn().mockImplementation(async () => new Response("{}", { status: 201 }));
    vi.stubGlobal("fetch", spy);
    const accounts = [{ id: 4, name: "Mon OVH", provider: "ovh", values: {}, secretsSet: [] }];
    render(HostForm, { props: { host: null, accounts, onsaved: () => {}, oncancel: () => {} } });
    await fireEvent.input(screen.getByLabelText("Noms de domaine"), { target: { value: "*.a.fr" } });
    await fireEvent.click(screen.getByRole("tab", { name: "SSL" }));
    const validation = screen.getByLabelText("Validation du certificat") as HTMLSelectElement;
    validation.selectedIndex = 1;
    await fireEvent.change(validation);
    await fireEvent.click(screen.getByRole("button", { name: "Enregistrer" }));
    await waitFor(() => expect(JSON.parse(spy.mock.calls[0][1].body).dnsAccountId).toBe(4));
    await fireEvent.change(screen.getByLabelText("Certificat"), { target: { value: "internal" } });
    expect(screen.queryByLabelText("Validation du certificat")).toBeNull();
    await fireEvent.click(screen.getByRole("button", { name: "Enregistrer" }));
    await waitFor(() => expect(JSON.parse(spy.mock.calls[1][1].body).dnsAccountId).toBeNull());
  });

  it("envoie la saisie puis signale l'enregistrement", async () => {
    const { spy, onsaved } = await submit(201, { id: 1 });
    await waitFor(() => expect(onsaved).toHaveBeenCalled());
    const sent = JSON.parse(spy.mock.calls[0][1].body);
    expect(sent.domains).toEqual(["a.fr", "b.fr"]);
    expect(sent.targetPort).toBe(80);
    expect(sent.tls).toBe("acme");
  });

  it("affiche l'erreur sous le champ et garde la saisie", async () => {
    const { onsaved } = await submit(422, { error: "validation", fields: [{ field: "domains", code: "invalid_domain" }] });
    const field = screen.getByLabelText("Noms de domaine") as HTMLInputElement;
    await waitFor(() => expect(field.getAttribute("aria-invalid")).toBe("true"));
    const id = field.getAttribute("aria-describedby")!;
    expect(document.getElementById(id)!.textContent).toContain("Nom de domaine non valide");
    expect(field.value).toBe("a.fr, b.fr");
    expect(onsaved).not.toHaveBeenCalled();
  });

  it("propose les certificats importés avec leur échéance, et n'envoie le choix qu'en mode importé", async () => {
    setLocale("fr");
    const spy = vi.fn().mockImplementation(async () => new Response("{}", { status: 201 }));
    vi.stubGlobal("fetch", spy);
    const certificates = [{ id: 7, name: "Joker", names: ["*.a.fr"], issuer: "CA", notAfter: 1_900_000_000, state: "valid" as const, hosts: [] }];
    render(HostForm, { props: { host: null, certificates, onsaved: () => {}, oncancel: () => {} } });
    await fireEvent.click(screen.getByRole("tab", { name: "SSL" }));
    await fireEvent.change(screen.getByLabelText("Certificat"), { target: { value: "custom" } });
    const choice = screen.getByLabelText("Certificat à utiliser") as HTMLSelectElement;
    expect(choice.options[1].textContent).toMatch(/Joker.*2030/);
    choice.selectedIndex = 1;
    await fireEvent.change(choice);
    await fireEvent.click(screen.getByRole("button", { name: "Enregistrer" }));
    await waitFor(() => expect(JSON.parse(spy.mock.calls[0][1].body)).toMatchObject({ tls: "custom", certificateId: 7, dnsAccountId: null }));
    await fireEvent.change(screen.getByLabelText("Certificat"), { target: { value: "internal" } });
    await fireEvent.click(screen.getByRole("button", { name: "Enregistrer" }));
    await waitFor(() => expect(JSON.parse(spy.mock.calls[1][1].body).certificateId).toBeNull());
  });

  it("une redirection demande une adresse, un code et le sort du chemin, pas de cible", async () => {
    setLocale("fr");
    const spy = vi.fn().mockImplementation(async () =>
      new Response(JSON.stringify({ error: "validation", fields: [{ field: "redirectUrl", code: "redirect_loop" }] }), { status: 422 }));
    vi.stubGlobal("fetch", spy);
    render(HostForm, { props: { kind: "redirect", host: null, onsaved: () => {}, oncancel: () => {} } });
    expect(screen.queryByLabelText("Adresse de la cible")).toBeNull();
    await fireEvent.input(screen.getByLabelText("Noms de domaine"), { target: { value: "a.fr" } });
    const url = screen.getByLabelText("Rediriger vers") as HTMLInputElement;
    await fireEvent.input(url, { target: { value: "https://a.fr" } });
    await fireEvent.change(screen.getByLabelText("Type de redirection"), { target: { value: "302" } });
    expect((screen.getByLabelText("Conserver le chemin demandé") as HTMLInputElement).checked).toBe(true);
    await fireEvent.click(screen.getByRole("tab", { name: "SSL" }));
    expect(screen.getByLabelText("Certificat")).toBeTruthy();
    await fireEvent.click(screen.getByRole("button", { name: "Enregistrer" }));
    await waitFor(() => expect(url.getAttribute("aria-invalid")).toBe("true"));
    expect(document.getElementById(url.getAttribute("aria-describedby")!)!.textContent).toContain("boucle");
    const sent = JSON.parse(spy.mock.calls[0][1].body);
    expect(sent).toMatchObject({ kind: "redirect", redirectUrl: "https://a.fr", redirectCode: 302, keepPath: true });
  });

  it("un hôte 404 ne demande que ses noms", () => {
    setLocale("fr");
    render(HostForm, { props: { kind: "notfound", host: null, onsaved: () => {}, oncancel: () => {} } });
    expect(screen.getByLabelText("Noms de domaine")).toBeTruthy();
    expect(screen.queryByLabelText("Adresse de la cible")).toBeNull();
    expect(screen.queryByLabelText("Rediriger vers")).toBeNull();
    expect(screen.getByRole("tab", { name: "SSL" })).toBeTruthy();
  });

  it("personnalise la page d'un domaine en 404, à partir du modèle", async () => {
    setLocale("fr");
    const spy = vi.fn().mockImplementation(async (url: string, { body }: { body: string }) => {
      const sent = JSON.parse(body);
      return new Response(JSON.stringify(url.endsWith("/page") ? { html: sent.pageHtml || `<h1>${sent.pageTitle}</h1>` } : {}), { status: 200 });
    });
    vi.stubGlobal("fetch", spy);
    render(HostForm, { props: { kind: "notfound", host: null, onsaved: () => {}, oncancel: () => {} } });
    await fireEvent.input(screen.getByLabelText("Titre"), { target: { value: "Fermé" } });
    const frame = screen.getByTitle("Aperçu");
    expect(frame.getAttribute("sandbox")).toBe(""); // ni scripts ni accès à l'interface
    await waitFor(() => expect(frame.getAttribute("srcdoc")).toBe("<h1>Fermé</h1>"));

    const choice = screen.getByLabelText("Page affichée");
    await fireEvent.change(choice, { target: { value: "own" } });
    const code = (await screen.findByLabelText("Code HTML")) as HTMLTextAreaElement;
    expect(code.value).toBe("<h1>Fermé</h1>");
    await fireEvent.input(code, { target: { value: "<p>à moi" } });

    // Un aller-retour garde la page écrite ; seule celle choisie est enregistrée.
    await fireEvent.change(choice, { target: { value: "base" } });
    await fireEvent.click(screen.getByRole("button", { name: "Enregistrer" }));
    const saved = () => spy.mock.calls.filter(([url]) => url === "/api/hosts").map(([, init]) => JSON.parse(init.body));
    await waitFor(() => expect(saved()).toHaveLength(1));
    expect(saved()[0]).toMatchObject({ pageTitle: "Fermé", pageHtml: "" });
    await fireEvent.change(choice, { target: { value: "own" } });
    expect(((await screen.findByLabelText("Code HTML")) as HTMLTextAreaElement).value).toBe("<p>à moi");
  });

  it("montre le détail d'une configuration refusée", async () => {
    await submit(422, { error: "config_rejected", detail: "listen tcp :443: bind refusé" });
    await waitFor(() => expect(screen.getByRole("alert").textContent).toContain("bind refusé"));
  });

  it("règle la protection du site dans son onglet, sans détails inutiles", async () => {
    setLocale("fr");
    const spy = vi.fn().mockImplementation(async () =>
      new Response(JSON.stringify({ error: "validation", fields: [{ field: "wafBodyMib", code: "invalid_size" }] }), { status: 422 }));
    vi.stubGlobal("fetch", spy);
    render(HostForm, { props: { host: null, onsaved: () => {}, oncancel: () => {} } });
    const tab = screen.getByRole("tab", { name: "Sécurité" });
    await fireEvent.click(tab);
    expect(screen.queryByLabelText("Taille maximale des données (Mio)")).toBeNull();
    await fireEvent.change(screen.getByLabelText("Pare-feu applicatif (WAF)"), { target: { value: "block" } });
    const size = screen.getByLabelText("Taille maximale des données (Mio)") as HTMLInputElement;
    expect(size.value).toBe("1");
    await fireEvent.input(size, { target: { value: "99" } });
    await fireEvent.input(screen.getByLabelText("Règles écartées"), { target: { value: "942100, 920350" } });
    await fireEvent.input(screen.getByLabelText("Chemins sans pare-feu"), { target: { value: " /seafhttp/\n\n/envoi/ " } });
    await fireEvent.click(screen.getByLabelText("Autoriser PUT, PATCH et DELETE"));
    await fireEvent.click(screen.getByRole("tab", { name: "Détails" }));
    await fireEvent.click(screen.getByRole("button", { name: "Enregistrer" }));
    await waitFor(() => expect(size.getAttribute("aria-invalid")).toBe("true"));
    expect(tab.getAttribute("aria-selected")).toBe("true");
    expect(size.value).toBe("99");
    expect(JSON.parse(spy.mock.calls[0][1].body)).toMatchObject({ waf: "block", wafBodyMib: 99, wafFileMib: 100, wafMethods: true, wafBinary: false, wafExclusions: [942100, 920350], wafPaths: ["/seafhttp/", "/envoi/"] });
  });

  it("propose les chemins ignorés par CrowdSec une fois CrowdSec coché", async () => {
    setLocale("fr");
    const spy = vi.fn(async (_: string, _init: RequestInit) => new Response("{}"));
    vi.stubGlobal("fetch", spy);
    const host = { id: 1, kind: "proxy", domains: ["a.fr"], scheme: "http", targetHost: "x", targetPort: 80, tls: "none", enabled: true, version: 1, waf: "off", crowdsec: false, crowdsecPaths: ["/blocs/"] };
    render(HostForm, { props: { host: host as never, onsaved: () => {}, oncancel: () => {} } });
    await fireEvent.click(screen.getByRole("tab", { name: "Sécurité" }));
    expect(screen.queryByLabelText("Chemins ignorés par CrowdSec")).toBeNull();
    await fireEvent.click(screen.getByLabelText("Refuser les adresses bannies par CrowdSec"));
    const paths = screen.getByLabelText("Chemins ignorés par CrowdSec") as HTMLTextAreaElement;
    expect(paths.value).toBe("/blocs/");
    await fireEvent.input(paths, { target: { value: "/blocs/\n /seafhttp/ " } });
    await fireEvent.click(screen.getByRole("button", { name: "Enregistrer" }));
    const sent = await waitFor(() => { const c = spy.mock.calls.find(([, i]) => i.method === "PUT"); expect(c).toBeTruthy(); return c!; });
    expect(JSON.parse(String(sent[1].body))).toMatchObject({ crowdsec: true, crowdsecPaths: ["/blocs/", "/seafhttp/"] });
  });

  it.each([["proxy", true], ["portal", false]] as const)("garder les valeurs des paramètres : %s, %s", async (kind, offered) => {
    setLocale("fr");
    render(HostForm, { props: { kind, host: null, onsaved: () => {}, oncancel: () => {} } });
    const level = screen.getByLabelText("Requêtes gardées") as HTMLSelectElement;
    expect(level.value).toBe("full");
    expect([...level.options].some((o) => o.value === "values")).toBe(offered);
    if (!offered) return;
    await fireEvent.change(level, { target: { value: "values" } });
    expect(screen.getByText(/peuvent contenir des jetons/)).toBeTruthy();
  });

  it("une redirection n'a pas d'onglet Sécurité", () => {
    setLocale("fr");
    render(HostForm, { props: { kind: "redirect", host: null, onsaved: () => {}, oncancel: () => {} } });
    expect(screen.queryByRole("tab", { name: "Sécurité" })).toBeNull();
  });

  it("CrowdSec se coche s'il est réglé, et se décoche toujours", async () => {
    setLocale("fr");
    const label = "Refuser les adresses bannies par CrowdSec";
    const props = { onsaved: () => {}, oncancel: () => {} };
    render(HostForm, { props: { ...props, host: null, crowdsec: false } });
    await fireEvent.click(screen.getByRole("tab", { name: "Sécurité" }));
    expect((screen.getByLabelText(label) as HTMLInputElement).disabled).toBe(true);
    cleanup();
    const host = { domains: ["a.fr"], wafExclusions: [], waf: "off", crowdsec: true } as never;
    render(HostForm, { props: { ...props, host, crowdsec: false } });
    expect((screen.getByLabelText(label) as HTMLInputElement).disabled).toBe(false);
  });

  it("montre une taille refusée même si le pare-feu est désactivé", async () => {
    setLocale("fr");
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ error: "invalid", fields: [{ field: "wafBodyMib", code: "invalid_size" }] }), { status: 422 })));
    const host = { id: 1, version: 1, kind: "proxy", domains: ["a.fr"], scheme: "http", targetHost: "app", targetPort: 80, tls: "internal", wafExclusions: [], waf: "off", wafBodyMib: 50, wafFileMib: 100, crowdsec: false, enabled: true } as never;
    render(HostForm, { props: { host, onsaved: () => {}, oncancel: () => {} } });
    await fireEvent.click(screen.getByRole("button", { name: "Enregistrer" }));
    await vi.waitFor(() => expect((screen.getByLabelText("Taille maximale des données (Mio)") as HTMLInputElement).getAttribute("aria-invalid")).toBe("true"));
    vi.unstubAllGlobals();
  });

  it("réserve un site à un groupe et à un membre, et prévient de qui n'a pas de passkey", async () => {
    setLocale("fr");
    const spy = vi.fn().mockImplementation(async () => new Response("{}", { status: 201 }));
    vi.stubGlobal("fetch", spy);
    const person = { displayName: "", email: "", source: "local" as const, enabled: true, hasPassword: true, lastLogin: 0, version: 1 };
    const members = [
      { ...person, id: 1, name: "alice", displayName: "alice", groups: ["famille"], passkeys: 1 },
      { ...person, id: 2, name: "bob", displayName: "bob", groups: ["famille"], passkeys: 0 },
      { ...person, id: 3, name: "carl", displayName: "carl", groups: ["amis"], passkeys: 0 },
    ];
    render(HostForm, { props: { host: null, members, portal: true, onsaved: () => {}, oncancel: () => {} } });
    await fireEvent.click(screen.getByRole("tab", { name: "SSL" }));
    await fireEvent.click(screen.getByLabelText("Rediriger HTTP vers HTTPS")); // retirée, puis rétablie
    await fireEvent.click(screen.getByRole("tab", { name: "Accès" }));
    expect(screen.queryByLabelText("famille")).toBeNull();
    await fireEvent.change(screen.getByLabelText("Qui peut ouvrir ce site"), { target: { value: "selected" } });
    await fireEvent.click(screen.getByLabelText("famille"));
    await fireEvent.click(screen.getByLabelText("carl"));
    await fireEvent.input(screen.getByLabelText("Autres groupes"), { target: { value: "bureau" } });
    await fireEvent.click(screen.getByLabelText("Exiger une passkey"));
    expect(screen.getByText(/Sans passkey/).textContent).toContain("bob, carl");
    await fireEvent.input(screen.getByLabelText("Chemins ouverts sans connexion"), { target: { value: "/api/\n\n /hook/ " } });
    await fireEvent.click(screen.getByRole("button", { name: "Enregistrer" }));
    await waitFor(() => expect(spy).toHaveBeenCalled());
    expect(JSON.parse(spy.mock.calls[0][1].body)).toMatchObject({
      access: "selected", accessGroups: ["famille", "bureau"], accessMembers: [3], accessPasskey: true, accessPaths: ["/api/", "/hook/"], forceHttps: true,
    });
  });

  it("dit qu'il manque la page de connexion, et ouvre l'onglet de l'erreur", async () => {
    await submit(422, { error: "validation", fields: [{ field: "access", code: "needs_portal" }] });
    const tab = screen.getByRole("tab", { name: "Accès" });
    await waitFor(() => expect(tab.getAttribute("aria-selected")).toBe("true"));
    expect(document.getElementById("error-access")!.textContent).toContain("page de connexion");
  });
});
