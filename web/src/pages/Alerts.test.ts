/** Alertes : ce qui est en cours, à qui on le dit, et ce que devient un secret. */
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { setLocale } from "../lib/i18n";
import Alerts from "./Alerts.svelte";

const blank = {
  lang: "", zone: "", off: [], ignoredHosts: [], wafThreshold: 100, version: 1,
  email: { enabled: false, host: "", port: 0, security: "", username: "", from: "", to: [] },
  ntfy: { enabled: false, server: "", topic: "" }, webhook: { enabled: false }, heartbeat: { enabled: false },
  hasPassword: false, hasToken: false, hasAuthorization: false, webhookOrigin: "", heartbeatOrigin: "", status: {},
};
const mail = { enabled: true, host: "smtp.a.fr", port: 465, security: "tls", username: "u", from: "gw@a.fr", to: ["x@b.fr", "y@b.fr"] };
const hosts = [{ id: 1, kind: "proxy", domains: ["a.fr"], enabled: true, log: "full" }, { id: 2, kind: "proxy", domains: ["b.fr"], enabled: true, log: "off" },
  { id: 3, kind: "redirect", domains: ["r.fr"], enabled: true }];
const nothing = { open: [], history: [], channels: 0 };

beforeEach(() => setLocale("fr"));
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

/** Ouvre la page ; sent contient les corps envoyés, par méthode et adresse. */
async function open(settings: object = blank, list: object = nothing, reply?: () => Response) {
  const sent: Record<string, any> = {};
  vi.stubGlobal("fetch", vi.fn().mockImplementation(async (path: string, init: RequestInit) => {
    if (init.method !== "GET") {
      const body = (sent[`${init.method} ${path}`] = JSON.parse(init.body as string));
      return reply?.() ?? new Response(JSON.stringify(init.method === "PUT" ? { ...settings, ...body, version: 2 } : { ok: true }));
    }
    return new Response(JSON.stringify(path === "/api/hosts" ? hosts : path === "/api/alerts" ? list : settings));
  }));
  render(Alerts);
  await screen.findByRole("heading", { name: "Comment vous prévenir" });
  return sent;
}
const type = (label: string | RegExp, value: string) => fireEvent.input(screen.getByLabelText(label), { target: { value } });
const save = () => fireEvent.click(screen.getByRole("button", { name: "Enregistrer" }));

describe("Alerts", () => {
  it("montre ce qui est en cours et ce qui est réglé, et prévient que personne ne l'est", async () => {
    await open(blank, { channels: 0,
      open: [{ id: 1, kind: "target", subject: "a.fr", count: 0, detail: "refused", unstable: true, since: 1800000000, ended: 0 }, { id: 3, kind: "disk", subject: "", count: 100, detail: "", unstable: false, since: 1800000000, ended: 0 }],
      history: [{ id: 2, kind: "waf", subject: "b.fr", count: 1200, detail: "", unstable: false, since: 1800000000, ended: 1800005400 }] });
    const current = within(screen.getByRole("heading", { name: "En cours" }).parentElement!);
    expect(current.getByText("connexion refusée, instable")).toBeTruthy();
    expect(current.getByRole("row", { name: /Disque presque plein Gatewarden/ })).toBeTruthy();
    const past = within(screen.getByRole("heading", { name: "Réglés" }).parentElement!);
    expect(past.getByText(/^1\s200 en 10 minutes$/)).toBeTruthy();
    expect(past.getByText("1 h 30 min")).toBeTruthy();
    expect(screen.getByText(/Personne n’est prévenu/)).toBeTruthy();
  });

  it("ne dit rien de tel quand un envoi est activé", async () => {
    await open(blank, { ...nothing, channels: 1 });
    expect(screen.queryByText(/Personne n’est prévenu/)).toBeNull();
    expect(screen.getByText("Aucun problème en cours.")).toBeTruthy();
  });

  it("règle un e-mail : le port suit le chiffrement, les destinataires se séparent", async () => {
    const sent = await open();
    await fireEvent.click(screen.getByLabelText("Par e-mail"));
    await fireEvent.change(screen.getByLabelText("Chiffrement"), { target: { value: "starttls" } });
    expect((screen.getByLabelText("Port") as HTMLInputElement).value).toBe("587");
    expect(screen.queryByLabelText("Mot de passe")).toBeNull();
    await type("Identifiant", "u");
    await type("Mot de passe", "secret");
    await type("Destinataires", "x@b.fr, y@b.fr");
    await save();
    await screen.findByText("Enregistré");
    const body = sent["PUT /api/alerts/settings"];
    expect(body).toMatchObject({ lang: "fr", password: "secret", token: null, email: { enabled: true, port: 587, security: "starttls", to: ["x@b.fr", "y@b.fr"] } });
    expect(body.zone).toBeTruthy();
    expect((screen.getByLabelText("Mot de passe") as HTMLInputElement).value).toBe(""); // rien ne traîne à l'écran
  });

  it("garde le mot de passe enregistré, sauf vers un autre serveur", async () => {
    const sent = await open({ ...blank, email: mail, hasPassword: true });
    expect(screen.getByText("Enregistré. Laissez vide pour le conserver.")).toBeTruthy();
    await save();
    await screen.findByText("Enregistré");
    expect(sent["PUT /api/alerts/settings"].password).toBeNull();
    await type("Serveur SMTP", "autre.fr");
    expect(screen.queryByText("Enregistré. Laissez vide pour le conserver.")).toBeNull();
  });

  it("retire un jeton, ou se ravise", async () => {
    const sent = await open({ ...blank, ntfy: { enabled: true, server: "https://ntfy.sh", topic: "t" }, hasToken: true });
    await fireEvent.click(screen.getByRole("button", { name: /^Retirer/ }));
    await fireEvent.click(screen.getByRole("button", { name: "Conserver" }));
    await fireEvent.click(screen.getByRole("button", { name: /^Retirer/ }));
    await save();
    expect(sent["PUT /api/alerts/settings"].token).toBe("");
  });

  it("ne promet de garder l'en-tête que vers le même serveur, protocole compris", async () => {
    await open({ ...blank, webhook: { enabled: true }, webhookOrigin: "http://n8n.lan", hasAuthorization: true });
    const kept = () => screen.queryByText("Enregistré. Laissez vide pour le conserver.");
    expect(kept()).toBeTruthy();
    await type("Adresse à appeler", "http://n8n.lan:80/autre");
    expect(kept()).toBeTruthy();
    await type("Adresse à appeler", "https://n8n.lan/x");
    expect(kept()).toBeNull();
  });

  it("garde le clavier sur le champ après « Retirer » et « Conserver »", async () => {
    await open({ ...blank, ntfy: { enabled: true, server: "https://ntfy.sh", topic: "t" }, hasToken: true });
    const field = screen.getByLabelText("Jeton d’accès (facultatif)");
    await fireEvent.click(screen.getByRole("button", { name: /^Retirer/ }));
    expect(document.activeElement).toBe(field);
    (document.activeElement as HTMLElement).blur();
    await fireEvent.click(screen.getByRole("button", { name: "Conserver" }));
    expect(document.activeElement).toBe(field);
  });

  it("propose un sujet ntfy impossible à deviner", async () => {
    await open();
    await fireEvent.click(screen.getByLabelText("Par ntfy, sur téléphone"));
    expect((screen.getByLabelText("Sujet") as HTMLInputElement).value).toMatch(/^gatewarden-[a-z2-9]{16}$/);
  });

  it("essaie un envoi et dit la cause d'un échec, sans rien enregistrer", async () => {
    let reply = () => new Response(JSON.stringify({ error: "alert_auth", detail: "535" }), { status: 422 });
    const sent = await open({ ...blank, email: mail, hasPassword: true }, nothing, () => reply());
    await fireEvent.click(screen.getByRole("button", { name: "Envoyer un essai" }));
    expect((await screen.findByText(/refuse les identifiants/)).textContent).toContain("(535)");
    expect(sent["POST /api/alerts/test"].channel).toBe("email");
    expect(sent["PUT /api/alerts/settings"]).toBeUndefined();
    reply = () => new Response(JSON.stringify({ error: "validation", fields: [{ field: "email.from", code: "invalid_email" }] }), { status: 422 });
    await fireEvent.click(screen.getByRole("button", { name: "Envoyer un essai" }));
    await waitFor(() => expect(document.getElementById("error-email.from")).toBeTruthy());
    expect(screen.getByLabelText("Expéditeur").getAttribute("aria-invalid")).toBe("true");
    reply = () => new Response("{}");
    await fireEvent.click(screen.getByRole("button", { name: "Envoyer un essai" }));
    expect(await screen.findByText(/Essai envoyé/)).toBeTruthy();
  });

  it("rappelle qu'un envoi a échoué", async () => {
    await open({ ...blank, email: mail, status: { email: { code: "alert_timeout", at: 1800000000 } } });
    expect(screen.getByText(/Le dernier envoi a échoué/).textContent).toContain("Aucune réponse");
  });

  it("choisit ce qui alerte et les sites à laisser tranquilles", async () => {
    const sent = await open();
    expect(screen.getByText(/ni erreurs ni blocages comptés : b\.fr/)).toBeTruthy();
    expect(screen.queryByLabelText("r.fr")).toBeNull();
    await fireEvent.click(screen.getByLabelText(/^Vague de blocages/));
    await fireEvent.click(screen.getByLabelText("a.fr"));
    await save();
    expect(sent["PUT /api/alerts/settings"]).toMatchObject({ off: ["waf"], ignoredHosts: [1] });
  });
});
