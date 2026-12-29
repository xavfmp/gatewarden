/** Page Sécurité : lire un blocage et écarter la règle en cause. */
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { setLocale } from "../lib/i18n";
import Security from "./Security.svelte";

beforeEach(() => setLocale("fr"));
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const rule = { id: 942100, message: "SQL Injection Attack", target: "ARGS:q", excludable: true, excluded: false };
const blocked = { ref: "abcDEF", host: "a.fr", path: "/chercher", type: "", ip: "192.0.2.1", country: "FR", at: 1798097172, blocked: true, hostId: 3, hostVersion: 7, rules: [rule] };

const status = { waf: { protected: 1, observing: 0, blocked: 1, observed: 0, diskLow: false }, crowdsec: { state: "ok", protected: 1, active: 3, populated: true, sharedAddress: "" } };

/** Affiche la page ; answer répond aux appels, dans l'ordre pour les événements. */
function open(events: unknown[][], reply = () => new Response("{}"), hash = "") {
  let read = 0;
  const spy = vi.fn().mockImplementation(async (path: string, init: RequestInit) => {
    if (init.method === "POST") return reply();
    if (path === "/api/security/events") return new Response(JSON.stringify(events[Math.min(read++, events.length - 1)]));
    return new Response(JSON.stringify(path === "/api/security/status" ? status : []));
  });
  vi.stubGlobal("fetch", spy);
  render(Security, { hash });
  return spy;
}

/** Bouton qui ouvre la énième ligne de ce site. */
const line = async (host: string, index = 0) => (await screen.findAllByRole("button", { name: new RegExp(`^${host.replace(".", "\\.")}`) }))[index];

describe("Security", () => {
  it("montre le blocage en clair et le retrouve par sa référence", async () => {
    open([[blocked, { ...blocked, ref: "autre", host: "b.fr", blocked: false }]]);
    expect(await line("a.fr")).toBeTruthy();
    expect(screen.getAllByText("Injection SQL").length).toBe(2);
    expect(screen.getByText("Bloquée")).toBeTruthy();
    expect(screen.getByText("Observée")).toBeTruthy();
    await fireEvent.input(screen.getByRole("searchbox"), { target: { value: "abcdef" } });
    expect(screen.queryByRole("button", { name: /^b\.fr/ })).toBeNull();
    expect(await line("a.fr")).toBeTruthy();
  });

  it("rassemble les requêtes répétées, et n'en détaille qu'une fois ouvertes", async () => {
    const many = Array.from({ length: 12 }, (_, i) => ({ ...blocked, ref: `r${i}`, ip: i ? "192.0.2.1" : "192.0.2.2", rules: i ? [rule, { ...rule, id: 942190 }] : [rule] }));
    open([[...many, { ...blocked, ref: "vu", blocked: false }]]);
    const button = await line("a.fr", 0);
    expect(document.querySelectorAll(".signals > tbody > tr").length).toBe(2); // bloquées d'un côté, observées de l'autre
    const row = button.closest("tr")!;
    expect(row.textContent).toContain("12");
    expect(row.textContent).toContain("2 adresses");
    expect(screen.queryByText("942190")).toBeNull();
    await fireEvent.click(button);
    expect(screen.getByText("942190").closest("tr")!.textContent).toContain("11");
    expect(screen.getByRole("link", { name: /Référence r4$/ })).toBeTruthy();
    expect(screen.queryByRole("link", { name: /Référence r5$/ })).toBeNull();
    expect(screen.getByText(/5 dernières requêtes sur 12/)).toBeTruthy();
    await fireEvent.click(button);
    expect(screen.queryByText("942190")).toBeNull();
  });

  it("trie les bloquées des observées, et montre le reste sur demande", async () => {
    open([[...Array.from({ length: 30 }, (_, i) => ({ ...blocked, ref: `r${i}`, path: `/p${i}` })), { ...blocked, ref: "vu", host: "b.fr", blocked: false }]]);
    const lines = () => document.querySelectorAll(".signals > tbody > tr").length;
    await line("a.fr", 0);
    expect(lines()).toBe(10);
    await fireEvent.click(screen.getByRole("button", { name: "Afficher plus (21)" }));
    expect(lines()).toBe(20);
    await fireEvent.click(screen.getByRole("button", { name: "Observées" }));
    expect(lines()).toBe(1);
  });

  it("ouvre d'office la requête donnée par l'adresse de la page", async () => {
    open([[blocked, { ...blocked, ref: "autre", path: "/b" }]], undefined, "#/security?ref=abcDEF");
    expect(await screen.findByText("942100")).toBeTruthy();
    expect(document.querySelectorAll(".signals > tbody > tr").length).toBe(2);
  });

  it("écarte une règle après confirmation, puis le montre", async () => {
    const spy = open([[blocked], [{ ...blocked, hostVersion: 8, rules: [{ ...rule, excluded: true }] }]]);
    await fireEvent.click(await line("a.fr"));
    await fireEvent.click(screen.getByRole("button", { name: "Ne plus appliquer la règle 942100" }));
    const dialog = screen.getByRole("alertdialog");
    expect(dialog.textContent).toContain("942100");
    expect(dialog.textContent).toContain("a.fr");
    expect(spy.mock.calls.some(([, init]) => init.method === "POST")).toBe(false);
    await fireEvent.click(screen.getByRole("button", { name: "Écarter la règle" }));
    expect(await screen.findByText("Règle écartée pour ce site")).toBeTruthy();
    const [path, init] = spy.mock.calls.find(([, i]) => i.method === "POST")!;
    expect(path).toBe("/api/hosts/3/waf-exclusions");
    expect(JSON.parse(init.body)).toEqual({ rule: 942100, version: 7 });
    expect(screen.queryByRole("button", { name: /Ne plus appliquer la règle/ })).toBeNull();
  });

  it("dit pourquoi une règle n'a pas pu être écartée", async () => {
    open([[blocked]], () => new Response(JSON.stringify({ error: "stale" }), { status: 409 }));
    await fireEvent.click(await line("a.fr"));
    await fireEvent.click(screen.getByRole("button", { name: "Ne plus appliquer la règle 942100" }));
    await fireEvent.click(screen.getByRole("button", { name: "Écarter la règle" }));
    await waitFor(() => expect(screen.getByRole("alert").textContent).toContain("modifiée entre-temps"));
  });

  it("propose le bon réglage quand un réglage du site suffit", async () => {
    open([[{ ...blocked, rules: [{ ...rule, id: 1001, message: "Request body too large", excludable: false }] }]]);
    await fireEvent.click(await line("a.fr"));
    expect(await screen.findByText(/augmentez la taille/i)).toBeTruthy();
    expect(screen.queryByRole("button", { name: /Ne plus appliquer la règle/ })).toBeNull();
  });

  it.each([
    ["image/jpeg", /cochez « Autoriser les envois binaires/],
    ["application/octet-stream", /cochez « Autoriser les envois binaires/],
    ["text/csv", /annoncé par la requête/],
    ["", /annoncé par la requête/],
  ])("montre le type %s et le conseil qui lui convient", async (type, advice) => {
    open([[{ ...blocked, type, rules: [{ ...rule, id: 920420 }] }]]);
    await fireEvent.click(await line("a.fr"));
    expect(screen.getByText(advice)).toBeTruthy();
    expect(screen.getAllByText("Type de contenu non prévu").length).toBe(2);
    expect(screen.getByText(type || "–")).toBeTruthy();
  });

  it("affiche ce que le visiteur a envoyé comme du texte", async () => {
    open([[{ ...blocked, path: "/<img src=x onerror=alert(1)>", hostId: 0 }]]);
    await fireEvent.click(await line("a.fr"));
    expect(screen.getByText(/<img src=x onerror/)).toBeTruthy();
    expect(document.querySelector("img")).toBeNull();
    // Le site n'existe plus : rien à régler.
    expect(screen.queryByRole("button", { name: /Ne plus appliquer la règle/ })).toBeNull();
  });

  it("dit que tout va bien quand il n'y a rien", async () => {
    open([[]]);
    expect(await screen.findByText(/Aucune requête signalée/)).toBeTruthy();
  });

  /** Affiche la page avec l'état de CrowdSec donné. */
  function openWith(crowdsec: object, bans: unknown[] = []) {
    const replies: Record<string, unknown> = { "/api/security/events": [], "/api/security/status": { ...status, crowdsec: { ...status.crowdsec, ...crowdsec } }, "/api/security/bans": bans, "/api/security/allowed": [] };
    const spy = vi.fn().mockImplementation(async (path: string) => new Response(JSON.stringify(replies[path])));
    vi.stubGlobal("fetch", spy);
    render(Security);
    return spy;
  }

  it("liste les adresses bannies et la commande pour lever chaque bannissement", async () => {
    openWith({}, [{ address: "198.51.100.7", reason: "essai", until: 1798097172 }, { address: "203.0.113.0/24", reason: "crowdsecurity/sonde", until: 1798097172 },
      { address: "203.0.113.0/24", reason: "essai", until: 1798197172 }]);
    await screen.findByText("Adresses bannies ici");
    expect(document.querySelectorAll(".bans > tbody > tr").length).toBe(2); // une ligne par adresse
    expect(screen.getByText("adresses : 2")).toBeTruthy(); // « essai », la raison la plus fréquente
    expect(document.querySelector("code")).toBeNull();
    await fireEvent.click(screen.getByRole("button", { name: "198.51.100.7" }));
    expect(screen.getByText("docker compose exec crowdsec cscli decisions delete --ip 198.51.100.7")).toBeTruthy();
    await fireEvent.click(screen.getByRole("button", { name: "203.0.113.0/24" }));
    expect(screen.getByText("sonde, essai")).toBeTruthy();
    expect(screen.getByText("docker compose exec crowdsec cscli decisions delete --range 203.0.113.0/24")).toBeTruthy();
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("autorise pour toujours une adresse bannie", async () => {
    const spy = openWith({}, [{ address: "198.51.100.7", reason: "essai", until: 1798097172, allowed: false }, { address: "192.0.2.9", reason: "essai", until: 1798097172, allowed: true }]);
    await fireEvent.click(await screen.findByRole("button", { name: "198.51.100.7" }));
    await fireEvent.click(screen.getByRole("button", { name: "Toujours autoriser" }));
    await waitFor(() => expect(spy.mock.calls.filter(([path]) => path === "/api/security/bans").length).toBe(2)); // relue
    const [path, init] = spy.mock.calls.find(([, i]) => i.method === "POST")!;
    expect(path).toBe("/api/security/allowed");
    expect(JSON.parse(init.body)).toEqual({ address: "198.51.100.7", note: "" });
    // Déjà autorisée : rien de plus à faire.
    await fireEvent.click(screen.getByRole("button", { name: /^192\.0\.2\.9/ }));
    expect(screen.getByText(/ce bannissement est sans effet/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Toujours autoriser" })).toBeNull();
  });

  it("limite la liste des adresses bannies, et la cherche", async () => {
    openWith({}, Array.from({ length: 30 }, (_, i) => ({ address: `198.51.100.${i}`, reason: i === 29 ? "sonde" : "essai", until: 1798097172 })));
    const rows = () => document.querySelectorAll(".bans > tbody > tr").length;
    await screen.findByRole("button", { name: "Afficher plus (20)" });
    expect(rows()).toBe(10);
    await fireEvent.input(screen.getByRole("searchbox", { name: "Adresse ou raison" }), { target: { value: "SONDE" } });
    expect(rows()).toBe(1);
    expect(screen.getByRole("button", { name: "198.51.100.29" })).toBeTruthy();
  });

  it("prévient quand CrowdSec ne protège plus", async () => {
    const spy = openWith({ state: "unreachable", populated: false });
    expect((await screen.findByRole("alert")).textContent).toContain("aucune adresse n’est refusée");
    expect(spy.mock.calls.some(([path]) => path === "/api/security/bans")).toBe(false);
  });

  it("explique comment ajouter CrowdSec", async () => {
    openWith({ state: "disabled", protected: 0 });
    expect(await screen.findByText(/docker-compose.crowdsec.yml/)).toBeTruthy();
    expect(screen.queryByRole("alert")).toBeNull();
  });
});
