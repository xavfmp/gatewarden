/** Page « Requêtes » : chercher, comprendre une réponse, suivre en direct, régler. */
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { setLocale } from "../lib/i18n";
import Requests from "./Requests.svelte";

beforeEach(() => {
  setLocale("fr");
  location.hash = "";
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

const settings = { days: 30, sizeMib: 500, maskIp: false, version: 1, unavailable: "", keepsAddresses: false,
  status: { lost: 0, paused: false, failing: false, damaged: 0, oldest: 1798097172000, size: 1048576 } };

/** Requête numéro id. */
function request(id: number, more = {}) {
  return { id, at: 1798097172000 + id, site: "a.fr", host: "a.fr", ip: "203.0.113.7", country: "FR", method: "GET", path: `/page-${id}`, query: "", status: 200, duration: 12,
    received: 0, sent: 2048, proto: "HTTP/2.0", agent: "Firefox", referer: "", member: "", ref: "", refused: "", cause: "", ...more };
}
const page = (requests: unknown[], more = {}) => ({ requests, next: 0, last: 10, skipped: false, ...more });

/** Affiche la page ; answer répond aux recherches, d'après leurs paramètres. */
function open(answer: (q: URLSearchParams) => unknown, hash = "#/requests", more: Record<string, unknown> = {}) {
  const spy = vi.fn().mockImplementation(async (path: string, init: RequestInit) => {
    const url = new URL(path, "http://x");
    const key = `${init.method} ${url.pathname}`;
    if (key in more) {
      const reply = more[key];
      return reply instanceof Response ? reply : new Response(JSON.stringify(reply));
    }
    if (url.pathname === "/api/requests") return new Response(JSON.stringify(answer(url.searchParams)));
    if (url.pathname === "/api/countries/update") return new Response(JSON.stringify({ enabled: false, month: "2026-12", running: false, tried: 0, problem: "" }));
    if (url.pathname === "/api/countries") return new Response(JSON.stringify(["AU", "DE", "FR"]));
    if (url.pathname === "/api/hosts") return new Response(JSON.stringify([{ domains: ["b.fr"] }, { domains: ["a.fr"] }]));
    return new Response(JSON.stringify(settings));
  });
  vi.stubGlobal("fetch", spy);
  const view = render(Requests, { hash });
  const searches = () => spy.mock.calls.map((c) => c[0] as string).filter((p) => p.startsWith("/api/requests?") || p === "/api/requests");
  return { spy, searches, ...view };
}

describe("Requests", () => {
  it("montre le pays, et filtre dessus", async () => {
    const { searches } = open(() => page([request(2), request(1, { ip: "192.168.1.2", country: "" })]), "#/requests?country=de");
    const code = await screen.findByTitle("France");
    expect(code.closest("a")!.getAttribute("href")).toBe("#/requests?country=FR");
    expect(document.querySelectorAll("a.from").length).toBe(1); // une adresse locale n'a pas de pays
    expect(searches()).toEqual(["/api/requests?country=de"]);
    const field = screen.getByLabelText("Pays") as HTMLSelectElement;
    await waitFor(() => expect([...field.options].map((o) => o.text)).toEqual(["Tous", "Allemagne", "Australie", "France", "Inconnu ou réseau local"]));
    expect(field.value).toBe("DE");
    await fireEvent.change(field, { target: { value: "none" } });
    await fireEvent.click(screen.getByRole("button", { name: "Chercher" }));
    expect(location.hash).toBe("#/requests?country=none");
    expect(screen.getByRole("link", { name: "IP Geolocation by DB-IP" }).getAttribute("href")).toBe("https://db-ip.com");
  });

  it("supporte un pays qui n'existe pas dans l'adresse de la page", async () => {
    open(() => page([]), "#/requests?country=1<x");
    expect(await screen.findByText("Aucune requête ne correspond.")).toBeTruthy();
  });

  it("dit pourquoi une requête n'est pas passée", async () => {
    open(() => page([request(4, { status: 403, refused: "crowdsec" }), request(3, { status: 302, refused: "access" }), request(2, { status: 403, refused: "waf" }), request(1, { status: 502, refused: "access" })]));
    const list = (await screen.findAllByRole("listitem")).map((li) => li.textContent);
    expect(list[0]).toContain("Adresse bannie");
    expect(list[1]).toContain("Connexion demandée");
    expect(list[2]).toContain("Pare-feu");
    expect(list[3]).toContain("Contrôle d’accès en échec");
  });

  it("cherche ce que dit l'adresse de la page, et la met à jour", async () => {
    const { searches } = open(() => page([request(1)]), "#/requests?site=a.fr&status=5xx");
    await screen.findByText("/page-1");
    expect(searches()).toEqual(["/api/requests?site=a.fr&status=5xx"]);
    expect((screen.getByLabelText("Site") as HTMLSelectElement).value).toBe("a.fr");
    await fireEvent.input(screen.getByLabelText("Contient"), { target: { value: " a&b " } });
    await fireEvent.click(screen.getByRole("button", { name: "Chercher" }));
    expect(location.hash).toBe("#/requests?site=a.fr&status=5xx&text=a%26b");
  });

  it("filtre par durée, même avec une valeur absente de la liste", async () => {
    const { searches } = open(() => page([request(1)]), "#/requests?slower=2500");
    await screen.findByText("/page-1");
    expect(searches()).toEqual(["/api/requests?slower=2500"]);
    const field = screen.getByLabelText("Durée") as HTMLSelectElement;
    expect(field.selectedOptions[0].textContent).toMatch(/^Plus de 2,5\ss$/);
    await fireEvent.change(field, { target: { value: "5000" } });
    await fireEvent.click(screen.getByRole("button", { name: "Chercher" }));
    expect(location.hash).toBe("#/requests?slower=5000");
  });

  it("ajoute un filtre d'un clic sur une adresse, un code, un site ou un membre", async () => {
    open(() => page([request(1, { member: "alice", status: 404 })]), "#/requests?text=x");
    const link = (name: string | RegExp) => screen.getByRole("link", { name }).getAttribute("href");
    await screen.findByText("/page-1");
    expect(link("203.0.113.7")).toBe("#/requests?text=x&ip=203.0.113.7");
    expect(link(/Code 404/)).toBe("#/requests?status=404&text=x");
    expect(link("a.fr")).toBe("#/requests?site=a.fr&text=x");
    expect(link("alice")).toBe("#/requests?text=x&member=alice");
  });

  it("montre le détail, et explique un 502", async () => {
    open(() => page([request(1, { status: 502 })]), "", { "GET /api/requests/1": { ...request(1, { status: 502, query: "jeton=…", ref: "abc" }), rules: [{ id: 942100, message: "SQL", target: "ARGS:q" }] } });
    const button = await screen.findByRole("button", { name: "Détail de GET /page-1" });
    await fireEvent.click(button);
    expect(await screen.findByText(/cible qui n’a pas répondu/)).toBeTruthy();
    expect(screen.getByText("a.fr/page-1?jeton=…")).toBeTruthy();
    expect(screen.getByText("2 Kio")).toBeTruthy();
    expect(screen.getByRole("link", { name: "Voir dans la page Sécurité" }).getAttribute("href")).toBe("#/security?ref=abc");
    await fireEvent.click(button);
    expect(screen.queryByText("2 Kio")).toBeNull();
  });

  it.each([
    ["refused", [], /a refusé la connexion/],
    ["closed", [], /a coupé la connexion/],
    ["closed", ["a.fr"], /le connecteur est absent/],
  ])("dit la cause d'une panne : %s, connecteur pour %s", async (cause, users, text) => {
    open(() => page([request(1, { status: 502, cause })]), "", {
      "GET /api/requests/1": { ...request(1, { status: 502, cause }), rules: [] },
      "GET /api/connectors": { connectors: [{ id: 1, name: "maison", users }] },
    });
    await fireEvent.click(await screen.findByRole("button", { name: "Détail de GET /page-1" }));
    expect(await screen.findByText(text)).toBeTruthy();
  });

  it("n'interprète pas ce qu'envoie un visiteur", async () => {
    open(() => page([request(1, { path: "/<img src=x onerror=alert(1)>", host: "<b>x</b>", site: "" })]));
    expect(await screen.findByText(/<img src=x/)).toBeTruthy();
    expect(document.querySelector("img, .requests b")).toBeNull();
  });

  it("continue plus loin sans doublon", async () => {
    const { searches } = open((q) => (q.get("before") === "5" ? page([request(4)]) : page([request(5)], { next: 5 })));
    await screen.findByText("/page-5");
    expect(screen.getByText(/la recherche n’est pas finie/)).toBeTruthy();
    await fireEvent.click(screen.getByRole("button", { name: "Chercher plus loin" }));
    expect(await screen.findByText("/page-4")).toBeTruthy();
    expect(screen.getByText("/page-5")).toBeTruthy();
    expect(searches().at(-1)).toBe("/api/requests?before=5");
    expect(screen.queryByRole("button", { name: "Chercher plus loin" })).toBeNull();
  });

  it("suit en direct, s'arrête pendant la lecture, et borne la liste", async () => {
    let first = 11;
    const { searches } = open((q) => {
      if (!q.has("after")) return page([request(10)]);
      const some = Array.from({ length: 100 }, (_, i) => request(first + 99 - i));
      first += 100;
      return page(some, { last: first - 1, skipped: true });
    });
    await screen.findByText("/page-10");
    vi.useFakeTimers();
    await fireEvent.click(screen.getByRole("button", { name: "Suivre en direct" }));
    await vi.advanceTimersByTimeAsync(10);
    expect(searches().at(-1)).toBe("/api/requests?after=10");
    expect(screen.getAllByRole("listitem").length).toBe(101);
    await vi.advanceTimersByTimeAsync(2000);
    expect(searches().at(-1)).toBe("/api/requests?after=110");
    expect(screen.getAllByRole("listitem").length).toBe(200);
    expect(screen.getByText(/trop rapide/)).toBeTruthy();
    const before = searches().length;
    const place = vi.spyOn(Element.prototype, "getBoundingClientRect").mockReturnValue({ top: -500 } as DOMRect);
    await vi.advanceTimersByTimeAsync(6000);
    expect(searches().length).toBe(before);
    expect(screen.getByText(/en pause/)).toBeTruthy();
    place.mockRestore();
    await vi.advanceTimersByTimeAsync(2000);
    expect(searches().length).toBe(before + 1);
    await fireEvent.click(screen.getByRole("button", { name: "Arrêter le direct" }));
    await vi.advanceTimersByTimeAsync(6000);
    expect(searches().length).toBe(before + 1);
  });

  it("retire l'ancienne liste quand une recherche échoue", async () => {
    const { rerender } = open(() => page([request(1)]));
    await screen.findByText("/page-1");
    vi.stubGlobal("fetch", vi.fn(async () => new Response('{"error":"invalid_ip"}', { status: 422 })));
    await rerender({ hash: "#/requests?ip=x" });
    expect((await screen.findByRole("alert")).textContent).toContain("Adresse attendue");
    expect(screen.queryByText("/page-1")).toBeNull();
    expect(screen.queryByText(/Aucune requête/)).toBeNull();
  });

  it("prévient qu'une adresse abrégée désigne tout un réseau", async () => {
    open(() => page([request(1)]), "#/requests?ip=203.0.113.7", { "GET /api/logs/settings": { ...settings, maskIp: true } });
    expect(await screen.findByText(/même réseau/)).toBeTruthy();
  });

  it("n'écrit pas une durée inconnue", async () => {
    open(() => page([request(1, { duration: -1 })]));
    expect((await screen.findByRole("listitem")).textContent).not.toContain("ms");
  });

  it("dit que tout n'est pas enregistré", async () => {
    open(() => page([]), "", { "GET /api/logs/settings": { ...settings, unavailable: "logs_too_new" } });
    expect(await screen.findByText(/version plus récente/)).toBeTruthy();
    expect(screen.queryByRole("search")).toBeNull();
  });

  it("règle la durée, et prévient que l'existant reste", async () => {
    const { spy } = open(() => page([]), "", { "PUT /api/logs/settings": { ...settings, maskIp: true, version: 2, keepsAddresses: true } });
    await screen.findByText(/Aucune requête pour l’instant/);
    await fireEvent.click(screen.getByRole("button", { name: "Réglages" }));
    await fireEvent.input(screen.getByLabelText("Jours gardés"), { target: { value: "7" } });
    await fireEvent.click(screen.getByLabelText("Effacer la fin des adresses des visiteurs"));
    await fireEvent.click(screen.getByRole("button", { name: "Enregistrer" }));
    expect(await screen.findByText(/gardent leurs adresses entières/)).toBeTruthy();
    const put = spy.mock.calls.find((c) => c[1].method === "PUT")!;
    expect(JSON.parse(put[1].body)).toEqual({ days: 7, sizeMib: 500, maskIp: true, version: 1 });
  });

  it("n'efface tout qu'après confirmation, avec le mot de passe", async () => {
    const { spy } = open(() => page([request(1)]), "", { "DELETE /api/logs": new Response(null, { status: 204 }) });
    await screen.findByText("/page-1");
    await fireEvent.click(screen.getByRole("button", { name: "Réglages" }));
    const erase = () => spy.mock.calls.filter((c) => c[1].method === "DELETE");
    expect((screen.getByRole("button", { name: "Tout effacer" }) as HTMLButtonElement).disabled).toBe(true);
    await fireEvent.input(screen.getByLabelText("Votre mot de passe"), { target: { value: "secret" } });
    await fireEvent.click(screen.getByRole("button", { name: "Tout effacer" }));
    expect(erase().length).toBe(0);
    await fireEvent.click(screen.getAllByRole("button", { name: "Tout effacer" }).at(-1)!);
    await waitFor(() => expect(erase().length).toBe(1));
    expect(await screen.findByText("Requêtes et statistiques effacées.")).toBeTruthy();
  });

  it("renvoie un 502 d'un site distant vers son connecteur", async () => {
    open(() => page([request(1, { status: 502 })]), "#/requests", {
      "GET /api/requests/1": { ...request(1, { status: 502 }), rules: [] },
      "GET /api/connectors": { connectors: [{ id: 1, name: "maison", users: ["a.fr"] }] },
    });
    await fireEvent.click(await screen.findByRole("button", { name: /Détail de GET/ }));
    expect((await screen.findByRole("link", { name: /maison/ })).getAttribute("href")).toBe("#/connectors");
  });
});
