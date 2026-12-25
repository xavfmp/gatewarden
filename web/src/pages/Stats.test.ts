/** Page « Statistiques » : chiffres, graphiques lisibles sans la souris ni la couleur, classements. */
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { setLocale } from "../lib/i18n";
import Stats from "./Stats.svelte";

beforeEach(() => {
  setLocale("fr");
  location.hash = "";
  // jsdom ne mesure rien : le graphique garde sa largeur par défaut.
  vi.stubGlobal("ResizeObserver", class { observe() {} unobserve() {} disconnect() {} });
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const none = { requests: 0, gone: 0, informational: 0, ok: 0, redirects: 0, clientErrors: 0, serverErrors: 0, crowdsec: 0, access: 0, waf: 0, received: 0, sent: 0, slow: 0, timed: 0, lost: 0 };
const some = { ...none, requests: 10, ok: 6, redirects: 1, clientErrors: 2, serverErrors: 1, waf: 2, sent: 2048, slow: 1, timed: 8, lost: 3 };
const start = 1798096000 - (1798096000 % 3600);
const stats = {
  bars: Array.from({ length: 24 }, (_, i) => ({ at: start + i * 3600, ...(i === 20 ? some : none) })),
  total: some,
  sites: [{ site: "a.fr", bars: [], ...some }],
  others: 7,
  compared: null,
};
const top = { ips: [{ name: "203.0.113.7", requests: 9, country: "FR" }], countries: [{ name: "FR", requests: 9 }, { name: "", requests: 1 }], paths: [{ name: "/a&b", requests: 4 }], notFound: [], agents: [{ name: "<b>Robot</b>", requests: 2 }], since: start * 1000 };

/** Affiche la page ; replies remplace des réponses par début d'adresse. */
function open(hash = "#/stats", replies: Record<string, () => Response> = {}) {
  const spy = vi.fn().mockImplementation(async (path: string) => {
    for (const [prefix, reply] of Object.entries(replies)) if (path.startsWith(prefix)) return reply();
    if (path.startsWith("/api/stats/top")) return new Response(JSON.stringify(top));
    if (path.startsWith("/api/stats")) return new Response(JSON.stringify(stats));
    return new Response(JSON.stringify([{ domains: ["b.fr"] }]));
  });
  vi.stubGlobal("fetch", spy);
  return { spy, ...render(Stats, { hash }) };
}

describe("Stats", () => {
  it("classe les pays par leur nom", async () => {
    open("#/stats?site=a.fr");
    const link = await screen.findByRole("link", { name: "France" });
    expect(link.getAttribute("href")).toBe(`#/requests?site=a.fr&country=FR&from=${start * 1000}`);
    expect(screen.getByRole("link", { name: "Inconnu ou réseau local" }).getAttribute("href")).toContain("country=none");
    expect(screen.getByRole("link", { name: "IP Geolocation by DB-IP" })).toBeTruthy();
  });

  it("donne les chiffres, avec un lien vers les erreurs", async () => {
    open("#/stats?site=a.fr");
    const errors = (await screen.findByText("Erreurs du serveur", { selector: "dt" })).parentElement!;
    expect(within(errors).getByRole("link", { name: "1" }).getAttribute("href")).toBe(`#/requests?site=a.fr&status=5xx&from=${start * 1000}`);
    expect(screen.getByText(/^12,5\s%$/)).toBeTruthy(); // une réponse lente sur huit
    expect(screen.getAllByText(/2 Kio/).length).toBeGreaterThan(0);
  });

  it("met chaque valeur dans un tableau et nomme chaque couleur", async () => {
    open();
    const chart = await screen.findByRole("figure", { name: "Requêtes" });
    expect(within(chart).getAllByRole("row", { hidden: true }).length).toBe(25);
    for (const name of ["Réussies (2xx)", "Redirections (3xx)", "Erreurs du visiteur (4xx)", "Erreurs du serveur (5xx)", "Autres"]) expect(within(chart).getAllByText(name).length).toBeGreaterThan(1);
    expect(chart.querySelectorAll("path.bar").length).toBe(4); // rien pour une valeur nulle
  });

  it("montre les valeurs d'une barre au survol", async () => {
    open();
    const chart = await screen.findByRole("figure", { name: "Requêtes" });
    const plot = chart.querySelector(".plot")!;
    await fireEvent.pointerMove(plot, { clientX: 1 });
    expect(chart.querySelector(".tip")).toBeTruthy();
    await fireEvent.pointerLeave(plot);
    expect(chart.querySelector(".tip")).toBeNull();
  });

  it("mène d'un classement aux requêtes, sans interpréter les noms", async () => {
    open("#/stats?period=7d");
    expect((await screen.findByRole("link", { name: "203.0.113.7" })).getAttribute("href")).toBe(`#/requests?site=*&ip=203.0.113.7&from=${start * 1000}`);
    expect(screen.getByRole("link", { name: "/a&b" }).getAttribute("href")).toBe(`#/requests?site=*&text=%2Fa%26b&from=${start * 1000}`);
    expect(screen.getByRole("link", { name: "a.fr" }).getAttribute("href")).toBe("#/stats?period=7d&site=a.fr");
    expect(screen.getByText("<b>Robot</b>")).toBeTruthy();
    expect(screen.getByText(/3 requêtes sans détail/)).toBeTruthy();
    expect(screen.getByRole("link", { name: /7 requêtes/ }).getAttribute("href")).toBe(`#/requests?site=&from=${start * 1000}`);
  });

  it("change de période et de site par l'adresse de la page", async () => {
    const { spy } = open("#/stats?period=30d&site=");
    await waitFor(() => expect(spy.mock.calls.some((c) => /^\/api\/stats\?period=30d&tz=[^&]+&site=$/.test(c[0]))).toBe(true));
    await fireEvent.change(screen.getByLabelText("Période"), { target: { value: "12m" } });
    expect(location.hash).toBe("#/stats?period=12m&site=");
  });

  it("abandonne les calculs d'une période quittée", async () => {
    const { spy, rerender } = open("#/stats");
    await screen.findByRole("figure", { name: "Requêtes" });
    const first = spy.mock.calls.find((c) => c[0].startsWith("/api/stats/top"))!;
    expect(first[1].signal.aborted).toBe(false);
    await rerender({ hash: "#/stats?period=7d" });
    expect(first[1].signal.aborted).toBe(true);
    expect(await screen.findByRole("link", { name: "203.0.113.7" })).toBeTruthy();
  });

  it("garde les graphiques quand les classements échouent", async () => {
    open("#/stats", { "/api/stats/top": () => new Response('{"error":"search_busy"}', { status: 503 }) });
    expect(await screen.findByText(/Trop de recherches/)).toBeTruthy();
    expect(screen.getByRole("figure", { name: "Requêtes" })).toBeTruthy();
  });

  it("ne dessine rien sans requête", async () => {
    open("#/stats", { "/api/stats?": () => new Response(JSON.stringify({ ...stats, bars: stats.bars.map((b) => ({ ...none, at: b.at })), total: none, sites: [], others: 0 })) });
    expect(await screen.findByText(/Aucune requête sur cette période/)).toBeTruthy();
    expect(screen.queryByRole("figure")).toBeNull();
  });
});
