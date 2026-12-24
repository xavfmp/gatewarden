/** Tableau de bord : trafic du jour, et avertissement si le journal a un trou. */
import { cleanup, render, screen } from "@testing-library/svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { setLocale } from "../lib/i18n";
import Dashboard from "./Dashboard.svelte";

beforeEach(() => setLocale("fr"));
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const settings = { unavailable: "", status: { lost: 0, paused: false, failing: false, damaged: 0, oldest: 0, size: 0 } };

/** Affiche le tableau de bord. */
function open(log: unknown, stats: Response, connectors: unknown = {}) {
  vi.stubGlobal("fetch", vi.fn().mockImplementation(async (path: string) => {
    if (path.startsWith("/api/stats?period=24h")) return stats;
    if (path === "/api/logs/settings") return new Response(JSON.stringify(log));
    if (path === "/api/connectors") return new Response(JSON.stringify(connectors));
    if (path === "/api/status") return new Response('{"caddy":true,"lastError":""}');
    if (path === "/api/security/status") return new Response("{}", { status: 500 });
    return new Response("[]");
  }));
  render(Dashboard);
}

describe("Dashboard", () => {
  it("compte les requêtes et les erreurs du serveur", async () => {
    open(settings, new Response(JSON.stringify({ bars: [{ at: 100 }], total: { requests: 1234, serverErrors: 5 } })));
    expect((await screen.findByRole("link", { name: /1\s234/ })).getAttribute("href")).toBe("#/stats");
    expect(screen.getByRole("link", { name: "5" }).getAttribute("href")).toBe("#/requests?site=*&status=5xx&from=100000");
  });
  it("prévient que rien n'est enregistré, et montre le reste", async () => {
    open({ ...settings, unavailable: "logs_unavailable" }, new Response('{"error":"logs_unavailable"}', { status: 503 }));
    expect(await screen.findByText(/Les requêtes ne sont pas enregistrées/)).toBeTruthy();
    expect(await screen.findByText("En marche")).toBeTruthy();
  });
  it("prévient quand un connecteur dont dépendent des sites est muet", async () => {
    const c = { id: 1, name: "maison", enabled: true, users: ["a.fr", "b.fr"], status: { connected: false, lastSeen: 0 } };
    open(settings, new Response("{}", { status: 503 }), { port: 1, error: "", connectors: [c, { ...c, id: 2, name: "libre", users: [] }, { ...c, id: 3, name: "arrêté", enabled: false }, { ...c, id: 4, name: "bon", status: { connected: true } }] });
    const alerts = await screen.findAllByRole("alert");
    expect(alerts).toHaveLength(1);
    expect(alerts[0].textContent).toMatch(/maison.*a\.fr, b\.fr/);
  });
});
