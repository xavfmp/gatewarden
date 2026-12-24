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
function open(log: unknown, stats: Response) {
  vi.stubGlobal("fetch", vi.fn().mockImplementation(async (path: string) => {
    if (path.startsWith("/api/stats?period=24h")) return stats;
    if (path === "/api/logs/settings") return new Response(JSON.stringify(log));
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
});
