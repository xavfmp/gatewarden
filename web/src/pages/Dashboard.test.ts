/** Tableau de bord : trafic, ce qui demande une action, et installations sans données. */
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { setLocale } from "../lib/i18n";
import { remember } from "../lib/session.svelte";
import Dashboard from "./Dashboard.svelte";

beforeEach(() => {
  setLocale("fr");
  // jsdom ne mesure rien : le graphique garde sa largeur par défaut.
  vi.stubGlobal("ResizeObserver", class { observe() {} unobserve() {} disconnect() {} });
});
afterEach(() => {
  cleanup();
  remember();
  vi.unstubAllGlobals();
});

const settings = { unavailable: "", status: { lost: 0, paused: false, failing: false, damaged: 0, oldest: 0, size: 0 } };

const none = { requests: 0, gone: 0, informational: 0, ok: 0, redirects: 0, clientErrors: 0, serverErrors: 0, crowdsec: 0, access: 0, waf: 0, received: 0, sent: 0, slow: 0, timed: 0, lost: 0 };
const some = { ...none, requests: 1200, ok: 1150, serverErrors: 50, waf: 3, sent: 2048, slow: 12, timed: 1200 };
const traffic = {
  bars: [{ at: 100, ...none }, { at: 3700, ...some }], total: some, others: 0,
  sites: [{ site: "a.fr", bars: [0, 1200], ...some }],
  compared: { current: some, previous: { ...some, requests: 1000, slow: 60, sent: 0 } } as unknown,
};
const host = { id: 1, kind: "proxy", domains: ["a.fr"], tls: "acme", enabled: true };

/** Affiche le tableau de bord ; replies remplace des réponses par début d'adresse. */
function open(replies: Record<string, unknown> = {}) {
  const all: Record<string, unknown> = { "/api/stats": traffic, "/api/logs/settings": settings, "/api/connectors": {}, "/api/status": { caddy: true, lastError: "" }, "/api/hosts": [host], ...replies };
  const spy = vi.fn().mockImplementation(async (path: string) => {
    if (path === "/api/security/status") return new Response("{}", { status: 500 });
    const reply = all[path.split("?")[0]] ?? [];
    return reply instanceof Response ? reply : new Response(JSON.stringify(reply));
  });
  vi.stubGlobal("fetch", spy);
  render(Dashboard);
  return spy;
}

/** Textes de « À traiter ». */
const tasks = async () => within((await screen.findByRole("heading", { name: "À traiter" })).parentElement!).queryAllByRole("listitem").map((li) => li.textContent!);

describe("Dashboard", () => {
  it("rappelle la double authentification si l'administration est ouverte au réseau", async () => {
    const reminder = "votre mot de passe suffit pour y entrer";
    const noisy = { "/api/backup/auto": { states: {} } }; // au moins une ligne à attendre
    open(noisy);
    expect((await tasks()).join()).not.toContain(reminder); // localhost
    cleanup();
    vi.stubGlobal("location", { hostname: "192.168.1.10", hash: "" });
    open(noisy);
    expect((await tasks()).join()).toContain(reminder);
    cleanup();
    const me = { email: "", csrf: "", version: "", source: "", secondFactor: true, required: false };
    remember({ ...me, recoveryCodes: 4 });
    open(noisy);
    expect((await tasks()).join()).not.toMatch(/votre mot de passe suffit|Codes de secours/);
    cleanup();
    remember({ ...me, recoveryCodes: 3 });
    open(noisy);
    expect((await tasks()).join()).toContain("Codes de secours restants : 3.");
  });

  it("signale l'absence de sauvegarde automatique, ou son échec", async () => {
    open({ "/api/backup/auto": { states: {} } });
    expect((await tasks()).join()).toContain("Aucune sauvegarde automatique.");
    cleanup();
    open({ "/api/backup/auto": { states: { s3: { code: "backup_full" }, sftp: { code: "" } } } });
    const list = (await tasks()).join();
    expect(list).toContain("La dernière sauvegarde automatique a échoué : Stockage S3.");
    expect(list).toContain("Plus de place");
    expect(list).not.toContain("SFTP");
  });

  it("explique les chiffres : évolution, part et heure du pic", async () => {
    open();
    const total = await screen.findByRole("link", { name: /^1\s200$/, description: "" });
    expect(total.getAttribute("href")).toBe("#/requests?site=*&from=100000");
    expect(screen.getByText(/^20\s% de plus que la veille$/)).toBeTruthy();
    expect(screen.getByText(/^4,2\s% des requêtes, surtout à \d\d:\d\d$/)).toBeTruthy();
    expect(screen.getByText(/^pare.feu 3$/)).toBeTruthy();
    expect(screen.getByText(/^Plus d’une seconde, 5\s% la veille$/)).toBeTruthy();
    expect(screen.getByRole("link", { name: /^1\s%$/ }).getAttribute("href")).toBe("#/requests?site=*&slower=1000&from=100000");
  });

  it("ne compare rien quand l'historique est trop court", async () => {
    open({ "/api/stats": { ...traffic, compared: null } });
    await screen.findByText(/^pare.feu 3$/);
    expect(screen.queryByText(/la veille/)).toBeNull();
  });

  it("change de période", async () => {
    const spy = open();
    await fireEvent.click(await screen.findByRole("button", { name: "7 jours" }));
    await waitFor(() => expect(spy.mock.calls.some(([p]) => p.startsWith("/api/stats?period=7d&"))).toBe(true));
    expect(screen.getByRole("button", { name: "7 jours" }).getAttribute("aria-pressed")).toBe("true");
    expect((await screen.findAllByText(/que les 7 jours d’avant/)).length).toBe(1);
  });

  it("se relit tout seul, sauf page cachée, et garde ses chiffres si le serveur se tait", async () => {
    vi.useFakeTimers();
    try {
      const spy = open();
      const reads = () => spy.mock.calls.filter(([p]) => p === "/api/hosts").length;
      await vi.advanceTimersByTimeAsync(20_000);
      expect(reads()).toBe(1);
      await vi.advanceTimersByTimeAsync(12_000);
      expect(reads()).toBe(2);
      expect(spy.mock.calls.filter(([p]) => p.startsWith("/api/stats")).length).toBe(2);
      const hidden = vi.spyOn(document, "hidden", "get").mockReturnValue(true);
      await vi.advanceTimersByTimeAsync(120_000);
      expect(reads()).toBe(2);
      hidden.mockRestore(); // de retour sur la page : relue aussitôt
      await vi.advanceTimersByTimeAsync(1100);
      expect(reads()).toBe(3);
      vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error()));
      await vi.advanceTimersByTimeAsync(32_000);
      expect(screen.getAllByRole("alert")).toHaveLength(1);
      expect(screen.getByRole("link", { name: /^1\s200$/ })).toBeTruthy();
      vi.stubGlobal("fetch", spy);
      await vi.advanceTimersByTimeAsync(32_000);
      expect(screen.queryByRole("alert")).toBeNull();
    } finally {
      vi.useRealTimers();
    }
  });

  it("garde l'alerte du jour quand on regarde un mois", async () => {
    const calm = { ...traffic, sites: [{ site: "a.fr", bars: [], ...some, requests: 99999 }] };
    open();
    expect(await screen.findByText(/a\.fr a échoué 50 fois/)).toBeTruthy();
    vi.stubGlobal("fetch", vi.fn().mockImplementation(async () => new Response(JSON.stringify(calm))));
    await fireEvent.click(screen.getByRole("button", { name: "30 jours" }));
    await screen.findAllByText(/30 jours d’avant/);
    expect(screen.getByText(/a\.fr a échoué 50 fois/)).toBeTruthy();
  });

  it("réunit ce qui demande une action, le plus grave d'abord", async () => {
    const c = { id: 1, name: "maison", enabled: true, users: ["a.fr", "b.fr"], status: { connected: false, lastSeen: 0 } };
    open({
      "/api/connectors": { port: 1, error: "", connectors: [c, { ...c, id: 2, name: "libre", users: [] }, { ...c, id: 3, name: "arrêté", enabled: false }, { ...c, id: 4, name: "bon", status: { connected: true } }] },
      "/api/certificates": [{ domain: "a.fr", hostId: 1, state: "expiring", notAfter: 1 }, { domain: "b.fr", hostId: 2, state: "failed", notAfter: 0 }, { domain: "c.fr", hostId: 3, state: "pending", notAfter: 0 }],
      "/api/status": { caddy: true, lastError: "port occupé" },
      "/api/logs/settings": { ...settings, unavailable: "logs_unavailable" },
    });
    await waitFor(async () => expect(await tasks()).toHaveLength(6));
    const all = await tasks();
    expect(all[0]).toContain("port occupé");
    expect(all[1]).toMatch(/maison.*a\.fr, b\.fr/);
    expect(all[2]).toContain("Certificat de b.fr : Échec d’obtention.");
    expect(all[3]).toContain("a.fr a échoué 50 fois en 24 heures.");
    expect(all.slice(4).join()).toContain("Expire bientôt");
    expect(screen.getByRole("link", { name: "1 sur 3" })).toBeTruthy();
  });

  it("montre le reste quand les statistiques manquent", async () => {
    open({ "/api/stats": new Response('{"error":"logs_unavailable"}', { status: 503 }) });
    expect((await screen.findByRole("alert")).textContent).toMatch(/Les requêtes ne sont pas enregistrées/);
    expect(await screen.findByText("En marche")).toBeTruthy();
    expect(await tasks()).toEqual([]);
    expect(screen.getByText("Rien à signaler.")).toBeTruthy();
  });

  it("accueille une installation neuve", async () => {
    open({ "/api/hosts": [], "/api/stats": { ...traffic, total: none, bars: [{ at: 100, ...none }], sites: [], compared: null } });
    expect((await screen.findByRole("link", { name: "Ajouter un hôte" })).getAttribute("href")).toBe("#/hosts");
    expect(screen.queryByRole("figure")).toBeNull();
  });

  it("signale une cible muette, et que personne n'est prévenu", async () => {
    open({ "/api/alerts": { open: [{ id: 1, kind: "target", subject: "a.fr", detail: "refused" }, { id: 2, kind: "waf", subject: "a.fr", detail: "" }], history: [], channels: 0 } });
    expect(await screen.findByText(/a\.fr ne répond plus : connexion refusée/)).toBeTruthy();
    expect(screen.getByRole("link", { name: "Régler les alertes" }).getAttribute("href")).toBe("#/alerts");
  });
});
