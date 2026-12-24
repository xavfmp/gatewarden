/** Liste des hôtes : la fiche est toujours ouverte sur des données à jour. */
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/svelte";
import { afterEach, describe, expect, it, vi } from "vitest";
import { setLocale } from "../lib/i18n";
import Hosts from "./Hosts.svelte";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("Hosts", () => {
  it("ne liste que la variante demandée, avec ce qu'elle fait", async () => {
    setLocale("fr");
    const base = { tls: "acme", enabled: true, version: 1 };
    const list = [
      { ...base, id: 1, kind: "proxy", domains: ["a.fr"], scheme: "http", targetHost: "app", targetPort: 80 },
      { ...base, id: 2, kind: "redirect", domains: ["b.fr"], redirectUrl: "https://c.fr", redirectCode: 301, keepPath: true },
      { ...base, id: 3, kind: "notfound", domains: ["d.fr"] },
    ];
    vi.stubGlobal("fetch", vi.fn().mockImplementation(async (path) => new Response(JSON.stringify(path === "/api/hosts" ? list : []))));
    render(Hosts, { props: { kind: "redirect" } });
    expect(await screen.findByText("b.fr")).toBeTruthy();
    expect(screen.getByRole("heading", { name: "Redirections" })).toBeTruthy();
    expect(screen.getByText("https://c.fr")).toBeTruthy();
    expect(screen.queryByText("a.fr")).toBeNull();
    expect(screen.queryByText("d.fr")).toBeNull();
    await fireEvent.input(screen.getByRole("searchbox"), { target: { value: "C.fr" } });
    expect(screen.getByText("b.fr")).toBeTruthy();
  });

  it("relit les comptes DNS au retour sur la fenêtre", async () => {
    setLocale("fr");
    const spy = vi.fn().mockImplementation(async (path: string) => new Response(path.startsWith("/api/stats") ? '{"sites":[]}' : "[]"));
    vi.stubGlobal("fetch", spy);
    render(Hosts);
    const reads = () => spy.mock.calls.filter(([path]) => path === "/api/dns/accounts").length;
    await waitFor(() => expect(reads()).toBe(1));
    await fireEvent.focus(window);
    await waitFor(() => expect(reads()).toBe(2));
  });

  it("relit la liste quand on ferme la fiche sans enregistrer", async () => {
    setLocale("fr");
    const host = { id: 1, kind: "proxy", domains: ["a.fr"], scheme: "http", targetHost: "app", targetPort: 80, tls: "acme", enabled: true, version: 1 };
    const spy = vi.fn().mockImplementation(async (path: string) => new Response(JSON.stringify(path.startsWith("/api/stats") ? { sites: [] } : [host])));
    vi.stubGlobal("fetch", spy);
    render(Hosts);
    await fireEvent.click(await screen.findByRole("button", { name: "Modifier" }));
    await fireEvent.click(screen.getByRole("button", { name: "Annuler" }));
    await waitFor(() => expect(spy.mock.calls.filter(([path]) => path === "/api/hosts")).toHaveLength(2));
  });

  it("montre d'un coup d'œil protection, trafic, erreurs et certificat", async () => {
    setLocale("fr");
    const host = { kind: "proxy", scheme: "http", targetHost: "app", targetPort: 80, tls: "acme", enabled: true, version: 1, connectorId: null, log: "full", access: "public", waf: "off" };
    const hosts = [
      { ...host, id: 1, domains: ["a.fr", "www.a.fr"], waf: "block", access: "members", connectorId: 4 },
      { ...host, id: 2, domains: ["b.fr"], log: "off", tls: "none" },
      { ...host, id: 3, domains: ["c.fr"], enabled: false },
    ];
    const replies: Record<string, unknown> = {
      "/api/hosts": hosts,
      "/api/certificates": [{ domain: "a.fr", hostId: 1, state: "valid", notAfter: Date.now() / 1000 + 40.5 * 86400 }, { domain: "c.fr", hostId: 3, state: "failed", notAfter: 0 }],
      "/api/connectors": { connectors: [{ id: 4, name: "maison", enabled: true, users: ["a.fr"], status: { connected: false, lastSeen: 1 } }] },
    };
    vi.stubGlobal("fetch", vi.fn().mockImplementation(async (path: string) => new Response(JSON.stringify(path.startsWith("/api/stats") ? { sites: [{ site: "a.fr", bars: [1, 2], requests: 1234, serverErrors: 7 }] } : replies[path] ?? []))));
    render(Hosts);
    await screen.findByText("40 jours");
    const [a, b, c] = screen.getAllByRole("row").slice(1);
    for (const text of ["www.a.fr", "Pare-feu actif", "Réservé aux membres"]) expect(a.textContent).toContain(text);
    expect(within(a).getByRole("link", { name: /1\s234/ }).getAttribute("href")).toBe("#/requests?site=a.fr");
    expect(within(a).getByRole("link", { name: "7" }).getAttribute("href")).toBe("#/requests?site=a.fr&status=5xx");
    expect((await within(a).findByRole("link", { name: "par maison" })).className).toBe("bad"); // muet
    expect(b.textContent).toContain("Requêtes non gardées");
    expect(within(b).getAllByRole("cell").reduce((n, c) => n + (c as HTMLTableCellElement).colSpan, 0)).toBe(screen.getAllByRole("columnheader").length);
    expect(b.textContent).toContain("http://app:80");
    expect(c.textContent).toContain("Échec d’obtention");
    await fireEvent.change(screen.getByLabelText("État"), { target: { value: "off" } });
    expect(screen.getAllByRole("row").length).toBe(2);
    expect(screen.getByText("c.fr")).toBeTruthy();
  });
});
