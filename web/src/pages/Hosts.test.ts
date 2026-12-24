/** Liste des hôtes : la fiche est toujours ouverte sur des données à jour. */
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/svelte";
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
    const spy = vi.fn().mockImplementation(async () => new Response("[]"));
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
    const spy = vi.fn().mockImplementation(async () => new Response(JSON.stringify([host])));
    vi.stubGlobal("fetch", spy);
    render(Hosts);
    await fireEvent.click(await screen.findByRole("button", { name: "Modifier" }));
    await fireEvent.click(screen.getByRole("button", { name: "Annuler" }));
    await waitFor(() => expect(spy.mock.calls.filter(([path]) => path === "/api/hosts")).toHaveLength(2));
  });
});
