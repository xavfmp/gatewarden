/** Page « Connecteurs » : mode d'emploi, création, jeton montré une fois, état. */
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { setLocale } from "../lib/i18n";
import Connectors from "./Connectors.svelte";

beforeEach(() => {
  setLocale("fr");
  location.hash = "#/connectors";
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

const silent = { connected: false, lastSeen: 0, address: "", version: "", duplicate: false, received: 0, sent: 0 };
const live = { ...silent, connected: true, lastSeen: Date.now(), address: "198.51.100.4", version: "0.5.0" };
const house = { id: 1, name: "maison", enabled: true, version: 3, status: live, outdated: false, users: ["films.fr"] };
const base = { port: 51820, error: "", image: "img:0.5", settings: { endpoint: "vpn.fr:51820", version: 2 }, connectors: [] as unknown[] };
const issued = { connector: { id: 2, name: "chalet", enabled: true, version: 1 }, token: "gwc1_x", compose: "services:\n  connector: gwc1_x\n" };

/** Affiche la page ; state est relu à chaque appel, writes répond aux écritures. */
function show(state: typeof base, writes: Record<string, [number, unknown]> = {}) {
  const spy = vi.fn().mockImplementation(async (path: string, init: RequestInit) => {
    if (init.method === "GET") return new Response(JSON.stringify(state));
    const [status, body] = writes[`${init.method} ${path}`] ?? [200, {}];
    return new Response(JSON.stringify(body), { status });
  });
  vi.stubGlobal("fetch", spy);
  render(Connectors);
  return (method: string) => spy.mock.calls.filter(([, i]) => i.method === method).map(([path, i]) => [path, i.body ? JSON.parse(i.body) : undefined]);
}

describe("Connectors", () => {
  it("explique comment ouvrir le port", async () => {
    show({ ...base, port: null as unknown as number });
    expect((await screen.findByText(/docker-compose\.connectors\.yml/)).textContent).toContain("COMPOSE_FILE");
    expect(screen.queryByRole("button", { name: "Ajouter un connecteur" })).toBeNull();
  });

  it("dit l'état de chacun en clair", async () => {
    show({ ...base, error: "connector_port", connectors: [
      house,
      { ...house, id: 2, name: "b", users: [], status: { ...silent, lastSeen: Date.now() - 12 * 60_000 - 5000 } },
      { ...house, id: 3, name: "c", users: [], status: silent },
      { ...house, id: 4, name: "d", users: [], status: { ...live, duplicate: true } },
      { ...house, id: 5, name: "e", users: [], outdated: true },
      { ...house, id: 6, name: "f", users: [], enabled: false, status: silent },
    ] });
    const rows = (await screen.findAllByRole("row")).slice(1).map((row) => row.textContent!);
    expect(rows[0]).toContain("Connecté");
    expect(rows[0]).toContain("films.fr");
    expect(rows[1]).toContain("Muet depuis 12 min");
    expect(rows[2]).toContain("Pas encore connecté");
    expect(rows[3]).toContain("Jeton employé deux fois");
    expect(rows[4]).toContain("Mise à jour à faire");
    expect(rows[4]).toContain("img:0.5");
    expect(rows[5]).toContain("Désactivé");
    expect(screen.getByRole("alert").textContent).toContain("port UDP");
  });

  it("demande l'adresse publique la première fois, puis donne le fichier à lancer", async () => {
    const state = { ...base, settings: { endpoint: "", version: 1 } };
    const sent = show(state, { "PUT /api/connectors/settings": [200, { endpoint: "vpn.fr:51820", version: 2 }], "POST /api/connectors": [201, issued] });
    const copied = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal("navigator", { clipboard: { writeText: copied } });
    await fireEvent.click(await screen.findByRole("button", { name: "Ajouter un connecteur" }));
    await fireEvent.input(screen.getByLabelText("Nom"), { target: { value: "chalet" } });
    await fireEvent.input(screen.getByLabelText("Adresse publique de Gatewarden"), { target: { value: "vpn.fr" } });
    const form = screen.getByLabelText("Nom").closest("form")!;
    fireEvent.submit(form);
    fireEvent.submit(form);
    expect(((await screen.findByLabelText("docker-compose.yml")) as HTMLTextAreaElement).value).toBe(issued.compose);
    expect(sent("PUT")).toEqual([["/api/connectors/settings", { endpoint: "vpn.fr", version: 1 }]]);
    expect(sent("POST")).toEqual([["/api/connectors", { name: "chalet", lang: "fr" }]]);
    await fireEvent.click(screen.getByRole("button", { name: "Copier" }));
    expect(copied).toHaveBeenCalledWith(issued.compose);
    await fireEvent.click(screen.getByRole("button", { name: "Fermer" }));
    expect(screen.queryByLabelText("docker-compose.yml")).toBeNull();
  });

  it("ne laisse pas partir sans avoir pris le fichier", async () => {
    show(base, { "POST /api/connectors": [201, issued] });
    await fireEvent.click(await screen.findByRole("button", { name: "Ajouter un connecteur" }));
    await fireEvent.input(screen.getByLabelText("Nom"), { target: { value: "chalet" } });
    await fireEvent.click(screen.getByRole("button", { name: "Créer" }));
    await screen.findByLabelText("docker-compose.yml");
    const link = document.body.appendChild(Object.assign(document.createElement("a"), { href: "#/hosts" }));
    await fireEvent.click(link);
    expect(location.hash).toBe("#/connectors");
    await fireEvent.click(screen.getByRole("alertdialog").querySelector(".quiet")!);
    expect(screen.getByLabelText("docker-compose.yml")).toBeTruthy();
    await fireEvent.click(link);
    await fireEvent.click(screen.getByRole("alertdialog").querySelector(".danger")!);
    expect(location.hash).toBe("#/hosts");
    link.remove();
  });

  it("passe à « Connecté » sans recharger", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const state = { ...base, connectors: [{ ...house, status: silent }] };
    show(state);
    expect(await screen.findByText("Pas encore connecté")).toBeTruthy();
    state.connectors = [house];
    await vi.advanceTimersByTimeAsync(5000);
    expect(await screen.findByText("Connecté")).toBeTruthy();
  });

  it("renouvelle le jeton après confirmation, et dit pourquoi une suppression est refusée", async () => {
    const sent = show({ ...base, connectors: [house] }, {
      "POST /api/connectors/1/renew": [200, issued],
      "DELETE /api/connectors/1?version=3": [409, { error: "connector_in_use", detail: "films.fr" }],
    });
    await fireEvent.click(await screen.findByRole("button", { name: "Supprimer maison" }));
    await fireEvent.click(screen.getByRole("alertdialog").querySelector(".danger")!);
    await waitFor(() => expect(screen.getByRole("alert").textContent).toContain("films.fr"));
    await fireEvent.click(screen.getByRole("button", { name: "Nouveau jeton pour maison" }));
    expect(sent("POST")).toEqual([]);
    await fireEvent.click(screen.getByRole("alertdialog").querySelector(".danger")!);
    expect(await screen.findByLabelText("docker-compose.yml")).toBeTruthy();
    expect(sent("POST")).toEqual([["/api/connectors/1/renew", { version: 3, lang: "fr" }]]);
  });
});
