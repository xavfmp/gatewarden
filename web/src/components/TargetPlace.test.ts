/** Choix « Où est la cible ? » dans les fiches, et bouton « Essayer ». */
import { cleanup, fireEvent, render, screen } from "@testing-library/svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { setLocale } from "../lib/i18n";
import Streams from "../pages/Streams.svelte";
import HostForm from "./HostForm.svelte";

beforeEach(() => setLocale("fr"));
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const connectors = [{ id: 7, name: "maison", enabled: true, version: 1, status: { connected: true, lastSeen: 1, version: "" }, outdated: false, users: [] }];

/** Fiche d'un nouveau site ; code est la réponse de l'essai. */
function site(list: unknown[], code = "") {
  const spy = vi.fn().mockImplementation(async () => new Response(JSON.stringify({ code })));
  vi.stubGlobal("fetch", spy);
  render(HostForm, { host: null, connectors: list as never, onsaved: () => {}, oncancel: () => {} });
  return spy;
}

describe("TargetPlace", () => {
  it("n'encombre pas la fiche sans connecteur", () => {
    site([]);
    expect(screen.queryByLabelText("Où est la cible ?")).toBeNull();
    expect(screen.queryByRole("button", { name: "Essayer" })).toBeNull();
  });

  it("essaie la cible depuis le connecteur, puis l'enregistre avec le site", async () => {
    const spy = site(connectors, "target_refused");
    expect(screen.queryByRole("button", { name: "Essayer" })).toBeNull(); // cible directe
    await fireEvent.change(screen.getByLabelText("Où est la cible ?"), { target: { value: "7" } });
    await fireEvent.input(screen.getByLabelText("Adresse de la cible"), { target: { value: "jellyfin" } });
    await fireEvent.input(screen.getByLabelText("Port de la cible"), { target: { value: "8096" } });
    await fireEvent.click(screen.getByRole("button", { name: "Essayer" }));
    expect((await screen.findByText(/rien n’écoute sur ce port/)).closest("[role=status]")).toBeTruthy();
    expect([spy.mock.calls[0][0], JSON.parse(spy.mock.calls[0][1].body)]).toEqual(["/api/connectors/7/test", { protocol: "tcp", targetHost: "jellyfin", targetPort: 8096 }]);
    // Un résultat ne vaut que pour la cible essayée.
    await fireEvent.input(screen.getByLabelText("Port de la cible"), { target: { value: "8097" } });
    expect(screen.queryByText(/rien n’écoute sur ce port/)).toBeNull();
    await fireEvent.click(screen.getByRole("button", { name: "Enregistrer" }));
    expect(JSON.parse(spy.mock.calls[1][1].body).connectorId).toBe(7);
  });

  it("ne promet rien d'une cible UDP", async () => {
    vi.stubGlobal("fetch", vi.fn().mockImplementation(async (path: string) => new Response(JSON.stringify(
      path === "/api/streams" ? { ports: { first: 20000, last: 20001 }, streams: [{ id: 1, name: "Jeu", protocol: "udp", listenPort: 20000, targetHost: "jeu", targetPort: 5, enabled: true, version: 1, connectorId: 7 }] }
        : path === "/api/connectors" ? { connectors } : { code: "" }))));
    render(Streams);
    expect(await screen.findByText("par maison")).toBeTruthy();
    await fireEvent.click(await screen.findByRole("button", { name: "Modifier" }));
    await fireEvent.click(screen.getByRole("button", { name: "Essayer" }));
    expect(await screen.findByText(/En UDP/)).toBeTruthy();
  });
});
