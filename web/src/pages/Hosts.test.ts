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
  it("relit la liste quand on ferme la fiche sans enregistrer", async () => {
    setLocale("fr");
    const host = { id: 1, domains: ["a.fr"], scheme: "http", targetHost: "app", targetPort: 80, tls: "acme", enabled: true, version: 1 };
    const spy = vi.fn().mockImplementation(async () => new Response(JSON.stringify([host])));
    vi.stubGlobal("fetch", spy);
    render(Hosts);
    await fireEvent.click(await screen.findByRole("button", { name: "Modifier" }));
    await fireEvent.click(screen.getByRole("button", { name: "Annuler" }));
    await waitFor(() => expect(spy.mock.calls.filter(([path]) => path === "/api/hosts")).toHaveLength(2));
  });
});
