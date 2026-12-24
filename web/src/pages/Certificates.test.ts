/** Page des certificats : les importés, leur échéance et leur usage. */
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/svelte";
import { afterEach, expect, it, vi } from "vitest";
import { setLocale } from "../lib/i18n";
import Certificates from "./Certificates.svelte";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it("liste les certificats importés, rappelle qu'ils ne sont pas renouvelés et permet d'en supprimer", async () => {
  setLocale("fr");
  const imported = [{ id: 5, name: "Joker", names: ["*.a.fr"], issuer: "CA", notAfter: 1_900_000_000, state: "expiring", hosts: ["x.a.fr"] }];
  const spy = vi.fn().mockImplementation(async (path, init) => {
    if (init.method === "DELETE") return new Response(JSON.stringify({ error: "certificate_in_use" }), { status: 409 });
    return new Response(JSON.stringify(path === "/api/certificates/custom" ? imported : []));
  });
  vi.stubGlobal("fetch", spy);
  render(Certificates);
  expect(await screen.findByText("Joker")).toBeTruthy();
  expect(screen.getByText(/Gatewarden ne les renouvelle pas/)).toBeTruthy();
  expect(screen.getByText("Expire bientôt")).toBeTruthy();
  expect(screen.getByText(/x\.a\.fr/)).toBeTruthy();
  await fireEvent.click(screen.getByRole("button", { name: "Supprimer" }));
  await fireEvent.click(screen.getByRole("alertdialog").querySelector(".danger")!);
  await waitFor(() => expect(screen.getByRole("alert").textContent).toContain("utilisé"));
});
