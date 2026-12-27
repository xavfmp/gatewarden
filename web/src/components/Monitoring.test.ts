/** Supervision : le jeton n'est montré qu'à sa création, et le remplacer ou le retirer se confirme. */
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/svelte";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { setLocale } from "../lib/i18n";
import Monitoring from "./Monitoring.svelte";

beforeEach(() => setLocale("fr"));
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

/** Affiche le réglage, d'abord ouvert ou non ; renvoie les changements demandés. */
async function open(enabled: boolean) {
  const calls: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (_: string, init: RequestInit) => {
    if (init.method !== "GET") calls.push(init.method!);
    if (init.method === "POST") return new Response(JSON.stringify({ enabled: true, created: 1800000000, lastRead: 0, token: `jeton-${calls.length}` }));
    if (init.method === "DELETE") return new Response(JSON.stringify({ enabled: false, created: 0, lastRead: 0 }));
    return new Response(JSON.stringify({ enabled, created: enabled ? 1800000000 : 0, lastRead: 0 }));
  }));
  render(Monitoring);
  await waitFor(() => screen.getAllByRole("button"));
  return calls;
}
const click = (name: string, i = 0) => fireEvent.click(screen.getAllByRole("button", { name })[i]);

it("s'active et montre le jeton une fois, avec les adresses", async () => {
  const calls = await open(false);
  expect(screen.queryByText(/\/metrics$/)).toBeNull();
  await click("Activer la supervision");
  expect((await screen.findByLabelText("Jeton de supervision")).textContent).toBe("jeton-1");
  expect(screen.getByText(/\/metrics$/)).toBeTruthy();
  expect(screen.getByText(/\/api\/v1\/status$/)).toBeTruthy();
  expect(calls).toEqual(["POST"]);
});

it("confirme avant de remplacer ou de retirer le jeton", async () => {
  const calls = await open(true);
  expect(screen.queryByLabelText("Jeton de supervision")).toBeNull();
  await click("Remplacer le jeton");
  await click("Annuler");
  expect(calls).toEqual([]);
  await click("Remplacer le jeton");
  await click("Remplacer le jeton", 1);
  await screen.findByText("jeton-1");
  await click("Désactiver");
  await click("Désactiver", 1);
  await screen.findByText(/désactivée/);
  expect(screen.queryByLabelText("Jeton de supervision")).toBeNull();
  expect(calls).toEqual(["POST", "DELETE"]);
});
