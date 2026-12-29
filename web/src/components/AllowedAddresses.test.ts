/** Adresses jamais bannies : ajouter, montrer un refus, et confirmer avant de retirer. */
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/svelte";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { setLocale } from "../lib/i18n";
import AllowedAddresses from "./AllowedAddresses.svelte";

beforeEach(() => setLocale("fr"));
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

/** Affiche la liste ; renvoie les appels faits et le nombre de relectures demandées. */
function open(reply = () => new Response("{}", { status: 201 })) {
  const calls: string[] = [];
  const onchange = vi.fn();
  vi.stubGlobal("fetch", vi.fn(async (path: string, init: RequestInit) => {
    calls.push(`${init.method} ${path} ${init.body ?? ""}`.trim());
    return reply();
  }));
  render(AllowedAddresses, { list: [{ id: 4, address: "192.0.2.7", note: "Maison" }], onchange });
  return { calls, onchange };
}

it("ajoute une adresse avec son commentaire, puis vide la saisie", async () => {
  const { calls, onchange } = open();
  const field = screen.getByLabelText("Adresse ou plage") as HTMLInputElement;
  await fireEvent.input(field, { target: { value: "198.51.100.0/24" } });
  await fireEvent.input(screen.getByLabelText("Commentaire"), { target: { value: "Bureau" } });
  await fireEvent.click(screen.getByRole("button", { name: "Ajouter" }));
  await waitFor(() => expect(onchange).toHaveBeenCalledOnce());
  expect(calls).toEqual(['POST /api/security/allowed {"address":"198.51.100.0/24","note":"Bureau"}']);
  expect(field.value).toBe("");
});

it("montre pourquoi une adresse est refusée, sans perdre la saisie", async () => {
  const { onchange } = open(() => new Response(JSON.stringify({ error: "validation", fields: [{ field: "address", code: "range_too_wide" }] }), { status: 422 }));
  const field = screen.getByLabelText("Adresse ou plage") as HTMLInputElement;
  await fireEvent.input(field, { target: { value: "0.0.0.0/0" } });
  await fireEvent.click(screen.getByRole("button", { name: "Ajouter" }));
  expect(await screen.findByText(/Plage trop large/)).toBeTruthy();
  expect(field.getAttribute("aria-invalid")).toBe("true");
  expect(field.value).toBe("0.0.0.0/0");
  expect(onchange).not.toHaveBeenCalled();
});

it("confirme avant de retirer une adresse", async () => {
  const { calls, onchange } = open();
  await fireEvent.click(screen.getByRole("button", { name: "Retirer 192.0.2.7" }));
  expect(screen.getByRole("alertdialog").textContent).toContain("192.0.2.7");
  expect(calls).toEqual([]);
  await fireEvent.click(screen.getByRole("button", { name: "Retirer" }));
  await waitFor(() => expect(onchange).toHaveBeenCalledOnce());
  expect(calls).toEqual(["DELETE /api/security/allowed/4"]);
});
