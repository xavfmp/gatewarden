/** Mise à jour des pays : décochée par défaut, suivie jusqu'au bout, échec expliqué. */
import { cleanup, fireEvent, render, screen } from "@testing-library/svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { setLocale } from "../lib/i18n";
import CountryUpdate from "./CountryUpdate.svelte";

const state = { enabled: false, month: "2026-11", running: false, tried: 0, problem: "" };

beforeEach(() => setLocale("fr"));
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

/** Affiche le réglage ; chaque appel reçoit la réponse suivante, puis la dernière. */
function open(...replies: object[]) {
  const spy = vi.fn(async (_path: string, _init: RequestInit) => new Response(JSON.stringify(replies.length > 1 ? replies.shift() : replies[0])));
  vi.stubGlobal("fetch", spy);
  render(CountryUpdate);
  return spy;
}

describe("CountryUpdate", () => {
  it("s'active, puis suit le téléchargement", async () => {
    vi.useFakeTimers();
    const spy = open(state, { ...state, enabled: true, running: true }, { ...state, enabled: true, month: "2026-12", tried: 1798097172 });
    await vi.advanceTimersByTimeAsync(10);
    expect(screen.getByText(/novembre 2026/)).toBeTruthy();
    const box = screen.getByLabelText(/chaque mois/) as HTMLInputElement;
    const button = screen.getByRole("button", { name: "Enregistrer ce choix" }) as HTMLButtonElement;
    expect([box.checked, button.disabled]).toEqual([false, true]);
    await fireEvent.click(box);
    await fireEvent.click(button);
    await vi.advanceTimersByTimeAsync(10);
    expect(spy.mock.calls[1][1]).toMatchObject({ method: "PUT", body: '{"enabled":true}' });
    expect(screen.getByRole("status").textContent).toContain("Téléchargement");
    await vi.advanceTimersByTimeAsync(2000);
    expect(screen.getByRole("status").textContent).toContain("décembre 2026");
    await vi.advanceTimersByTimeAsync(10_000);
    expect(spy).toHaveBeenCalledTimes(3); // fini : plus rien à suivre
  });

  it.each(["unreachable", "missing", "unreadable", "unwritable"])("explique l'échec %s", async (problem) => {
    open({ ...state, enabled: true, tried: 1798097172, problem });
    const text = (await screen.findByRole("alert")).textContent!;
    expect(text).not.toContain("countries.");
    expect(text).toContain("24/12/2026");
  });
});
