/** Comptes d'administration : un double clic ne crée qu'un compte. */
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/svelte";
import { afterEach, describe, expect, it, vi } from "vitest";
import { setLocale } from "../lib/i18n";
import Users from "./Users.svelte";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("Users", () => {
  it("n'envoie qu'une fois sur un double clic", async () => {
    setLocale("fr");
    const spy = vi.fn().mockImplementation(async () => new Response("[]"));
    vi.stubGlobal("fetch", spy);
    render(Users, { props: { email: "a@b.fr" } });
    const form = screen.getByLabelText("Mot de passe").closest("form")!;
    fireEvent.submit(form);
    fireEvent.submit(form);
    // Lecture initiale, puis relecture après l'ajout.
    await waitFor(() => expect(spy.mock.calls.filter(([, init]) => init.method === "GET")).toHaveLength(2));
    expect(spy.mock.calls.filter(([, init]) => init.method === "POST")).toHaveLength(1);
  });
});
