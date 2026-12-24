/** Annuaire LDAP : facultatif, réglé d'après un modèle, essayé avant d'être enregistré. */
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/svelte";
import { afterEach, describe, expect, it, vi } from "vitest";
import { setLocale } from "../lib/i18n";
import Directory from "./Directory.svelte";

const off = { enabled: false, url: "", startTls: false, ca: "", bindDn: "", hasPassword: false, base: "", filter: "", attrId: "", attrName: "", attrDisplay: "",
  attrMail: "", attrGroups: "", groupFilter: "", version: 1, status: { code: "", detail: "", since: 0 } };

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("Directory", () => {
  it("ne demande rien tant que l'annuaire n'est pas utilisé, puis applique un modèle et l'essaie", async () => {
    setLocale("fr");
    const spy = vi.fn().mockImplementation(async (path: string) => new Response(JSON.stringify(path.endsWith("test")
      ? { name: "alice", displayName: "Alice", groups: ["famille"] } : off)));
    vi.stubGlobal("fetch", spy);
    render(Directory);
    const enabled = await screen.findByLabelText("Utiliser un annuaire LDAP");
    expect(screen.queryByLabelText("Adresse du serveur")).toBeNull();
    await fireEvent.click(enabled);
    await fireEvent.change(screen.getByLabelText("Partir d’un modèle"), { target: { value: "Active Directory" } });
    await fireEvent.input(screen.getByLabelText("Adresse du serveur"), { target: { value: "ldap://ad.a.fr" } });
    expect(screen.getByText(/circulent en clair/)).toBeTruthy();
    await fireEvent.input(screen.getByLabelText("Mot de passe du compte de lecture"), { target: { value: "secret" } });
    await fireEvent.input(screen.getByLabelText("Essayer avec un nom"), { target: { value: "alice" } });
    await fireEvent.click(screen.getByRole("button", { name: "Essayer" }));
    await screen.findByText("Groupes : famille");
    const [path, init] = spy.mock.calls.at(-1)!;
    expect(path).toBe("/api/directory/test");
    expect(JSON.parse(init.body)).toMatchObject({ enabled: true, name: "alice", password: "secret", attrId: "objectGUID", attrName: "sAMAccountName", attrGroups: "memberOf" });
  });

  it("montre l'erreur sous son champ, même replié", async () => {
    setLocale("fr");
    vi.stubGlobal("fetch", vi.fn().mockImplementation(async (_: string, init: RequestInit) => init.method === "GET"
      ? new Response(JSON.stringify({ ...off, enabled: true }))
      : new Response(JSON.stringify({ error: "validation", fields: [{ field: "filter", code: "invalid_filter" }] }), { status: 422 })));
    render(Directory);
    await fireEvent.click(await screen.findByRole("button", { name: "Enregistrer" }));
    await waitFor(() => expect(document.getElementById("error-filter")!.textContent).toContain("%s"));
    expect(document.querySelector("details")!.open).toBe(true);
  });
});
