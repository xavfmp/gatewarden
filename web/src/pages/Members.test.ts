/** Membres : première étape expliquée, lien d'invitation, suppression confirmée. */
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { setLocale } from "../lib/i18n";
import Members from "./Members.svelte";

const alice = { id: 1, name: "alice", displayName: "Alice", email: "", groups: ["famille"], source: "local", enabled: true, hasPassword: false, passkeys: 2, lastLogin: 0, version: 3 };
const portal = { id: 7, kind: "portal", domains: ["auth.a.fr"], tls: "acme", forceHttps: true, enabled: true, version: 1 };
const url = "https://auth.a.fr/#invite=secret";

/** Simule l'API ; replies complète ou remplace les réponses. */
function server(replies: Record<string, unknown> = {}) {
  const all: Record<string, unknown> = {
    "GET /api/members": [alice], "GET /api/hosts": [portal], "GET /api/members/1/passkeys": [],
    "GET /api/portal/settings": { idle: 86400, lifetime: 604800, remember: 2592000, version: 1 },
    "POST /api/members/1/invite": { url, expiresAt: 1_900_000_000 }, "POST /api/members": alice, ...replies,
  };
  const spy = vi.fn().mockImplementation(async (path: string, init: RequestInit) => new Response(JSON.stringify(all[`${init.method} ${path}`] ?? [])));
  vi.stubGlobal("fetch", spy);
  return spy;
}
/** Appels faits avec cette méthode. */
const calls = (spy: ReturnType<typeof vi.fn>, method: string) => spy.mock.calls.filter(([, init]) => init.method === method);

beforeEach(() => setLocale("fr"));
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("Members", () => {
  it("explique la première étape quand il n'y a pas de page de connexion", async () => {
    server({ "GET /api/hosts": [], "GET /api/members": [] });
    render(Members);
    await fireEvent.click(await screen.findByRole("button", { name: "Créer la page de connexion" }));
    expect(screen.getByRole("heading", { name: "Nouvelle page de connexion" })).toBeTruthy();
    expect(screen.queryByLabelText("Adresse de la cible")).toBeNull();
    expect(screen.queryByRole("tab", { name: "Accès" })).toBeNull();
  });

  it("montre le lien d'invitation, une fois", async () => {
    server();
    render(Members);
    await fireEvent.click(await screen.findByRole("button", { name: "Lien d’invitation" }));
    expect(((await screen.findByLabelText("Lien d’invitation")) as HTMLInputElement).value).toBe(url);
    await fireEvent.click(screen.getByRole("button", { name: "Fermer" }));
    expect(screen.queryByLabelText("Lien d’invitation")).toBeNull();
  });

  it("ajoute un membre puis donne aussitôt son lien", async () => {
    const spy = server();
    render(Members);
    await screen.findByText("auth.a.fr");
    await fireEvent.click(screen.getByRole("button", { name: "Ajouter un membre" }));
    await fireEvent.input(screen.getByLabelText("Nom de connexion"), { target: { value: "alice" } });
    await fireEvent.input(screen.getByLabelText("Groupes"), { target: { value: "famille, , bureau" } });
    await fireEvent.click(screen.getByRole("button", { name: "Enregistrer" }));
    expect(((await screen.findByLabelText("Lien d’invitation")) as HTMLInputElement).value).toBe(url);
    expect(JSON.parse(calls(spy, "POST")[0][1].body)).toMatchObject({ name: "alice", groups: ["famille", "bureau"], enabled: true });
  });

  it("supprime après confirmation, avec la version affichée", async () => {
    const spy = server();
    render(Members);
    await fireEvent.click(await screen.findByRole("button", { name: "Supprimer" }));
    expect(calls(spy, "DELETE")).toHaveLength(0);
    await fireEvent.click(screen.getAllByRole("button", { name: "Supprimer" }).at(-1)!);
    await waitFor(() => expect(calls(spy, "DELETE")[0][0]).toBe("/api/members/1?version=3"));
  });

  it("prévient qu'un membre de l'annuaire supprimé peut revenir", async () => {
    server({ "GET /api/members": [{ ...alice, source: "ldap" }] });
    render(Members);
    await fireEvent.click(await screen.findByRole("button", { name: "Supprimer" }));
    expect(screen.getByText(/reviendra à sa prochaine connexion/)).toBeTruthy();
  });

  it("annonce les passkeys perdues avant de changer le nom de la page de connexion", async () => {
    const spy = server();
    render(Members);
    await fireEvent.click(await screen.findByRole("button", { name: "Modifier auth.a.fr" }));
    await fireEvent.input(screen.getByLabelText("Noms de domaine"), { target: { value: "sso.a.fr" } });
    await fireEvent.click(screen.getByRole("button", { name: "Enregistrer" }));
    expect(screen.getByRole("alertdialog").textContent).toContain("(2)");
    expect(calls(spy, "PUT")).toHaveLength(0);
    await fireEvent.click(screen.getByRole("button", { name: "Changer le nom" }));
    await waitFor(() => expect(JSON.parse(calls(spy, "PUT")[0][1].body).domains).toEqual(["sso.a.fr"]));
  });

  it("enregistre les durées dans l'unité du serveur", async () => {
    const spy = server({ "PUT /api/portal/settings": { idle: 7200, lifetime: 604800, remember: 2592000, version: 2 } });
    render(Members);
    await fireEvent.input(await screen.findByLabelText("Fermer après, sans visite (heures)"), { target: { value: "2" } });
    await fireEvent.submit(screen.getByLabelText("Durée maximale (jours)").closest("form")!);
    await screen.findByText("Enregistré");
    expect(JSON.parse(calls(spy, "PUT")[0][1].body)).toEqual({ idle: 7200, lifetime: 604800, remember: 2592000, version: 1 });
  });
});
