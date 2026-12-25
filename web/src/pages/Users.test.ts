/** Comptes d'administration : ajout, retrait et double authentification de tous. */
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { setLocale } from "../lib/i18n";
import { remember, session } from "../lib/session.svelte";
import Users from "./Users.svelte";

const me = { email: "a@b.fr", csrf: "", version: "", source: "", secondFactor: true, required: false, recoveryCodes: 10 };
const users = [{ id: 1, email: "a@b.fr", secondFactor: true }, { id: 2, email: "c@d.fr", secondFactor: true }, { id: 3, email: "e@f.fr", secondFactor: false }];

beforeEach(() => setLocale("fr"));
afterEach(() => {
  cleanup();
  remember();
  vi.unstubAllGlobals();
});

/** Affiche la page ; refusal répond aux modifications. */
async function show(refusal?: { status: number; error: string }) {
  const spy = vi.fn(async (_path: string, init: RequestInit) =>
    init.method === "GET" ? new Response(JSON.stringify(users)) : new Response(JSON.stringify(refusal ?? { ok: true }), { status: refusal?.status ?? 200 }));
  vi.stubGlobal("fetch", spy);
  render(Users, { props: { email: "a@b.fr" } });
  await screen.findByText("c@d.fr");
  return () => spy.mock.calls.filter(([, init]) => init.method !== "GET").map(([path, init]) => [init.method, path, JSON.parse(init.body as string)]);
}
const type = (field: HTMLElement, value: string) => fireEvent.input(field, { target: { value } });
/** Remplit et valide la demande de confirmation. */
async function confirm(code = "123456") {
  await type(document.querySelector("#confirm")!, "secret");
  const field = document.querySelector<HTMLElement>("#confirm-code");
  if (field) await type(field, code);
  await fireEvent.submit(screen.getByRole("alertdialog").querySelector("form")!);
}

describe("Users", () => {
  it("n'envoie qu'une fois sur un double clic, avec le mot de passe du demandeur", async () => {
    const sent = await show();
    await type(screen.getByLabelText("Adresse e-mail"), "g@h.fr");
    await type(screen.getByLabelText("Mot de passe"), "motdepasse12");
    await type(screen.getByLabelText("Votre mot de passe actuel"), "secret");
    expect(screen.queryByLabelText("Code à six chiffres")).toBeNull(); // ce compte n'en a pas
    const form = screen.getByLabelText("Mot de passe").closest("form")!;
    fireEvent.submit(form);
    fireEvent.submit(form);
    await waitFor(() => expect((screen.getByLabelText("Mot de passe") as HTMLInputElement).value).toBe(""));
    expect(sent()).toEqual([["POST", "/api/users", { email: "g@h.fr", password: "motdepasse12", current: "secret", code: "" }]]);
  });

  it("demande le code quand le serveur le réclame", async () => {
    await show({ status: 401, error: "code_required" });
    await fireEvent.submit(screen.getByLabelText("Mot de passe").closest("form")!);
    expect(await screen.findByText("Saisissez aussi le code.")).toBeTruthy();
    expect(screen.getByLabelText("Code à six chiffres").getAttribute("aria-invalid")).toBe("true");
  });

  it("supprime un compte, ou lui retire la double authentification", async () => {
    remember(me);
    const sent = await show();
    expect(screen.queryByRole("button", { name: "Désactiver : e@f.fr" })).toBeNull(); // il ne l'a pas
    expect(screen.queryByRole("button", { name: "Supprimer : a@b.fr" })).toBeNull(); // soi-même
    await fireEvent.click(screen.getByRole("button", { name: "Supprimer : e@f.fr" }));
    await confirm();
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
    await fireEvent.click(screen.getByRole("button", { name: "Désactiver : c@d.fr" }));
    await confirm("654321");
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
    expect(sent()).toEqual([
      ["DELETE", "/api/users/3", { password: "secret", code: "123456" }],
      ["POST", "/api/users/2/second-factor/disable", { password: "secret", code: "654321" }],
    ]);
  });

  it("ne laisse l'exiger de tous qu'à qui l'a", async () => {
    await show();
    expect(screen.queryByRole("button", { name: "L’exiger de tous" })).toBeNull();
    expect(screen.getByRole("link", { name: "Mon compte" }).getAttribute("href")).toBe("#/account");
    cleanup();
    remember(me);
    const sent = await show();
    await fireEvent.click(screen.getByRole("button", { name: "L’exiger de tous" }));
    await confirm();
    expect(await screen.findByText("Exigée de tous les administrateurs.")).toBeTruthy();
    expect(session.required).toBe(true);
    expect(sent()).toEqual([["PUT", "/api/second-factor/required", { required: true, password: "secret", code: "123456" }]]);
  });

  it("garde la demande ouverte après un refus", async () => {
    await show({ status: 409, error: "last_admin" });
    await fireEvent.click(screen.getByRole("button", { name: "Supprimer : e@f.fr" }));
    await confirm();
    expect(await screen.findByRole("alert")).toBeTruthy();
    expect(screen.getByRole("alertdialog")).toBeTruthy();
  });
});
