/** Connexion en une étape, ou deux quand le compte a la double authentification. */
import { cleanup, fireEvent, render, screen } from "@testing-library/svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { setLocale } from "../lib/i18n";
import { remember } from "../lib/session.svelte";
import Login from "./Login.svelte";

const open = { email: "a@b.fr", csrf: "c", version: "", source: "", secondFactor: true, required: false, recoveryCodes: 10 };
const reply = (body: unknown, status = 200) => async () => new Response(JSON.stringify(body), { status });

beforeEach(() => setLocale("fr"));
afterEach(() => {
  cleanup();
  remember();
  vi.unstubAllGlobals();
});

/** Affiche la connexion et passe la première étape ; answers répond dans l'ordre. */
async function start(...answers: (() => Promise<Response>)[]) {
  const spy = vi.fn();
  for (const a of answers) spy.mockImplementationOnce(a);
  vi.stubGlobal("fetch", spy);
  const ondone = vi.fn();
  render(Login, { props: { ondone } });
  await fireEvent.input(screen.getByLabelText("Adresse e-mail"), { target: { value: "a@b.fr" } });
  await fireEvent.input(screen.getByLabelText("Mot de passe"), { target: { value: "secret" } });
  await submit();
  const sent = () => spy.mock.calls.map(([path, init]) => [path, JSON.parse(init.body)]);
  return { ondone, sent };
}
const submit = () => fireEvent.submit(document.querySelector("form")!);
const type = (label: string, value: string) => fireEvent.input(screen.getByLabelText(label), { target: { value } });

describe("Login", () => {
  it("entre directement sans double authentification", async () => {
    const { ondone } = await start(reply(open));
    await vi.waitFor(() => expect(ondone).toHaveBeenCalledWith(open));
  });

  it("demande le code, et lui donne le clavier", async () => {
    const { ondone, sent } = await start(reply({ next: "code", ticket: "t1" }), reply(open));
    const field = await screen.findByLabelText("Code à six chiffres");
    expect(document.activeElement).toBe(field);
    expect(field.getAttribute("autocomplete")).toBe("one-time-code");
    expect(ondone).not.toHaveBeenCalled();
    await type("Code à six chiffres", "123456");
    await submit();
    await submit(); // double envoi : le code ne sert qu'une fois
    await vi.waitFor(() => expect(ondone).toHaveBeenCalledWith(open));
    expect(sent().slice(1)).toEqual([["/api/login/code", { ticket: "t1", code: "123456" }]]);
  });

  it("montre l'heure du serveur quand un code est refusé", async () => {
    await start(reply({ next: "code", ticket: "t1" }), reply({ error: "bad_code", now: Date.UTC(2020, 0, 1, 3, 4, 5) / 1000 }, 401));
    await screen.findByLabelText("Code à six chiffres");
    await submit();
    const problem = await screen.findByText(/Code refusé/);
    expect(problem.textContent).toContain(new Date(Date.UTC(2020, 0, 1, 3, 4, 5)).toLocaleTimeString("fr"));
    expect(screen.getByLabelText("Code à six chiffres").getAttribute("aria-invalid")).toBe("true");
  });

  it("accepte un code de secours", async () => {
    const { sent } = await start(reply({ next: "code", ticket: "t1" }), reply(open));
    await fireEvent.click(await screen.findByRole("button", { name: "Utiliser un code de secours" }));
    expect(document.activeElement).toBe(await screen.findByLabelText("Code de secours"));
    await type("Code de secours", "abcd-efgh");
    await submit();
    await vi.waitFor(() => expect(sent()[1][1].code).toBe("abcd-efgh"));
  });

  it("permet de revenir au mot de passe", async () => {
    await start(reply({ next: "code", ticket: "t1" }));
    await fireEvent.click(await screen.findByRole("button", { name: "Retour" }));
    expect((screen.getByLabelText("Mot de passe") as HTMLInputElement).value).toBe("");
  });

  it("revient au mot de passe quand le délai est passé", async () => {
    await start(reply({ next: "code", ticket: "t1" }), reply({ error: "login_expired" }, 401));
    await screen.findByLabelText("Code à six chiffres");
    await submit();
    expect(await screen.findByText(/Le délai est passé/)).toBeTruthy();
    expect((screen.getByLabelText("Mot de passe") as HTMLInputElement).value).toBe("");
    expect((screen.getByLabelText("Adresse e-mail") as HTMLInputElement).value).toBe("a@b.fr");
  });
});
