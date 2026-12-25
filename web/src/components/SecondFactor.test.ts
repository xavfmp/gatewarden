/** Double authentification : activation, codes de secours, retrait. */
import { cleanup, fireEvent, render, screen } from "@testing-library/svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { setLocale } from "../lib/i18n";
import { retained } from "../lib/leave";
import { remember, session } from "../lib/session.svelte";
import SecondFactor from "./SecondFactor.svelte";

const secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
const codes = Array.from({ length: 10 }, (_, i) => `aaaa-bbb${i}`);
const base = { email: "a@b.fr", csrf: "", version: "", source: "", secondFactor: false, required: false, recoveryCodes: 0 };

beforeEach(() => {
  setLocale("fr");
  remember(base);
});
afterEach(() => {
  cleanup();
  remember();
  vi.unstubAllGlobals();
});

/** Affiche le composant face à un serveur dont answers donne les réponses par chemin. */
function show(answers: Record<string, () => [number, unknown]>) {
  const spy = vi.fn(async (path: string, _init: RequestInit) => {
    const [status, body] = answers[path]();
    return new Response(JSON.stringify(body), { status });
  });
  vi.stubGlobal("fetch", spy);
  const ondone = vi.fn();
  render(SecondFactor, { props: { email: "a@b.fr", ondone } });
  return { ondone, sent: () => spy.mock.calls.map(([path, init]) => [path, JSON.parse(init.body as string)]) };
}
const type = (label: string, value: string) => fireEvent.input(screen.getByLabelText(label), { target: { value } });
const click = (name: string) => fireEvent.click(screen.getByRole("button", { name }));

/** Va jusqu'au QR code. */
async function scan(enable: () => [number, unknown]) {
  const page = show({ "/api/me/second-factor": () => [200, { secret, uri: `otpauth://totp/Gatewarden:a%40b.fr?secret=${secret}&issuer=Gatewarden` }], "/api/me/second-factor/enable": enable });
  await type("Votre mot de passe", "secret");
  await click("Configurer");
  await screen.findByRole("img", { name: "QR code à scanner" });
  return page;
}

describe("SecondFactor", () => {
  it("montre la clé, puis les codes de secours, et attend qu'ils soient notés", async () => {
    const { ondone, sent } = await scan(() => [200, { codes }]);
    expect(screen.getByText("JBSW Y3DP EHPK 3PXP JBSW Y3DP EHPK 3PXP")).toBeTruthy();
    expect(session.secondFactor).toBe(false); // rien n'est actif avant le premier code
    await type("Code à six chiffres", "123456");
    await click("Activer");
    const list = (await screen.findByLabelText("Vos codes de secours")) as HTMLTextAreaElement;
    expect(list.value.split("\n")).toEqual(codes);
    expect(session).toMatchObject({ secondFactor: true, recoveryCodes: 10 });
    expect(sent()).toEqual([["/api/me/second-factor", { password: "secret" }], ["/api/me/second-factor/enable", { code: "123456" }]]);

    expect(retained("#/hosts")).toBe(true); // ni par le menu
    await click("Terminer"); // ni par le bouton
    expect(ondone).not.toHaveBeenCalled();
    expect(await screen.findByText(/puis cochez cette case/)).toBeTruthy();
    await fireEvent.click(screen.getByLabelText("J’ai noté ces codes"));
    expect(retained("#/hosts")).toBe(false);
    await click("Terminer");
    expect(ondone).toHaveBeenCalledOnce();
    expect(await screen.findByText("Codes de secours restants : 10")).toBeTruthy();
    expect(document.body.textContent).not.toContain(codes[0]);
  });

  it("garde le QR code après un code refusé, et recommence après le délai", async () => {
    let answer: [number, unknown] = [401, { error: "bad_code", now: 1 }];
    await scan(() => answer);
    await click("Activer");
    expect(await screen.findByText(/Heure du serveur/)).toBeTruthy();
    expect(screen.getByRole("img", { name: "QR code à scanner" })).toBeTruthy();
    answer = [409, { error: "enroll_expired" }];
    await click("Activer");
    expect(await screen.findByText(/nouveau QR code/)).toBeTruthy();
    expect(screen.getByRole("button", { name: "Configurer" })).toBeTruthy();
  });

  it("la retire contre le mot de passe et un code, sans fermer la demande en cas de refus", async () => {
    remember({ ...base, secondFactor: true, recoveryCodes: 2 });
    let answer: [number, unknown] = [401, { error: "used_code", now: 1 }];
    const { sent } = show({ "/api/me/second-factor/disable": () => answer });
    expect(screen.getByText("Codes de secours restants : 2").className).toContain("error");
    await click("Désactiver");
    expect(document.activeElement).toBe(screen.getByLabelText("Votre mot de passe"));
    await type("Votre mot de passe", "secret");
    await type("Code à six chiffres", "123456");
    const dialog = screen.getByRole("alertdialog");
    await fireEvent.submit(dialog.querySelector("form")!);
    expect(await screen.findByText(/Attendez le suivant/)).toBeTruthy();
    answer = [200, { ok: true }];
    await fireEvent.submit(dialog.querySelector("form")!);
    expect(await screen.findByRole("button", { name: "Configurer" })).toBeTruthy();
    expect(sent()[1]).toEqual(["/api/me/second-factor/disable", { password: "secret", code: "123456" }]);
  });

  it("laisse continuer si un autre onglet l'a activée", async () => {
    const { ondone } = show({ "/api/me/second-factor": () => [409, { error: "second_factor_on" }] });
    await click("Configurer");
    await vi.waitFor(() => expect(ondone).toHaveBeenCalledOnce());
  });

  it("suit le nombre de codes de secours, et vide un code qui a servi pour rien", async () => {
    remember({ ...base, secondFactor: true, recoveryCodes: 4 });
    vi.stubGlobal("fetch", vi.fn(async () => new Response('{"error":"internal"}', { status: 500, headers: { "X-Recovery-Codes": "3" } })));
    render(SecondFactor, { props: { email: "a@b.fr" } });
    await click("Désactiver");
    await type("Code à six chiffres", "123456");
    await fireEvent.submit(screen.getByRole("alertdialog").querySelector("form")!);
    expect(await screen.findByText("Codes de secours restants : 3")).toBeTruthy();
    await vi.waitFor(() => expect((screen.getByLabelText("Code à six chiffres") as HTMLInputElement).value).toBe(""));
  });

  it("refait les codes de secours", async () => {
    remember({ ...base, secondFactor: true, recoveryCodes: 2 });
    show({ "/api/me/second-factor/codes": () => [200, { codes }] });
    await click("Refaire les codes de secours");
    await fireEvent.submit(screen.getByRole("alertdialog").querySelector("form")!);
    expect(((await screen.findByLabelText("Vos codes de secours")) as HTMLTextAreaElement).value).toContain("aaaa-bbb9");
    expect(session.recoveryCodes).toBe(10);
  });
});
