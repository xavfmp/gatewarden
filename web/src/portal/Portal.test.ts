/** Portail des membres : où mène chaque adresse, et ce que dit chaque refus. */
import { readFileSync, readdirSync } from "node:fs";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/svelte";
import { afterEach, describe, expect, it, vi } from "vitest";
import Portal from "./Portal.svelte";
import { nav } from "./api";
import { texts } from "./texts";

const account = { name: "alice", displayName: "Alice", source: "local", hasPassword: true, passkeySession: false, recent: true, passkeys: [],
  sessions: [{ agent: "Mozilla/5.0 (Windows NT 10.0) Firefox/140.0", createdAt: 1_800_000_000, lastSeen: 1_800_000_000, current: true }] };
const site = "to=https%3A%2F%2Fphotos.a.fr%2Falbum%3Fx%3D1&state=abc";

/** Ouvre le portail à cette adresse ; replies donne [code HTTP, réponse] par appel. */
function open(address: string, replies: Record<string, [number, unknown] | (() => [number, unknown])>) {
  history.replaceState(null, "", address);
  const calls: string[] = [];
  const bodies: Record<string, unknown> = {};
  vi.stubGlobal("fetch", vi.fn().mockImplementation(async (path: string, init: RequestInit) => {
    const key = `${init.method} ${path}`;
    calls.push(key);
    if (init.body) bodies[key] = JSON.parse(init.body as string);
    const reply = replies[key] ?? [404, { error: "not_found" }];
    const [status, body] = typeof reply === "function" ? reply() : reply;
    return new Response(JSON.stringify(body), { status });
  }));
  const go = vi.spyOn(nav, "go").mockImplementation(() => {});
  render(Portal);
  return { calls, bodies, go };
}

const anonymous: [number, unknown] = [401, { error: "unauthorized" }];

/** Remplit et envoie le formulaire de connexion. */
async function signIn() {
  await fireEvent.input(await screen.findByLabelText("Name"), { target: { value: "alice" } });
  await fireEvent.input(screen.getByLabelText("Password"), { target: { value: "secret" } });
  await fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("portail", () => {
  it("connecte puis ouvre le site demandé", async () => {
    let session = false;
    const { bodies, go } = open(`/?${site}`, {
      "GET /api/me": () => (session ? [200, {}] : anonymous),
      "POST /api/login": () => ((session = true), [200, { ok: true }]),
    });
    expect((await screen.findByText("photos.a.fr")).tagName).toBe("STRONG");
    await fireEvent.click(screen.getByLabelText("Stay signed in on this device"));
    await signIn();
    await waitFor(() => expect(go).toHaveBeenCalledWith(`/go?${site}`));
    expect(bodies["POST /api/login"]).toEqual({ name: "alice", password: "secret", remember: true });
  });

  it("ne redemande rien à un membre déjà connecté", async () => {
    const { go } = open(`/?${site}`, { "GET /api/me": [200, {}] });
    await waitFor(() => expect(go).toHaveBeenCalledWith(`/go?${site}`));
  });

  it("propose un autre compte sans utiliser la session ouverte", async () => {
    const { calls, go } = open(`/?switch=1&${site}`, { "GET /api/me": [200, {}] });
    await screen.findByLabelText("Password");
    expect(calls).toEqual([]);
    expect(go).not.toHaveBeenCalled();
  });

  it("dit que les cookies sont refusés, sans tourner en boucle", async () => {
    const { go } = open(`/?${site}`, { "GET /api/me": anonymous, "POST /api/login": [200, { ok: true }] });
    await signIn();
    expect((await screen.findByRole("alert")).textContent).toBe(texts.en["error.cookies"]);
    expect(go).not.toHaveBeenCalled();
  });

  it("explique un refus et garde le nom saisi", async () => {
    open("/", { "GET /api/me": anonymous, "POST /api/login": [401, { error: "invalid_credentials" }] });
    await signIn();
    expect((await screen.findByRole("alert")).textContent).toBe("Incorrect name or password.");
    expect((screen.getByLabelText("Name") as HTMLInputElement).value).toBe("alice");
  });

  it("invitation : montre à qui elle est destinée, puis choisit le mot de passe", async () => {
    const { calls, bodies, go } = open("/#invite=jeton", {
      "POST /api/invite": [200, { name: "alice", displayName: "Alice" }], "POST /api/invite/password": [200, { ok: true }],
    });
    await screen.findByRole("heading", { name: "Welcome, Alice" });
    expect(calls).toEqual(["POST /api/invite"]);
    await fireEvent.input(screen.getByLabelText("New password"), { target: { value: "un long mot de passe" } });
    await fireEvent.click(screen.getByRole("button", { name: "Use this password" }));
    await waitFor(() => expect(go).toHaveBeenCalledWith("/"));
    expect(bodies["POST /api/invite/password"]).toEqual({ token: "jeton", password: "un long mot de passe" });
  });

  it("invitation expirée : dit quoi faire, sans formulaire", async () => {
    open("/#invite=vieux", { "POST /api/invite": [404, { error: "invite_invalid" }] });
    expect((await screen.findByRole("alert")).textContent).toContain("Ask the person who sent it");
    expect(screen.queryByLabelText("New password")).toBeNull();
  });

  it("mon compte : redemande une connexion avant un changement, puis le fait", async () => {
    let recent = false;
    open("/", {
      "GET /api/me": [200, {}], "GET /api/account": () => [200, { ...account, recent }],
      "POST /api/account/password": () => (recent ? [200, { ok: true }] : [403, { error: "needs_recent" }]),
      "POST /api/login": () => ((recent = true), [200, { ok: true }]),
    });
    await screen.findByText("Firefox, Windows");
    await fireEvent.input(screen.getByLabelText("New password"), { target: { value: "un long mot de passe" } });
    await fireEvent.click(screen.getByRole("button", { name: "Use this password" }));
    await screen.findByText("Sign in again to change your account.");
    await signIn();
    await screen.findByText("Saved");
  });

  it("mon compte : un membre LDAP ne change pas son mot de passe ici", async () => {
    open("/", { "GET /api/me": [200, {}], "GET /api/account": [200, { ...account, source: "ldap" }] });
    await screen.findByText(texts.en.ldap);
    expect(screen.queryByLabelText("New password")).toBeNull();
  });

  it("site qui exige une passkey : pas de mot de passe, et où en ajouter une", async () => {
    vi.stubGlobal("PublicKeyCredential", class {});
    Object.defineProperty(navigator, "credentials", { value: { get: vi.fn().mockRejectedValue(new DOMException("", "NotAllowedError")) }, configurable: true });
    open(`/?${site}&need=passkey`, { "POST /api/passkeys/login/begin": [200, { publicKey: { challenge: "AQI" } }] });
    expect(screen.queryByLabelText("Password")).toBeNull();
    expect(screen.getByRole("link", { name: "My account" }).getAttribute("href")).toBe("/");
    await fireEvent.click(screen.getByRole("button", { name: "Sign in with a passkey" }));
    expect((await screen.findByRole("alert")).textContent).toBe(texts.en["error.passkey_cancelled"]);
  });

  it("mon compte : renomme et retire une passkey, après confirmation", async () => {
    const { calls, bodies } = open("/", {
      "GET /api/me": [200, {}], "GET /api/account": [200, { ...account, passkeys: [{ id: 4, name: "Phone", createdAt: 1_800_000_000, lastUsed: 0 }] }],
      "PATCH /api/passkeys/4": [200, { ok: true }], "DELETE /api/passkeys/4": [409, { error: "last_means" }],
    });
    await fireEvent.click(await screen.findByRole("button", { name: "Rename Phone" }));
    await fireEvent.input(screen.getByLabelText("Passkey name"), { target: { value: "Blue key" } });
    await fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(bodies["PATCH /api/passkeys/4"]).toEqual({ name: "Blue key" }));
    await fireEvent.click(await screen.findByRole("button", { name: "Remove Phone" }));
    expect(calls).not.toContain("DELETE /api/passkeys/4");
    await fireEvent.click(screen.getByRole("button", { name: "Remove" }));
    expect((await screen.findByRole("alert")).textContent).toBe(texts.en["error.last_means"]);
  });

  it("chaque erreur du portail a un texte", () => {
    const dir = "../internal/portal";
    const source = readdirSync(dir).filter((f) => f.endsWith(".go") && !f.endsWith("_test.go")).map((f) => readFileSync(`${dir}/${f}`, "utf8")).join("\n");
    const codes = new Set([...source.matchAll(/fail\(w, [^,]+, "(\w+)"\)/g)].map((m) => m[1]));
    expect(codes.size).toBeGreaterThan(8);
    codes.delete("forbidden"); // réponse aux applications, jamais à cette page
    for (const code of codes) expect(Object.keys(texts.fr), code).toContain(`error.${code}`);
  });
});
