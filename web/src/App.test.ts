/** Application : la déconnexion n'est annoncée que si le serveur l'a faite. */
import { cleanup, fireEvent, render, screen } from "@testing-library/svelte";
import { afterEach, describe, expect, it, vi } from "vitest";
import App from "./App.svelte";
import { setLocale } from "./lib/i18n";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

/** Serveur factice connecté ; la déconnexion se comporte selon logout. */
function server(logout: () => Promise<Response>, me: object = {}) {
  const reply = (body: unknown) => new Response(JSON.stringify(body));
  vi.stubGlobal("fetch", vi.fn(async (path: string, init?: RequestInit) => {
    if (path === "/api/logout") return logout();
    if (path === "/api/setup") return reply({ needed: false });
    if (path === "/api/me") return reply({ email: "a@b.fr", csrf: "c", ...me });
    if (path === "/api/status") return reply({ caddy: true, lastError: "" });
    if (path === "/api/security/status") {
      return reply({ waf: { protected: 0, observing: 0, blocked: 0, observed: 0, diskLow: false }, crowdsec: { state: "disabled", protected: 0, active: 0, populated: false, sharedAddress: "" } });
    }
    if (path === "/api/logs/settings") return reply({ unavailable: "", status: { lost: 0, paused: false, failing: false, damaged: 0, oldest: 0, size: 0 } });
    if (path.startsWith("/api/stats")) return new Response('{"error":"logs_unavailable"}', { status: 503 });
    if (path === "/api/connectors") {
      if (init?.method === "POST") return reply({ connector: { id: 1, name: "chalet", enabled: true, version: 1 }, compose: "services:\n" });
      return reply({ port: 51820, error: "", image: "i", settings: { endpoint: "vpn.fr:51820", version: 2 }, connectors: [] });
    }
    return reply([]);
  }));
}

describe("déconnexion", () => {
  it("reste dans l'application si le serveur est injoignable", async () => {
    setLocale("fr");
    server(() => Promise.reject(new TypeError("down")));
    render(App);
    await fireEvent.click(await screen.findByRole("button", { name: "Se déconnecter" }));
    expect(await screen.findByText(/Gatewarden ne répond pas/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Se connecter" })).toBeNull();
  });

  it("revient à la connexion quand le serveur confirme", async () => {
    setLocale("fr");
    server(async () => new Response("{}"));
    render(App);
    await fireEvent.click(await screen.findByRole("button", { name: "Se déconnecter" }));
    expect(await screen.findByRole("button", { name: "Se connecter" })).toBeTruthy();
  });
});

describe("changement de page", () => {
  it("le bouton Précédent ne fait pas perdre le fichier d'un connecteur", async () => {
    setLocale("fr");
    location.hash = "#/connectors";
    server(async () => new Response("{}"));
    render(App);
    await fireEvent.click(await screen.findByRole("button", { name: "Ajouter un connecteur" }));
    await fireEvent.input(screen.getByLabelText("Nom"), { target: { value: "chalet" } });
    await fireEvent.click(screen.getByRole("button", { name: "Créer" }));
    await screen.findByLabelText("docker-compose.yml");
    location.hash = "#/hosts";
    const dialog = await screen.findByRole("alertdialog");
    expect(location.hash).toBe("#/connectors");
    expect(screen.getByLabelText("docker-compose.yml")).toBeTruthy();
    await fireEvent.click(dialog.querySelector(".danger")!);
    await screen.findByRole("button", { name: "Ajouter un hôte" });
    expect(location.hash).toBe("#/hosts");
  });
});

describe("double authentification exigée de tous", () => {
  it("n'ouvre que son activation à qui ne l'a pas", async () => {
    setLocale("fr");
    server(async () => new Response("{}"), { secondFactor: false, required: true });
    render(App);
    expect(await screen.findByText(/exigée de tous les administrateurs/)).toBeTruthy();
    expect(screen.getByRole("button", { name: "Configurer" })).toBeTruthy();
    expect(screen.queryByRole("navigation")).toBeNull();
    await fireEvent.click(screen.getByRole("button", { name: "Se déconnecter" }));
    expect(await screen.findByRole("button", { name: "Se connecter" })).toBeTruthy();
  });

  it("laisse entrer qui l'a", async () => {
    setLocale("fr");
    server(async () => new Response("{}"), { secondFactor: true, required: true, recoveryCodes: 10 });
    render(App);
    expect(await screen.findByRole("navigation")).toBeTruthy();
  });
});
