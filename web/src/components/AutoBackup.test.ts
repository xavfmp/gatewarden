/** Sauvegardes automatiques : état, empreinte d'un serveur SSH, secrets et mot de passe. */
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { setLocale } from "../lib/i18n";
import AutoBackup from "./AutoBackup.svelte";

const blank = {
  hour: 3, zone: "", keep: { all: false, days: 7, weeks: 4, months: 6 }, version: 1, folder: { enabled: false },
  sftp: { enabled: false, host: "", port: 0, user: "", dir: "", hostKey: "" }, s3: { enabled: false, endpoint: "", region: "", bucket: "", prefix: "", accessKey: "" },
  webdav: { enabled: false, url: "", username: "" }, hasPassphrase: false, hasS3Secret: false, hasWebdavPassword: false, publicKey: "", fingerprint: "", states: {}, next: 0, running: false,
};
const state = { okAt: 0, okName: "", okSize: 0, triedAt: 0, code: "", warning: "", due: false };
const s3 = { ...blank, version: 4, next: 1800000000, hasPassphrase: true, hasS3Secret: true, s3: { ...blank.s3, enabled: true, endpoint: "https://s3.fr", bucket: "b", accessKey: "AK" },
  states: { s3: { ...state, okAt: 1800000000, okSize: 2048, triedAt: 1800000100, code: "backup_auth" } } };

beforeEach(() => {
  setLocale("fr");
  URL.createObjectURL = vi.fn(() => "blob:x");
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

type Reply = object | { status: number; body: object };
/** Ouvre la fiche ; replies donne les réponses par « MÉTHODE chemin », sent retient les corps. */
async function open(settings: object = blank, replies: Record<string, (body: any) => Reply> = {}) {
  const sent: [string, any][] = [];
  vi.stubGlobal("fetch", vi.fn().mockImplementation(async (path: string, init: RequestInit) => {
    const key = `${init.method} ${path}`;
    const body = init.body ? JSON.parse(init.body as string) : null;
    if (init.method !== "GET") sent.push([key, body]);
    const reply: any = replies[key]?.(body) ?? (init.method === "GET" ? settings : { ...settings, version: 5 });
    return "status" in reply ? new Response(JSON.stringify(reply.body), { status: reply.status }) : new Response(JSON.stringify(reply));
  }));
  render(AutoBackup);
  await screen.findByText("Réglages des sauvegardes automatiques");
  return sent;
}
const type = (label: string, value: string) => fireEvent.input(screen.getByLabelText(label), { target: { value } });
const click = (name: string) => fireEvent.click(screen.getByRole("button", { name }));

describe("AutoBackup", () => {
  it("dit quand la prochaine copie part vraiment, et le relit", async () => {
    const at = (due: boolean, code = "") => ({ ...s3, states: { s3: { ...state, due, code } } });
    await open(at(true));
    expect(screen.getByText("Une première copie part d’ici quelques minutes.")).toBeTruthy();
    cleanup();
    await open(at(true, "backup_auth"));
    expect(screen.getByText("Nouvel essai automatique d’ici une heure au plus.")).toBeTruthy();
    cleanup();
    await open(at(false));
    expect(screen.getByText(/Prochaine sauvegarde/)).toBeTruthy();
  });

  it("refuse un nombre de copies vidé, qui effacerait des copies", async () => {
    const sent = await open(s3);
    await type("Jours", "");
    await click("Enregistrer");
    expect(sent).toHaveLength(0);
    expect(screen.getByLabelText("Jours").getAttribute("aria-invalid")).toBe("true");
  });

  it("laisse les réglages ouverts après le premier enregistrement, avec sa confirmation", async () => {
    await open(blank, { "PUT /api/backup/auto": () => s3 });
    await click("Enregistrer");
    expect(await screen.findByText("Enregistré")).toBeTruthy();
    expect(document.querySelector("details")!.open).toBe(true);
  });

  it("dit que rien n'est sauvegardé, réglages ouverts", async () => {
    await open();
    expect(screen.getByText(/rien n’est sauvegardé automatiquement/)).toBeTruthy();
    expect(document.querySelector("details")!.open).toBe(true);
    expect(screen.queryByRole("button", { name: "Sauvegarder maintenant" })).toBeNull();
  });

  it("montre la dernière réussite et la cause d'un échec, puis lance une sauvegarde", async () => {
    const sent = await open(s3);
    expect(screen.getByText("2 Kio")).toBeTruthy();
    expect(screen.getByText(/Échec le .* : Accès refusé/)).toBeTruthy();
    await click("Sauvegarder maintenant");
    expect(await screen.findByRole("button", { name: "Sauvegarde en cours…" })).toBeTruthy();
    expect(sent[0][0]).toBe("POST /api/backup/auto/run");
  });

  it("garde le secret du même serveur seulement, et envoie le mot de passe", async () => {
    const sent = await open(s3);
    expect(screen.getAllByText("Enregistré. Laissez vide pour le conserver.")).toHaveLength(2);
    await type("Votre mot de passe, pour enregistrer", "mdp");
    await click("Enregistrer");
    await waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0][1]).toMatchObject({ password: "mdp", passphrase: null, s3Secret: null, version: 4, keep: { days: 7 } });
    expect(await screen.findByText("Enregistré")).toBeTruthy();
    expect((screen.getByLabelText("Votre mot de passe, pour enregistrer") as HTMLInputElement).value).toBe("");
    await type("Adresse du service", "https://autre.fr");
    expect(screen.getAllByText("Enregistré. Laissez vide pour le conserver.")).toHaveLength(1);
  });

  it("fait confirmer une nouvelle phrase, et place les erreurs sous leur champ", async () => {
    const sent = await open(s3, { "PUT /api/backup/auto": () => ({ status: 422, body: { error: "validation", fields: [{ field: "s3.bucket", code: "required" }] } }) });
    await type("Phrase secrète des copies", "une phrase secrète");
    await click("Enregistrer");
    expect(screen.getByText("Les deux phrases sont différentes.")).toBeTruthy();
    expect(sent).toHaveLength(0);
    await type("Phrase secrète des copies, une seconde fois", "une phrase secrète");
    await click("Enregistrer");
    expect((await screen.findByText("Champ obligatoire.")).id).toBe("error-s3.bucket");
  });

  it("fait accepter l'empreinte d'un serveur SSH, qui ne vaut que pour lui", async () => {
    const sent = await open(blank, {
      "POST /api/backup/auto/key": () => ({ publicKey: "ssh-ed25519 AAAA gatewarden" }),
      "POST /api/backup/auto/test": (body) => (body.sftp.hostKey ? { warning: "" } : { status: 422, body: { error: "backup_host_key", hostKey: "ssh-ed25519 BBBB", fingerprint: "SHA256:xyz" } }),
    });
    await fireEvent.click(screen.getByLabelText("SFTP (comme scp)"));
    await click("Créer la clé de Gatewarden");
    expect((await screen.findByLabelText(/authorized_keys/) as HTMLTextAreaElement).value).toBe("ssh-ed25519 AAAA gatewarden");
    await type("Serveur", "nas");
    await click("Essayer");
    expect((await screen.findByRole("alert")).textContent).toContain("SHA256:xyz");
    expect(screen.queryByText(/ce n’est plus la clé/)).toBeNull();
    await click("Accepter cette empreinte");
    expect(await screen.findByText("Fichier d’essai écrit, relu et effacé.")).toBeTruthy();
    expect(sent.at(-1)![1].sftp).toMatchObject({ host: "nas", port: 22, hostKey: "ssh-ed25519 BBBB" });
    await type("Serveur", "nas2");
    await click("Essayer");
    expect(await screen.findByRole("alert")).toBeTruthy();
    expect(sent.at(-1)![1].sftp.hostKey).toBe("");
  });

  it("vérifie la phrase notée ailleurs", async () => {
    await open(s3, { "POST /api/backup/auto/check": (b) => (b.passphrase === "bonne" ? { ok: true } : { status: 422, body: { error: "backup_passphrase" } }) });
    await type("Vérifier la phrase que vous avez notée", "fausse");
    await click("Vérifier");
    expect(await screen.findByText("Ce n’est pas la phrase enregistrée.")).toBeTruthy();
    await type("Vérifier la phrase que vous avez notée", "bonne");
    await click("Vérifier");
    expect(await screen.findByText("C’est la bonne phrase.")).toBeTruthy();
  });

  it("liste les copies à la demande et les télécharge avec le mot de passe", async () => {
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    const sent = await open(s3, {
      "GET /api/backup/files": () => [{ destination: "s3", files: [{ name: "x.age", size: 2048, at: 1800000000 }], code: "" }, { destination: "webdav", files: [], code: "backup_timeout" }],
      "POST /api/backup/files/download": (b) => (b.password === "mdp" ? {} : { status: 401, body: { error: "invalid_credentials" } }),
    });
    await click("Voir les copies");
    expect(await screen.findByText("La destination ne répond pas.")).toBeTruthy();
    const button = screen.getByRole("button", { name: /Télécharger la copie/ });
    await fireEvent.click(button);
    expect(await screen.findByText("Mot de passe incorrect.")).toBeTruthy();
    await type("Votre mot de passe, pour télécharger", "mdp");
    await fireEvent.click(button);
    await waitFor(() => expect(HTMLAnchorElement.prototype.click).toHaveBeenCalled());
    expect(sent.at(-1)![1]).toEqual({ destination: "s3", name: "x.age", password: "mdp", code: "" });
  });
});
