/** Sauvegarde et restauration : contrôles avant l'envoi, confirmation, attente du redémarrage. */
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/svelte";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { insecure, restartDelays } from "../lib/backup";
import { setLocale } from "../lib/i18n";
import Backup from "./Backup.svelte";
import Setup from "./Setup.svelte";

const file = () => new File(["age-encryption.org/v1"], "gatewarden.age");
const button = (name: string) => screen.getByRole("button", { name });
const type = (label: string, value: string) => fireEvent.input(screen.getByLabelText(label), { target: { value } });
const pick = (f: File) => fireEvent.change(screen.getByLabelText("Fichier de sauvegarde"), { target: { files: [f] } });

/** Joue le serveur : l'instance change après before lectures de la sonde ; les
 *  autres appels reçoivent answer. */
function serve(answer: () => Response, before = 2) {
  let probes = 0;
  const spy = vi.fn().mockImplementation(async (path: string) => {
    if (path === "/api/backup/auto") return new Promise(() => {}); // testé à part : AutoBackup.test.ts
    if (path !== "/api/health") return answer();
    probes++;
    if (probes === 2) throw new TypeError("redémarrage");
    return new Response("{}", { headers: { "X-Gatewarden-Instance": probes > before ? "b" : "a" } });
  });
  vi.stubGlobal("fetch", spy);
  return spy;
}
const sent = (spy: ReturnType<typeof serve>, path: string) => spy.mock.calls.filter(([p]) => p === path);
/** Tous les appels, sauf la lecture des sauvegardes automatiques, en haut de la page. */
const asked = (spy: ReturnType<typeof serve>) => spy.mock.calls.map(([p]) => p).filter((p) => p !== "/api/backup/auto");
const refuse = (status: number, error: string) => () => new Response(JSON.stringify({ error }), { status });

beforeEach(() => {
  setLocale("fr");
  Object.assign(restartDelays, { poll: 5, limit: 200 });
  URL.createObjectURL = vi.fn(() => "blob:x");
  URL.revokeObjectURL = vi.fn();
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("Sauvegarde", () => {
  /** Remplit la fiche de sauvegarde. */
  async function fill(again = "une phrase secrète") {
    await type("Phrase secrète", "une phrase secrète");
    await type("Phrase secrète, une seconde fois", again);
    await type("Votre mot de passe", "mot de passe");
  }

  it("signale deux phrases différentes sans rien envoyer", async () => {
    const spy = serve(refuse(500, "internal"));
    render(Backup);
    await fill("une phrase secrete");
    await fireEvent.click(button("Télécharger la sauvegarde"));
    expect(screen.getByText("Les deux phrases sont différentes.")).toBeTruthy();
    expect(asked(spy)).toEqual([]);
  });

  it("télécharge une seule fois sur un double clic, puis vide les secrets", async () => {
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    const spy = serve(() => new Response("x", { headers: { "Content-Disposition": 'attachment; filename="gatewarden-2026.age"' } }));
    render(Backup);
    await fill();
    const form = screen.getByLabelText("Phrase secrète").closest("form")!;
    fireEvent.submit(form);
    fireEvent.submit(form);
    expect(await screen.findByText(/gatewarden-2026\.age/)).toBeTruthy();
    expect(click).toHaveBeenCalledTimes(1);
    expect(sent(spy, "/api/backup")).toHaveLength(1);
    expect(JSON.parse(sent(spy, "/api/backup")[0][1].body)).toEqual({ code: "", password: "mot de passe", passphrase: "une phrase secrète" });
    for (const label of ["Phrase secrète", "Phrase secrète, une seconde fois", "Votre mot de passe"]) {
      expect((screen.getByLabelText(label) as HTMLInputElement).value).toBe("");
    }
  });

  it("montre l'erreur sous le champ et garde la saisie", async () => {
    serve(refuse(401, "invalid_credentials"));
    render(Backup);
    await fill();
    await fireEvent.click(button("Télécharger la sauvegarde"));
    const field = screen.getByLabelText("Votre mot de passe") as HTMLInputElement;
    await waitFor(() => expect(field.getAttribute("aria-invalid")).toBe("true"));
    expect(document.getElementById(field.getAttribute("aria-describedby")!)!.textContent).toBe("Mot de passe incorrect.");
    expect(field.value).toBe("mot de passe");
  });

  it("prévient quand la page est lue en HTTP depuis une autre machine", () => {
    expect(insecure({ protocol: "http:", hostname: "192.168.1.10" })).toBe(true);
    for (const hostname of ["localhost", "127.0.0.1", "[::1]"]) expect(insecure({ protocol: "http:", hostname })).toBe(false);
    expect(insecure({ protocol: "https:", hostname: "gw.exemple.fr" })).toBe(false);
  });
});

describe("Restauration", () => {
  /** Ouvre la page et remplit la fiche de restauration. */
  async function fill() {
    render(Backup);
    await pick(file());
    await type("Phrase secrète de la sauvegarde", "une phrase secrète");
    await type("Votre mot de passe actuel", "mot de passe");
    await fireEvent.click(button("Restaurer"));
  }

  it("demande confirmation, attend le redémarrage, puis renvoie à la connexion", async () => {
    const spy = serve(() => new Response('{"ok":true}', { status: 202 }), 4);
    await fill();
    expect(asked(spy)).toEqual([]);
    const dialog = screen.getByRole("alertdialog");
    expect(dialog.textContent).toContain("comptes");
    await fireEvent.click(dialog.querySelector(".danger")!);
    expect(await screen.findByText(/Sauvegarde restaurée/)).toBeTruthy();
    const form: FormData = sent(spy, "/api/restore")[0][1].body;
    expect([...form.keys()]).toEqual(["password", "passphrase", "file"]);
    expect(button("Se connecter")).toBeTruthy();
  });

  it("dit quoi faire si Gatewarden ne revient pas", async () => {
    serve(() => new Response("{}", { status: 202 }), 1e9);
    await fill();
    await fireEvent.click(screen.getByRole("alertdialog").querySelector(".danger")!);
    expect((await screen.findByRole("alert")).textContent).toContain("docker compose logs");
  });

  it("montre une phrase refusée sous son champ, sans perdre la saisie", async () => {
    serve(refuse(422, "backup_passphrase"));
    await fill();
    await fireEvent.click(screen.getByRole("alertdialog").querySelector(".danger")!);
    const field = screen.getByLabelText("Phrase secrète de la sauvegarde") as HTMLInputElement;
    await waitFor(() => expect(field.getAttribute("aria-invalid")).toBe("true"));
    expect(field.value).toBe("une phrase secrète");
  });

  it("refuse un fichier trop gros sans l'envoyer", async () => {
    const spy = serve(refuse(500, "internal"));
    render(Backup);
    const big = file();
    Object.defineProperty(big, "size", { value: 65 * 1024 * 1024 });
    await pick(big);
    await fireEvent.click(button("Restaurer"));
    expect(screen.getByText("Fichier trop gros : 64 Mio au plus.")).toBeTruthy();
    expect(screen.queryByRole("alertdialog")).toBeNull();
    expect(asked(spy)).toEqual([]);
  });
});

describe("Initialisation", () => {
  it("propose de restaurer au lieu de créer un compte, avec le jeton", async () => {
    const spy = serve(() => new Response("{}", { status: 202 }), 3);
    const ondone = vi.fn();
    render(Setup, { ondone });
    await fireEvent.click(button("Restaurer une sauvegarde"));
    expect(screen.queryByLabelText("Mot de passe")).toBeNull();
    await type("Jeton d’initialisation", " jeton ");
    await pick(file());
    await type("Phrase secrète de la sauvegarde", "une phrase secrète");
    await fireEvent.click(button("Restaurer")); // rien à remplacer : pas de confirmation
    await fireEvent.click(await screen.findByRole("button", { name: "Se connecter" }));
    expect(ondone).toHaveBeenCalled();
    const form: FormData = sent(spy, "/api/setup/restore")[0][1].body;
    expect(form.get("token")).toBe("jeton");
  });
});
