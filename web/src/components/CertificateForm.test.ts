/** Import d'un certificat : fichiers, clé jamais réaffichée, erreurs au bon endroit. */
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/svelte";
import { afterEach, describe, expect, it, vi } from "vitest";
import { setLocale } from "../lib/i18n";
import CertificateForm from "./CertificateForm.svelte";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const existing = { id: 5, name: "Joker", names: ["*.a.fr"], issuer: "CA", notAfter: 1, state: "valid" as const, hosts: [] };

/** Affiche la fiche ; l'API répond status et body. */
function show(certificate: typeof existing | null, status = 200, body: unknown = {}) {
  setLocale("fr");
  const spy = vi.fn().mockImplementation(async () => new Response(JSON.stringify(body), { status }));
  vi.stubGlobal("fetch", spy);
  const onsaved = vi.fn();
  render(CertificateForm, { props: { certificate, onsaved, oncancel: () => {} } });
  return { spy, onsaved };
}
const field = (label: string) => screen.getByLabelText(label) as HTMLTextAreaElement;

describe("CertificateForm", () => {
  it("remplit un champ avec le fichier choisi", async () => {
    show(null);
    const file = new File(["-----BEGIN CERTIFICATE-----"], "fullchain.pem");
    await fireEvent.change(screen.getByLabelText("Choisir le fichier du certificat"), { target: { files: [file] } });
    await waitFor(() => expect(field("Certificat et chaîne (PEM)").value).toBe("-----BEGIN CERTIFICATE-----"));
    expect(field("Clé privée (PEM)").value).toBe("");
  });

  it("au remplacement, ne préremplit rien d'autre que le nom, qui peut changer seul", async () => {
    const { spy, onsaved } = show(existing);
    expect(field("Clé privée (PEM)").value).toBe("");
    expect(field("Certificat et chaîne (PEM)").value).toBe("");
    await fireEvent.input(screen.getByLabelText("Nom"), { target: { value: "Site" } });
    await fireEvent.click(screen.getByRole("button", { name: "Enregistrer" }));
    await waitFor(() => expect(onsaved).toHaveBeenCalled());
    expect(spy.mock.calls[0][0]).toBe("/api/certificates/custom/5");
    expect(JSON.parse(spy.mock.calls[0][1].body)).toEqual({ name: "Site", certificate: "", key: "" });
  });

  it("montre une clé dépareillée sous la clé, sans perdre la saisie", async () => {
    show(null, 422, { error: "validation", fields: [{ field: "key", code: "key_mismatch" }] });
    await fireEvent.input(field("Clé privée (PEM)"), { target: { value: "K" } });
    await fireEvent.click(screen.getByRole("button", { name: "Enregistrer" }));
    const key = field("Clé privée (PEM)");
    await waitFor(() => expect(key.getAttribute("aria-invalid")).toBe("true"));
    expect(document.getElementById(key.getAttribute("aria-describedby")!)!.textContent).toContain("ne correspond pas");
    expect(key.value).toBe("K");
  });
});
