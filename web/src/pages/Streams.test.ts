/** Streams : plage affichée, mode d'emploi sans plage, pas de doublon. */
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/svelte";
import { afterEach, describe, expect, it, vi } from "vitest";
import { setLocale } from "../lib/i18n";
import Streams from "./Streams.svelte";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const db = { id: 1, name: "Base", protocol: "tcp", listenPort: 20000, targetHost: "db", targetPort: 5432, enabled: true, version: 3 };

/** Affiche la page ; les écritures répondent status et body. */
function show(ports: unknown, streams: unknown[], status = 200, body: unknown = {}) {
  setLocale("fr");
  const spy = vi.fn().mockImplementation(async (_path, init) =>
    init.method === "GET" ? new Response(JSON.stringify({ ports, streams })) : new Response(JSON.stringify(body), { status }));
  vi.stubGlobal("fetch", spy);
  render(Streams);
  return spy;
}
const sent = (spy: ReturnType<typeof show>, method: string) => spy.mock.calls.filter(([, init]) => init.method === method);

describe("Streams", () => {
  it("explique comment ouvrir des ports quand aucun ne l'est", async () => {
    show(null, []);
    expect((await screen.findByText(/docker-compose\.streams\.yml/)).textContent).toContain("GATEWARDEN_STREAM_PORTS");
    expect(screen.queryByRole("button", { name: "Ajouter un stream" })).toBeNull();
  });

  it("affiche la plage dans la fiche et n'envoie qu'une fois sur un double clic", async () => {
    const spy = show({ first: 20000, last: 20019 }, []);
    await fireEvent.click(await screen.findByRole("button", { name: "Ajouter un stream" }));
    expect(screen.getByText(/20000 à 20019/)).toBeTruthy();
    expect((screen.getByLabelText("Port d’écoute") as HTMLInputElement).value).toBe("20000");
    await fireEvent.input(screen.getByLabelText("Nom"), { target: { value: "Base" } });
    await fireEvent.input(screen.getByLabelText("Adresse de la cible"), { target: { value: "db" } });
    await fireEvent.input(screen.getByLabelText("Port de la cible"), { target: { value: "5432" } });
    const form = screen.getByLabelText("Nom").closest("form")!;
    fireEvent.submit(form);
    fireEvent.submit(form);
    await waitFor(() => expect(sent(spy, "GET").filter(([path]) => path === "/api/streams")).toHaveLength(2));
    expect(sent(spy, "POST")).toHaveLength(1);
    expect(JSON.parse(sent(spy, "POST")[0][1].body)).toMatchObject({ name: "Base", protocol: "tcp", listenPort: 20000, targetHost: "db", targetPort: 5432, enabled: true });
  });

  it("garde la saisie et montre l'erreur sous le champ", async () => {
    show({ first: 20000, last: 20000 }, [db], 422, { error: "validation", fields: [{ field: "listenPort", code: "port_not_open" }] });
    await fireEvent.click(await screen.findByRole("button", { name: "Modifier" }));
    const port = screen.getByLabelText("Port d’écoute") as HTMLInputElement;
    await fireEvent.input(port, { target: { value: "30000" } });
    await fireEvent.click(screen.getByRole("button", { name: "Enregistrer" }));
    await waitFor(() => expect(port.getAttribute("aria-invalid")).toBe("true"));
    expect(port.value).toBe("30000");
  });

  it("prévient que les connexions ouvertes continuent", async () => {
    const spy = show({ first: 20000, last: 20019 }, [db]);
    await fireEvent.click(await screen.findByRole("button", { name: "Modifier" }));
    await fireEvent.click(screen.getByLabelText("Stream actif"));
    expect(screen.getByText(/connexions déjà ouvertes/)).toBeTruthy();
    await fireEvent.click(screen.getByRole("button", { name: "Annuler" }));
    await fireEvent.click(await screen.findByRole("button", { name: "Supprimer" }));
    const dialog = screen.getByRole("alertdialog");
    expect(dialog.textContent).toContain("connexions déjà ouvertes");
    await fireEvent.click(dialog.querySelector(".danger")!);
    await waitFor(() => expect(sent(spy, "DELETE")[0]?.[0]).toBe("/api/streams/1?version=3"));
  });

  it("signale un stream dont le port n'est plus ouvert", async () => {
    show({ first: 30000, last: 30000 }, [db]);
    expect(await screen.findByText("Port non publié")).toBeTruthy();
  });
});
