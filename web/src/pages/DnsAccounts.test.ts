/** Comptes DNS : le formulaire suit le fournisseur, les secrets ne reviennent pas. */
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/svelte";
import { afterEach, describe, expect, it, vi } from "vitest";
import { setLocale } from "../lib/i18n";
import DnsAccounts from "./DnsAccounts.svelte";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const providers = [
  { id: "cloudflare", name: "Cloudflare", fields: [
    { key: "api_token", secret: true, required: true, file: false },
    { key: "zone_token", secret: true, required: false, file: false },
  ] },
  {
    id: "ovh",
    name: "OVH",
    fields: [
      { key: "endpoint", secret: false, required: true, file: false },
      { key: "application_secret", secret: true, required: true, file: false },
    ],
  },
];
const account = { id: 3, name: "Mon OVH", provider: "ovh", values: { endpoint: "ovh-eu" }, secretsSet: ["application_secret"] };

/** Simule l'API et affiche la page. */
function page(accounts: unknown[]) {
  setLocale("fr");
  const spy = vi.fn().mockImplementation(async (path: string) =>
    new Response(JSON.stringify(path.endsWith("providers") ? providers : accounts)));
  vi.stubGlobal("fetch", spy);
  render(DnsAccounts);
  return spy;
}

/** Corps de la requête envoyée avec method. */
function sent(spy: ReturnType<typeof page>, method: string) {
  return JSON.parse(spy.mock.calls.find(([, init]) => init.method === method)![1].body);
}

describe("DnsAccounts", () => {
  it("affiche les champs du fournisseur choisi et les envoie", async () => {
    const spy = page([]);
    await fireEvent.click(await screen.findByRole("button", { name: "Ajouter un compte" }));
    await fireEvent.change(screen.getByLabelText("Fournisseur"), { target: { value: "ovh" } });
    expect(screen.queryByLabelText("Jeton d’API")).toBeNull();
    await fireEvent.input(screen.getByLabelText("Nom du compte"), { target: { value: "Perso" } });
    await fireEvent.input(screen.getByLabelText("Point d’accès"), { target: { value: "ovh-eu" } });
    const secret = screen.getByLabelText("Secret d’application") as HTMLInputElement;
    expect(secret.type).toBe("password");
    await fireEvent.input(secret, { target: { value: "s3cret" } });
    await fireEvent.click(screen.getByRole("button", { name: "Enregistrer" }));
    await waitFor(() => expect(sent(spy, "POST")).toEqual({
      name: "Perso", provider: "ovh", settings: { endpoint: "ovh-eu", application_secret: "s3cret" }, clear: [],
    }));
  });

  it("en modification, un secret laissé vide est conservé", async () => {
    const spy = page([account]);
    await fireEvent.click(await screen.findByRole("button", { name: "Modifier" }));
    const secret = screen.getByLabelText("Secret d’application") as HTMLInputElement;
    expect(secret.value).toBe("");
    expect(secret.placeholder).toContain("conserver");
    await fireEvent.click(screen.getByRole("button", { name: "Enregistrer" }));
    await waitFor(() => expect(sent(spy, "PUT").settings).toEqual({ endpoint: "ovh-eu" }));
  });

  it("efface un secret facultatif sur demande", async () => {
    const spy = page([{ id: 1, name: "cf", provider: "cloudflare", values: {}, secretsSet: ["api_token", "zone_token"] }]);
    await fireEvent.click(await screen.findByRole("button", { name: "Modifier" }));
    await fireEvent.click(screen.getByRole("checkbox", { name: "Effacer la valeur enregistrée" }));
    await fireEvent.click(screen.getByRole("button", { name: "Enregistrer" }));
    await waitFor(() => expect(sent(spy, "PUT").clear).toEqual(["zone_token"]));
  });

  it("n'envoie qu'une fois sur un double clic", async () => {
    const spy = page([account]);
    await fireEvent.click(await screen.findByRole("button", { name: "Modifier" }));
    const form = screen.getByRole("button", { name: "Enregistrer" }).closest("form")!;
    fireEvent.submit(form);
    fireEvent.submit(form);
    await screen.findByRole("button", { name: "Ajouter un compte" });
    expect(spy.mock.calls.filter(([, init]) => init.method === "PUT")).toHaveLength(1);
  });
});
