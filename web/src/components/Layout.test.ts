/** Menu : pages rangées par usage ; pied de page : version, licence et liens. */
import { cleanup, render, screen, within } from "@testing-library/svelte";
import { createRawSnippet } from "svelte";
import { afterEach, describe, expect, it } from "vitest";
import { setLocale } from "../lib/i18n";
import Layout from "./Layout.svelte";

afterEach(cleanup);
const props = { route: "#/", email: "a@b.fr", onlogout: () => {}, children: createRawSnippet(() => ({ render: () => "<p></p>" })) };

describe("Layout", () => {
  it("donne en pied de page la version, la licence, son code et le projet", () => {
    setLocale("fr");
    render(Layout, { ...props, version: "0.1.0", source: "https://exemple.fr/code" });
    const footer = within(screen.getByRole("contentinfo"));
    expect(footer.getByText("Gatewarden 0.1.0")).toBeTruthy();
    const links = footer.getAllByRole("link").map((a) => [a.textContent, a.getAttribute("href")]);
    expect(links).toEqual([
      ["Licence AGPL-3.0", "https://www.gnu.org/licenses/agpl-3.0.html"],
      ["Code source de cette version", "https://exemple.fr/code"],
      ["GitHub", "https://github.com/xavfmp/gatewarden"],
    ]);
  });

  it("n'invente pas l'adresse du code quand elle est inconnue", () => {
    setLocale("fr");
    render(Layout, { ...props, version: "dev", source: "" });
    const footer = within(screen.getByRole("contentinfo"));
    expect(footer.getAllByRole("link").map((a) => a.textContent)).toEqual(["Licence AGPL-3.0", "GitHub"]);
  });

  it("range chaque page sous un titre, et montre celle qui est ouverte", () => {
    setLocale("fr");
    render(Layout, { ...props, route: "#/directory", version: "dev", source: "" });
    const protect = screen.getByRole("list", { name: "Protéger" });
    expect(within(protect).getAllByRole("link").map((a) => a.textContent)).toEqual(["Sécurité", "Membres"]);
    expect(within(protect).getByRole("link", { name: "Membres" }).getAttribute("aria-current")).toBe("page");
  });

  it("donne accès aux alertes sous « Observer »", () => {
    setLocale("fr");
    render(Layout, { ...props, route: "#/alerts", version: "dev", source: "" });
    expect(within(screen.getByRole("list", { name: "Observer" })).getByRole("link", { name: "Alertes" }).getAttribute("aria-current")).toBe("page");
  });
});
