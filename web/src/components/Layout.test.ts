/** Pied de menu : version, licence et adresse du code. */
import { cleanup, render, screen } from "@testing-library/svelte";
import { createRawSnippet } from "svelte";
import { afterEach, describe, expect, it } from "vitest";
import { setLocale } from "../lib/i18n";
import Layout from "./Layout.svelte";

afterEach(cleanup);
const props = { route: "#/", email: "a@b.fr", onlogout: () => {}, children: createRawSnippet(() => ({ render: () => "<p></p>" })) };

describe("Layout", () => {
  it("donne la version, la licence et le lien vers le code", () => {
    setLocale("fr");
    render(Layout, { ...props, version: "0.1.0", source: "https://exemple.fr/code" });
    expect(screen.getByText(/0\.1\.0/)).toBeTruthy();
    expect(screen.getByRole("link", { name: /Code source/ }).getAttribute("href")).toBe("https://exemple.fr/code");
  });

  it("n'invente pas de lien quand l'adresse du code est inconnue", () => {
    setLocale("fr");
    render(Layout, { ...props, version: "dev", source: "" });
    expect(screen.getByText(/AGPL-3\.0/)).toBeTruthy();
    expect(screen.queryByRole("link", { name: /Code source/ })).toBeNull();
  });
});
