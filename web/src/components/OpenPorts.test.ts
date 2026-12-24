/** Mode d'emploi des ports : les deux installations, et des lignes qui existent. */
import { readFileSync } from "node:fs";
import { cleanup, render, screen } from "@testing-library/svelte";
import { afterEach, describe, expect, it } from "vitest";
import { setLocale } from "../lib/i18n";
import OpenPorts from "./OpenPorts.svelte";

afterEach(cleanup);
/** Le bloc de lignes placé sous un titre. */
const under = (title: RegExp) => screen.getByRole("heading", { name: title }).parentElement!.querySelector("pre")!.textContent!;

describe("OpenPorts", () => {
  it.each(["connectors", "streams"] as const)("%s : les lignes à activer sont celles du fichier unique", (feature) => {
    setLocale("fr");
    render(OpenPorts, { feature });
    const file = readFileSync("../deploy/docker-compose.yml", "utf8").split("\n");
    for (const line of under(/un seul fichier/).split("\n")) {
      const [indent, text] = [line.match(/^ */)![0], line.trim()];
      const active = /^(ports|environment):$/.test(text);
      expect(file.some((l) => l.startsWith(indent + (active ? "" : "# ") + text)), line).toBe(true);
    }
  });

  it.each(["connectors", "streams"] as const)("%s : le fichier à ajouter existe", (feature) => {
    setLocale("fr");
    render(OpenPorts, { feature });
    const extra = under(/plusieurs fichiers/).match(/docker-compose\.yml:(\S+)/)![1];
    expect(readFileSync(`../${extra}`, "utf8")).toContain("services:");
  });
});
