/** Les deux langues sont complètes, et chaque code d'erreur du serveur est traduit. */
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import en from "./locales/en.json";
import fr from "./locales/fr.json";

/** Fichiers Go (hors tests) sous dir. */
function goFiles(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const path = join(dir, e.name);
    if (e.isDirectory()) return goFiles(path);
    return path.endsWith(".go") && !path.endsWith("_test.go") ? [path] : [];
  });
}

/** Codes d'erreur que l'API d'administration peut renvoyer, relevés dans son code.
 *  Le portail des membres a ses propres textes. */
function serverCodes(): string[] {
  const source = goFiles("../internal").filter((f) => !f.includes("/portal/")).map((f) => readFileSync(f, "utf8")).join("\n");
  const patterns = [/fail\(w, [^,]+, "(\w+)"\)/g, /"error":\s*"(\w+)"/g, /add\("\w+", "(\w+)"\)/g, /add\(o\.field, "(\w+)"\)/g, /return "(\w+)"$/gm, /FieldError\{\{?"\w+", "(\w+)"\}/g, /Code: "(\w+)"/g, /"(directory_\w+)"/g, /Code\w+\s*= "(\w+)"/g, /failure = "(\w+)"/g, /add\(field, "(\w+)"\)/g];
  return [...new Set(patterns.flatMap((p) => [...source.matchAll(p)].map((m) => m[1])))];
}

describe("traductions", () => {
  it("chaque réglage de fournisseur DNS a un libellé", () => {
    const catalog = readFileSync("../internal/dnsprovider/catalog.go", "utf8");
    const keys = [...catalog.matchAll(/(?:secret|value)\("(\w+)"|Key: "(\w+)"/g)].map((m) => m[1] ?? m[2]);
    expect(keys.length).toBeGreaterThan(30);
    for (const key of keys) expect(Object.keys(fr), key).toContain(`dnsField.${key}`);
  });

  it("fr et en ont les mêmes clés, toutes remplies", () => {
    expect(Object.keys(en).sort()).toEqual(Object.keys(fr).sort());
    for (const text of [...Object.values(en), ...Object.values(fr)]) expect(text).not.toBe("");
  });

  it("chaque action du journal est traduite", () => {
    const source = [...goFiles("../internal"), ...goFiles("../cmd")].map((f) => readFileSync(f, "utf8")).join("\n");
    const actions = new Set([...source.matchAll(/"((?:host|dns|user|stream|certificate|backup|member|portal|directory|logs|connector|alerts|allowed|monitoring)\.(?!(?:sock|html|db)")[a-z_][a-z0-9_.]*|user\.2fa\.[a-z]+)"/g)].map((m) => m[1]));
    expect(actions).toContain("stream.create");
    for (const action of actions) expect(Object.keys(fr), action).toContain(`action.${action}`);
  });

  it("chaque cause de panne est expliquée", () => {
    const causes = [...readFileSync("../internal/logs/cause.go", "utf8").matchAll(/cause\w+\s*= "(\w+)"/g)].map((m) => m[1]);
    expect(causes).toContain("refused");
    for (const cause of causes) expect(Object.keys(fr)).toContain(`requests.cause.${cause}`);
  });

  it("chaque sorte d'alerte et chaque précision ont un texte", () => {
    const kinds = [...readFileSync("../internal/alert/alert.go", "utf8").matchAll(/^\t\w+\s*= "(\w+)"/gm)].map((m) => m[1]);
    expect(kinds).toHaveLength(9);
    for (const kind of kinds) for (const prefix of ["alerts.kind", "alerts.when"]) expect(Object.keys(fr)).toContain(`${prefix}.${kind}`);
    const details = [...readFileSync("../internal/alert/probes.go", "utf8").matchAll(/return "(\w+)", true/g)].map((m) => m[1]);
    expect(details).toContain("not_allowed");
    for (const detail of details) expect(Object.keys(fr)).toContain(`alerts.detail.${detail}`);
  });

  it("chaque code d'erreur du serveur est traduit", () => {
    const codes = serverCodes();
    expect(codes).toContain("config_rejected");
    expect(codes).toContain("invalid_domain");
    expect(codes).toContain("target_refused");
    for (const code of codes) expect(Object.keys(fr), code).toContain(`error.${code}`);
  });
});
