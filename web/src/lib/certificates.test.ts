/** Résumé du certificat d'un hôte : le plus préoccupant l'emporte. */
import { describe, expect, it } from "vitest";
import type { Certificate, Host } from "./api";
import { certificateOf } from "./certificates";

const now = 1_800_000_000_000;
const host = { id: 1, tls: "acme" } as Host;
const cert = (state: string, days: number, hostId = 1) => ({ hostId, state, notAfter: days ? now / 1000 + days * 86400 : 0 }) as Certificate;
/** Résumé, avec des espaces ordinaires. */
function of(h: Host, ...list: Certificate[]) {
  const r = certificateOf(h, list, "fr", now);
  return { ...r, text: r.text.replace(/\s/g, " ") };
}

describe("certificateOf", () => {
  it("compte les jours du premier à expirer", () => {
    expect(of(host, cert("valid", 74.5), cert("expiring", 9.2), cert("failed", 0, 2))).toEqual({ text: "9 jours", tone: "warn" });
    expect(of(host, cert("valid", 1.5))).toEqual({ text: "1 jour", tone: "" });
  });
  it("signale un échec avant tout", () => {
    expect(of(host, cert("valid", 74), cert("failed", 0))).toEqual({ text: "Échec d’obtention", tone: "bad" });
  });
  it("distingue l'absence voulue, l'attente et l'inconnu", () => {
    expect(of({ ...host, tls: "none" }).text).toBe("Aucun");
    expect(of(host, cert("pending", 0)).text).toBe("En cours d’obtention");
    expect(of(host).text).toBe("");
    expect(of({ ...host, tls: "internal" }, cert("valid", 0.4)).text).toBe("Valide"); // renouvelé chaque jour
  });
});
