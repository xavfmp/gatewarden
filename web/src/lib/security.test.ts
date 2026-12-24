/** Avertissements sur les protections : seulement quand un site est concerné. */
import { describe, expect, it } from "vitest";
import type { SecurityStatus } from "./api";
import fr from "./locales/fr.json";
import { warnings } from "./security";

/** État où tout va bien, modifié par change. */
function status(change: Partial<SecurityStatus["crowdsec"]>): SecurityStatus {
  return { waf: { protected: 0, observing: 0, blocked: 0, observed: 0, diskLow: false }, crowdsec: { state: "ok", protected: 1, active: 0, populated: true, sharedAddress: "", ...change } };
}

describe("avertissements", () => {
  it.each([
    [{}, []],
    [{ state: "disabled", protected: 0 }, []],
    [{ state: "disabled" }, ["disabled"]],
    [{ state: "unreachable", protected: 0 }, []],
    [{ state: "unreachable" }, ["unreachable"]],
    [{ state: "unreachable", populated: false }, ["empty"]],
    [{ state: "bad_key", populated: false }, ["badKey"]],
    [{ populated: false }, ["loading"]],
    [{ sharedAddress: "172.18.0.1" }, ["shared"]],
  ] as const)("%o", (change, keys) => {
    const got = warnings(status(change as Partial<SecurityStatus["crowdsec"]>));
    expect(got).toEqual(keys.map((key) => `crowdsec.warn.${key}`));
    for (const key of got) expect(Object.keys(fr)).toContain(key);
  });

  it("prévient d'un disque presque plein, même sans CrowdSec", () => {
    const s = status({ state: "disabled", protected: 0 });
    s.waf.diskLow = true;
    expect(warnings(s)).toEqual(["security.warn.disk"]);
    expect(Object.keys(fr)).toContain("security.warn.disk");
  });
});
