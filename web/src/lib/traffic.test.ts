/** Phrases du trafic : évolution, pic, sites en échec. */
import { describe, expect, it } from "vitest";
import type { Stats, Totals } from "./api";
import { change, failing, peak, share } from "./traffic";

const errors = (b: Totals) => b.serverErrors;
/** Statistiques réduites à des erreurs par barre, et à une comparaison. */
const stats = (bars: number[], now = 0, then = 0) => ({
  bars: bars.map((serverErrors, i) => ({ at: i * 3600, serverErrors })),
  total: { serverErrors: bars.reduce((a, b) => a + b, 0) },
  compared: { current: { serverErrors: now }, previous: { serverErrors: then } },
}) as unknown as Stats;

describe("share", () => {
  it("n'arrondit jamais à zéro ce qui existe", () => {
    expect(share(476, 1368641, "fr")).toMatch(/^moins de 0,1\s%$/);
    expect(share(1, 100000, "en")).toBe("under 0.1%");
    expect(share(0, 10, "fr")).toMatch(/^0\s%$/);
    expect(share(0, 0, "fr")).toMatch(/^0\s%$/);
    expect(share(5, 1000, "fr")).toMatch(/^0,5\s%$/);
  });
});

describe("change", () => {
  it("dit plus, moins ou autant", () => {
    expect(change(stats([], 112, 100), "24h", errors, "fr")).toMatch(/^12\s% de plus que la veille$/);
    expect(change(stats([], 50, 100), "7d", errors, "fr")).toMatch(/^50\s% de moins que les 7 jours d’avant$/);
    expect(change(stats([], 1003, 1000), "24h", errors, "fr")).toBe("Autant que la veille");
    expect(change(stats([], 0, 100), "24h", errors, "en")).toBe("100% less than the day before");
  });
  it("se tait sans point de comparaison", () => {
    expect(change(stats([], 5, 0), "24h", errors, "fr")).toBe("");
    expect(change({ ...stats([]), compared: null }, "24h", errors, "fr")).toBe("");
  });
});

describe("peak", () => {
  it("ne nomme un moment que s'il pèse plus de la moitié", () => {
    expect(peak(stats([1, 9, 2]), "24h", errors, "fr")).toMatch(/^surtout à/);
    expect(peak(stats([5, 5]), "24h", errors, "fr")).toBe("");
    expect(peak(stats([4]), "24h", errors, "fr")).toBe(""); // trop peu pour conclure
  });
});

describe("failing", () => {
  it("ignore quelques erreurs isolées", () => {
    const sites = [[1000, 20], [100000, 500], [30, 19]].map(([requests, serverErrors], i) => ({ site: `s${i}`, requests, serverErrors }));
    expect(failing({ sites } as unknown as Stats).map((s) => s.site)).toEqual(["s0"]);
  });
});
