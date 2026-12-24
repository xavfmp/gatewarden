/** Graduations des graphiques. */
import { describe, expect, it } from "vitest";
import { ticks, timeLabel } from "./chart";

describe("ticks", () => {
  it("donne des valeurs rondes qui couvrent le maximum", () => {
    expect(ticks(0, 10)).toEqual([0, 1]);
    expect(ticks(1, 10)).toEqual([0, 1]);
    expect(ticks(7, 10)).toEqual([0, 2, 4, 6, 8]);
    expect(ticks(1234, 10)).toEqual([0, 500, 1000, 1500]);
    expect(ticks(3 * 1024 * 1024, 1024)).toEqual([0, 1, 2, 3].map((n) => n * 1024 * 1024));
    expect(ticks(900 * 1024, 1024).at(-1)).toBe(1000 * 1024);
    for (const base of [10, 1024]) for (let max = 1; max < 1e13; max = Math.ceil(max * 1.7)) {
      const all = ticks(max, base);
      expect(all.at(-1)).toBeGreaterThanOrEqual(max);
      expect(all.length).toBeLessThanOrEqual(6);
      expect(all.every(Number.isInteger)).toBe(true);
    }
  });
});

describe("timeLabel", () => {
  it("écrit l'heure, le jour ou le mois", () => {
    const at = new Date(2026, 11, 24, 15).getTime() / 1000;
    expect(timeLabel(at, "24h", "fr")).toBe("15:00");
    expect(timeLabel(at, "30d", "fr")).toBe("24/12");
    expect(timeLabel(at, "12m", "fr")).toBe("déc. 26");
    expect(timeLabel(at, "24h", "fr", true)).toMatch(/24.*15:00/);
    expect(timeLabel(at, "12m", "fr", true)).toBe("décembre 2026");
  });
});
