/** Filtres dans l'adresse et avertissements du journal des requêtes. */
import { describe, expect, it } from "vitest";
import type { LogSettings } from "./api";
import { bytes, duration } from "./format";
import { logWarnings, readFilters, requestsLink } from "./requests";

const settings: LogSettings = { days: 30, sizeMib: 500, maskIp: false, version: 1, unavailable: "", keepsAddresses: false,
  status: { lost: 0, paused: false, failing: false, damaged: 0, oldest: 0, size: 0 } };

describe("filtres", () => {
  it("se relisent tels qu'ils sont écrits", () => {
    for (const f of [{}, { site: "a.fr" }, { site: "" }, { slower: "1000" }, { text: "a&b=c?d #é%", status: "5xx", ip: "2001:db8::/32" }]) expect(readFilters(requestsLink(f))).toEqual(f);
  });
  it("ignorent le vide et l'inconnu", () => {
    expect(readFilters("#/requests?text=&autre=1")).toEqual({});
    expect(requestsLink({ text: "", site: undefined })).toBe("#/requests");
  });
});

describe("logWarnings", () => {
  const keys = (s: Partial<LogSettings["status"]>, unavailable = "") => logWarnings({ ...settings, unavailable, status: { ...settings.status, ...s } }).map((w) => w.key);
  it("ne dit que ce qui compte", () => {
    expect(keys({})).toEqual([]);
    expect(keys({ lost: 3 })).toEqual(["logs.lost"]);
    expect(keys({ lost: 3, paused: true })).toEqual(["logs.paused"]);
    expect(keys({ failing: true }, "logs_too_new")).toEqual(["error.logs_too_new"]);
    expect(keys({ damaged: Date.now() / 1000 - 60 })).toEqual(["logs.damaged"]);
    expect(keys({ damaged: Date.now() / 1000 - 8 * 86400 })).toEqual([]);
  });
});

describe("format", () => {
  it("écrit tailles et durées", () => {
    expect([0, 1023, 1536, 20 * 1024 * 1024].map((n) => bytes(n, "fr"))).toEqual(["0 o", "1 023 o", "1,5 Kio", "20 Mio"].map((s) => s.replace("1 023", "1\u202f023")));
    expect([12, 1500, 90_000, 7_500_000].map((n) => duration(n, "en"))).toEqual(["12 ms", "1.5 s", "1 min", "2 h 5 min"]);
  });
});
