/** Client de l'API : jeton CSRF, erreurs et session expirée. */
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, api, onUnauthorized, setCsrf } from "./api";

/** Remplace fetch par une réponse fixe et renvoie l'espion. */
function reply(status: number, body: unknown) {
  const spy = vi.fn().mockResolvedValue(new Response(JSON.stringify(body), { status }));
  vi.stubGlobal("fetch", spy);
  return spy;
}

afterEach(() => vi.unstubAllGlobals());

describe("api", () => {
  it("envoie le jeton CSRF sur les écritures seulement", async () => {
    setCsrf("abc");
    let spy = reply(200, {});
    await api("DELETE", "/api/hosts/1");
    expect(spy.mock.calls[0][1].headers["X-CSRF-Token"]).toBe("abc");
    spy = reply(200, []);
    await api("GET", "/api/hosts");
    expect(spy.mock.calls[0][1].headers["X-CSRF-Token"]).toBeUndefined();
  });

  it("transforme une erreur en ApiError", async () => {
    reply(422, { error: "validation", fields: [{ field: "domains", code: "required" }] });
    const err = await api<never>("POST", "/api/hosts", {}).catch((e) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(err.code).toBe("validation");
    expect(err.fields).toEqual([{ field: "domains", code: "required" }]);
  });

  it("signale la session expirée, pas un mot de passe faux", async () => {
    const expired = vi.fn();
    onUnauthorized(expired);
    reply(401, { error: "invalid_credentials" });
    await api("POST", "/api/login", {}).catch(() => {});
    expect(expired).not.toHaveBeenCalled();
    reply(401, { error: "unauthorized" });
    await api("GET", "/api/hosts").catch(() => {});
    expect(expired).toHaveBeenCalled();
  });

  it("donne le code network si le serveur est injoignable", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("down")));
    const err = await api<never>("GET", "/api/status").catch((e) => e);
    expect(err.code).toBe("network");
  });
});
