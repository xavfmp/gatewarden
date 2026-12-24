/** Passkeys : ce qui est donné à l'appareil, ce qui est rendu au portail. */
import { afterEach, describe, expect, it, vi } from "vitest";
import { decode, encode, reason, register, signIn } from "./passkey";

const bytes = (...b: number[]) => new Uint8Array(b).buffer;

/** Simule le portail et l'appareil ; renvoie ce que chacun a reçu. */
function setup(options: unknown, credential: unknown) {
  const sent: Record<string, any> = {};
  vi.stubGlobal("fetch", vi.fn().mockImplementation(async (path: string, init: RequestInit) => {
    sent[path] = JSON.parse(init.body as string);
    return new Response(JSON.stringify(path.endsWith("begin") ? { publicKey: options } : { ok: true }));
  }));
  vi.stubGlobal("PublicKeyCredential", class {});
  const asked = vi.fn().mockResolvedValue(credential);
  vi.stubGlobal("navigator", { credentials: { create: asked, get: asked }, userAgent: "Mozilla/5.0 (iPhone) Safari/605" });
  return { sent, asked };
}
afterEach(() => vi.unstubAllGlobals());

describe("passkeys", () => {
  it("convertit le base64url dans les deux sens", () => {
    expect(encode(bytes(251, 255, 0))).toBe("-_8A");
    expect([...decode("-_8A")]).toEqual([251, 255, 0]);
    expect([...decode("_w")]).toEqual([255]);
  });

  it("crée une passkey nommée d'après l'appareil", async () => {
    const { sent, asked } = setup(
      { challenge: "AQI", rp: { id: "auth.a.fr" }, user: { id: "Aw", name: "alice" }, excludeCredentials: [{ type: "public-key", id: "BA" }] },
      { id: "BQ", rawId: bytes(5), type: "public-key", response: { clientDataJSON: bytes(6), attestationObject: bytes(7), getTransports: () => ["internal"] }, getClientExtensionResults: () => ({ credProps: { rk: true } }) },
    );
    await register("jeton");
    const { publicKey } = asked.mock.calls[0][0];
    expect([[...publicKey.challenge], [...publicKey.user.id], [...publicKey.excludeCredentials[0].id]]).toEqual([[1, 2], [3], [4]]);
    expect(sent["/api/passkeys/register/finish"]).toEqual({ token: "jeton", name: "Safari, iPhone", credential: {
      id: "BQ", rawId: "BQ", type: "public-key", clientExtensionResults: {}, response: { clientDataJSON: "Bg", attestationObject: "Bw", transports: ["internal"] } } });
  });

  it("connecte, avec le choix « rester connecté » du moment", async () => {
    const { sent, asked } = setup({ challenge: "AQI" }, { id: "BQ", rawId: bytes(5), type: "public-key",
      response: { clientDataJSON: bytes(6), authenticatorData: bytes(7), signature: bytes(8), userHandle: bytes(9) } });
    await signIn(() => true);
    expect(asked.mock.calls[0][0].mediation).toBeUndefined();
    expect(sent["/api/passkeys/login/finish"]).toMatchObject({ remember: true, credential: { response: { signature: "CA", userHandle: "CQ" } } });
    await signIn(() => false, new AbortController().signal);
    expect(asked.mock.calls[1][0].mediation).toBe("conditional");
  });

  it("distingue annulation, appareil déjà enregistré et certificat non reconnu", () => {
    const code = (name: string, message = "") => reason(new DOMException(message, name)).code;
    expect(code("NotAllowedError", "The operation either timed out or was not allowed.")).toBe("passkey_cancelled");
    expect(code("NotAllowedError", "WebAuthn is not supported on sites with TLS certificate errors.")).toBe("passkey_insecure");
    expect(code("SecurityError")).toBe("passkey_insecure");
    expect(code("InvalidStateError")).toBe("passkey_exists");
    expect(code("AbortError")).toBe("aborted");
    expect(code("NotSupportedError")).toBe("passkey_unsupported");
  });
});
