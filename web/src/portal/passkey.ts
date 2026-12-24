/** Passkeys : échange entre le portail et l'appareil. Les conversions sont faites
 *  ici, car tous les navigateurs n'ont pas encore celles de la norme. */
import { call, PortalError } from "./api";
import { device } from "./device";

type Json = Record<string, any>;

/** Octets d'un texte base64url. */
export function decode(text: string): Uint8Array<ArrayBuffer> {
  return Uint8Array.from(atob(text.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
}

/** Texte base64url d'octets. */
export function encode(data: ArrayBuffer): string {
  return btoa(String.fromCharCode(...new Uint8Array(data))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
}

/** Dit si ce navigateur connaît les passkeys. */
export function supported(): boolean {
  return typeof PublicKeyCredential !== "undefined" && !!navigator.credentials;
}

/** Dit si le navigateur sait proposer les passkeys dans le champ du nom. */
export async function autofillSupported(): Promise<boolean> {
  return supported() && !!(await PublicKeyCredential.isConditionalMediationAvailable?.());
}

/** Traduit le refus du navigateur en code d'erreur du portail. */
export function reason(e: unknown): PortalError {
  if (e instanceof PortalError) return e;
  const { name = "", message = "" } = (e ?? {}) as { name?: string; message?: string };
  if (name === "AbortError") return new PortalError("aborted");
  if (name === "InvalidStateError") return new PortalError("passkey_exists");
  if (name === "SecurityError" || /certificate/i.test(message)) return new PortalError("passkey_insecure");
  if (name === "NotAllowedError") return new PortalError("passkey_cancelled");
  return new PortalError("passkey_unsupported");
}

/** Remplace les identifiants en base64url d'une liste de passkeys. */
const descriptors = (list: Json[] | undefined) => (list ?? []).map((c) => ({ ...c, id: decode(c.id) }));

/** Met la réponse de l'appareil sous la forme attendue par le portail. Les
 *  extensions que le portail n'a pas demandées sont tues : il les refuserait. */
function serialize(credential: PublicKeyCredential, response: Json): Json {
  return { id: credential.id, rawId: encode(credential.rawId), type: credential.type,
    authenticatorAttachment: credential.authenticatorAttachment ?? undefined, clientExtensionResults: {}, response };
}

/** Crée une passkey sur cet appareil et l'enregistre : pour le membre invité par
 *  token, ou à défaut pour le membre connecté. */
export async function register(token = ""): Promise<void> {
  if (!supported()) throw new PortalError("passkey_unsupported");
  const { publicKey: o } = await call<Json>("POST", "/api/passkeys/register/begin", { token });
  let created: PublicKeyCredential;
  try {
    created = (await navigator.credentials.create({
      publicKey: { ...o, challenge: decode(o.challenge), user: { ...o.user, id: decode(o.user.id) }, excludeCredentials: descriptors(o.excludeCredentials) } as PublicKeyCredentialCreationOptions,
    })) as PublicKeyCredential;
  } catch (e) {
    throw reason(e);
  }
  const r = created.response as AuthenticatorAttestationResponse;
  const credential = serialize(created, {
    clientDataJSON: encode(r.clientDataJSON), attestationObject: encode(r.attestationObject), transports: r.getTransports?.() ?? [],
  });
  await call("POST", "/api/passkeys/register/finish", { token, name: device(navigator.userAgent) || "Passkey", credential });
}

/** Connecte avec une passkey. Avec signal, attend que le membre en choisisse une
 *  dans le champ du nom, jusqu'à l'annulation de signal. remember est lu à la fin. */
export async function signIn(remember: () => boolean, signal?: AbortSignal): Promise<void> {
  if (!supported()) throw new PortalError("passkey_unsupported");
  const { publicKey: o } = await call<Json>("POST", "/api/passkeys/login/begin", {});
  let found: PublicKeyCredential;
  try {
    signal?.throwIfAborted();
    found = (await navigator.credentials.get({
      publicKey: { ...o, challenge: decode(o.challenge), allowCredentials: descriptors(o.allowCredentials) } as PublicKeyCredentialRequestOptions,
      ...(signal ? { mediation: "conditional" as const, signal } : {}),
    })) as PublicKeyCredential;
  } catch (e) {
    throw reason(e);
  }
  const r = found.response as AuthenticatorAssertionResponse;
  const credential = serialize(found, {
    clientDataJSON: encode(r.clientDataJSON), authenticatorData: encode(r.authenticatorData), signature: encode(r.signature),
    userHandle: r.userHandle ? encode(r.userHandle) : undefined,
  });
  await call("POST", "/api/passkeys/login/finish", { remember: remember(), credential });
}
