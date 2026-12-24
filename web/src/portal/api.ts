/** Appels du portail. */

/** Refus du serveur ; code est une clé « error.* » de texts.ts. */
export class PortalError extends Error {
  constructor(public code: string) {
    super(code);
  }
}

/** Appelle une route du portail et renvoie sa réponse, ou lève PortalError. */
export async function call<T>(method: "GET" | "POST" | "PATCH" | "DELETE", path: string, body?: unknown): Promise<T> {
  let response: Response;
  try {
    response = await fetch(path, { method, headers: { "Content-Type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body) });
  } catch {
    throw new PortalError("network");
  }
  // Portail arrêté : Caddy répond sans JSON.
  const out = await response.json().catch(() => ({ error: "unavailable" }));
  if (!response.ok || out.error) throw new PortalError(out.error ?? "unavailable");
  return out as T;
}

/** Code d'erreur de e, quelle qu'en soit l'origine. */
export function codeOf(e: unknown): string {
  return e instanceof PortalError ? e.code : "unavailable";
}

/** Changement de page ; remplacé par les tests. */
export const nav = { go: (url: string) => location.assign(url) };

/** Session ouverte du membre. */
export interface Session {
  agent: string;
  createdAt: number;
  lastSeen: number;
  current: boolean;
}

/** Passkey du membre ; lastUsed vaut 0 avant la première connexion. */
export interface Passkey {
  id: number;
  name: string;
  createdAt: number;
  lastUsed: number;
}

/** Compte du membre connecté ; recent : il vient de se connecter et peut le modifier. */
export interface Account {
  name: string;
  displayName: string;
  source: "local" | "ldap";
  hasPassword: boolean;
  passkeySession: boolean;
  recent: boolean;
  passkeys: Passkey[];
  sessions: Session[];
}
