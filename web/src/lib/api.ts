/** Client de l'API JSON de Gatewarden. */

/** Erreur de champ renvoyée par la validation. */
export interface FieldError {
  field: string;
  code: string;
}

/** Ce que fait un hôte : relayer, rediriger ou répondre 404. */
export type HostKind = "proxy" | "redirect" | "notfound";

/** Hôte, tel que l'API le donne et l'attend. Le serveur vide les champs
 *  étrangers à la variante. */
export interface Host {
  id: number;
  kind: HostKind;
  redirectUrl: string;
  redirectCode: number;
  keepPath: boolean;
  domains: string[];
  scheme: "http" | "https";
  targetHost: string;
  targetPort: number;
  tls: "none" | "acme" | "internal" | "custom";
  forceHttps: boolean;
  hsts: boolean;
  http3: boolean;
  skipTargetVerify: boolean;
  enabled: boolean;
  version: number;
  dnsAccountId: number | null;
  certificateId: number | null;
}

/** Port TCP ou UDP relayé vers une cible. */
export interface Stream {
  id: number;
  name: string;
  protocol: "tcp" | "udp";
  listenPort: number;
  targetHost: string;
  targetPort: number;
  enabled: boolean;
  version: number;
}

/** Réglage d'un fournisseur DNS. */
export interface DnsField {
  key: string;
  secret: boolean;
  required: boolean;
  file: boolean;
}

/** Fournisseur DNS embarqué. */
export interface DnsProvider {
  id: string;
  name: string;
  fields: DnsField[];
}

/** Compte DNS tel que l'API le montre : sans les secrets. */
export interface DnsAccount {
  id: number;
  name: string;
  provider: string;
  values: Record<string, string>;
  secretsSet: string[];
}

/** État du certificat d'un nom. */
export interface Certificate {
  domain: string;
  hostId: number;
  mode: "acme" | "internal" | "custom";
  state: "valid" | "expiring" | "expired" | "pending" | "failed";
  notAfter: number;
  issuer: string;
  error: string;
}

/** Certificat importé tel que l'API le montre : sans sa clé. */
export interface CustomCertificate {
  id: number;
  name: string;
  names: string[];
  issuer: string;
  notAfter: number;
  state: "valid" | "expiring" | "expired";
  hosts: string[];
}

/** Entrée du journal d'audit. */
export interface AuditEntry {
  at: number;
  user: string;
  action: string;
  object: string;
  detail: string;
}

/** Échec d'un appel ; code est une clé de traduction (error.<code>). */
export class ApiError extends Error {
  constructor(
    public code: string,
    public fields: FieldError[] = [],
    public detail = "",
  ) {
    super(code);
  }
}

let csrf = "";
let expired: () => void = () => {};

/** Retient le jeton CSRF de la session. */
export function setCsrf(token: string): void {
  csrf = token;
}

/** Appelle callback quand la session n'est plus valide. */
export function onUnauthorized(callback: () => void): void {
  expired = callback;
}

/** Appelle l'API et renvoie le corps décodé, ou lève ApiError. */
export async function api<T = unknown>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = {};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (method !== "GET" && csrf) headers["X-CSRF-Token"] = csrf;
  let response: Response;
  try {
    response = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  } catch {
    throw new ApiError("network");
  }
  const data = await response.json().catch(() => null);
  if (!response.ok) {
    const code: string = data?.error ?? "internal";
    if (code === "unauthorized") expired();
    throw new ApiError(code, data?.fields ?? [], data?.detail ?? "");
  }
  return data as T;
}
