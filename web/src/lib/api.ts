/** Client de l'API JSON de Gatewarden. */
import { learn, session } from "./session.svelte";

/** Session ouverte ; source est l'adresse du code servi, "" si inconnue. */
export interface Session {
  email: string;
  csrf: string;
  version: string;
  source: string;
  secondFactor: boolean; // le compte a la double authentification
  required: boolean; // elle est exigée de tous
  recoveryCodes: number; // codes de secours restants
}

/** Réponse à la connexion : une session, ou un ticket à échanger contre un code. */
export type LoginAnswer = Session | { next: "code"; ticket: string };

/** Erreur de champ renvoyée par la validation. */
export interface FieldError {
  field: string;
  code: string;
}

/** Ce que fait un hôte : relayer, rediriger, répondre 404 ou connecter les membres. */
export type HostKind = "proxy" | "redirect" | "notfound" | "portal";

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
  connectorId: number | null; // null : cible jointe directement
  tls: "none" | "acme" | "internal" | "custom";
  forceHttps: boolean;
  hsts: boolean;
  http3: boolean;
  skipTargetVerify: boolean;
  enabled: boolean;
  version: number;
  dnsAccountId: number | null;
  certificateId: number | null;
  waf: WafMode;
  wafBodyMib: number;
  wafFileMib: number;
  wafMethods: boolean;
  wafBinary: boolean;
  wafExclusions: number[];
  wafPaths: string[]; // chemins sans pare-feu
  crowdsec: boolean;
  crowdsecPaths: string[]; // chemins dont CrowdSec ne voit pas les requêtes
  access: AccessMode;
  accessGroups: string[];
  accessMembers: number[];
  accessPasskey: boolean;
  accessPaths: string[];
  log: LogLevel;
  pageTitle: string; // page d'un domaine en 404 ; vide : texte de base
  pageMessage: string;
  pageHtml: string; // non vide, remplace toute la page
}

/** Ce qui est gardé des requêtes d'un site : tout, les statistiques seules, ou rien. */
export type LogLevel = "values" | "full" | "stats" | "off";

/** Requête reçue par un site ; site est vide pour un nom inconnu. */
export interface SiteRequest {
  id: number;
  at: number; // millisecondes
  site: string;
  host: string;
  ip: string;
  country: string; // code à deux lettres, déduit de l'adresse ; vide : inconnu
  method: string;
  path: string;
  query: string; // noms des paramètres ; leurs valeurs aussi si le site est réglé ainsi
  status: number; // 0 : visiteur parti avant la réponse
  duration: number; // millisecondes ; -1 : réponse interrompue
  received: number;
  sent: number;
  proto: string;
  agent: string;
  referer: string;
  member: string;
  ref: string;
  refused: "" | "crowdsec" | "access" | "waf";
  cause: string; // code d'une panne vue par Caddy (voir internal/logs/cause.go) ; vide : aucune, ou inconnue
}

/** Page de résultats ; next vaut 0 à la fin, last sert au direct. */
export interface RequestPage {
  requests: SiteRequest[];
  next: number;
  last: number;
  skipped: boolean;
}

/** Détail d'une requête, avec les règles du pare-feu qui l'ont reconnue. */
export interface RequestDetail extends SiteRequest {
  rules: { id: number; message: string; target: string }[];
}

/** Réglages et état du journal des requêtes ; unavailable est un code d'erreur. */
export interface LogSettings {
  days: number;
  sizeMib: number;
  maskIp: boolean;
  version: number;
  unavailable: string;
  keepsAddresses: boolean;
  status: { lost: number; paused: boolean; failing: boolean; damaged: number; oldest: number; size: number };
}

/** Mise à jour mensuelle de la base des pays. */
export interface CountryUpdate {
  enabled: boolean;
  month: string; // de la base utilisée, « 2026-12 »
  running: boolean;
  tried: number; // secondes ; 0 : jamais
  problem: "" | "unreachable" | "missing" | "unreadable" | "unwritable";
}

/** Alerte en cours ou passée ; les heures sont en secondes Unix, 0 si absentes. */
export interface Alert {
  id: number;
  kind: string;
  subject: string;
  count: number;
  detail: string;
  unstable: boolean;
  since: number;
  told: number;
  ended: number;
}

/** Alertes ; channels compte les moyens d'envoi activés. */
export interface AlertList {
  open: Alert[];
  history: Alert[];
  channels: number;
}

/** Réglages des alertes, sans les secrets : on sait seulement s'ils existent. */
export interface AlertSettings {
  lang: string;
  zone: string;
  off: string[];
  ignoredHosts: number[];
  wafThreshold: number;
  email: { enabled: boolean; host: string; port: number; security: string; username: string; from: string; to: string[] };
  ntfy: { enabled: boolean; server: string; topic: string };
  webhook: { enabled: boolean };
  heartbeat: { enabled: boolean };
  version: number;
  hasPassword: boolean;
  hasToken: boolean;
  hasAuthorization: boolean;
  /** Protocole et serveur, comme URL.origin ; vide : pas d'adresse. */
  webhookOrigin: string;
  heartbeatOrigin: string;
  /** Dernier envoi de chaque canal ; code vide : réussi. */
  status: Record<string, { code: string; at: number }>;
}

/** Destinations des sauvegardes automatiques. */
export type Destination = "folder" | "sftp" | "s3" | "webdav";

/** Sauvegardes automatiques, sans les secrets. Heures en secondes Unix, 0 pour jamais. */
export interface AutoBackup {
  hour: number;
  zone: string;
  keep: { all: boolean; days: number; weeks: number; months: number };
  folder: { enabled: boolean };
  sftp: { enabled: boolean; host: string; port: number; user: string; dir: string; hostKey: string };
  s3: { enabled: boolean; endpoint: string; region: string; bucket: string; prefix: string; accessKey: string };
  webdav: { enabled: boolean; url: string; username: string };
  version: number;
  hasPassphrase: boolean;
  hasS3Secret: boolean;
  hasWebdavPassword: boolean;
  publicKey: string;
  fingerprint: string;
  /** État des destinations activées ; code vide : le dernier essai a réussi. */
  states: Partial<Record<Destination, { okAt: number; okName: string; okSize: number; triedAt: number; code: string; warning: string; due: boolean }>>;
  next: number;
  running: boolean;
}

/** Copies rangées dans une destination, la plus récente d'abord. */
export interface Copies {
  destination: Destination;
  files: { name: string; size: number; at: number }[];
  code: string;
}

/** Requêtes comptées sur une durée. */
export interface Totals {
  requests: number;
  gone: number;
  informational: number;
  ok: number;
  redirects: number;
  clientErrors: number;
  serverErrors: number;
  crowdsec: number;
  access: number;
  waf: number;
  received: number;
  sent: number;
  slow: number;
  timed: number;
  lost: number;
}

/** Statistiques d'une période ; at est en secondes. */
export interface Stats {
  bars: (Totals & { at: number })[];
  total: Totals;
  sites: (Totals & { site: string; bars: number[] })[]; // bars : requêtes de chaque barre
  others: number;
  compared: { current: Totals; previous: Totals } | null; // sur la même durée ; null : trop récent
}

/** Ligne d'un classement. */
export interface Count {
  name: string;
  requests: number;
  country?: string; // pays d'une adresse
}

/** Classements tirés des requêtes détaillées. */
export interface Top {
  ips: Count[];
  countries: Count[]; // codes à deux lettres ; vide : inconnu
  paths: Count[];
  notFound: Count[];
  agents: Count[];
  since: number; // millisecondes
}

/** Qui peut ouvrir un site : tout le monde, tous les membres, ou certains. */
export type AccessMode = "public" | "members" | "selected";

/** Personne qui peut ouvrir les sites réservés ; lastLogin vaut 0 avant sa première connexion. */
export interface Member {
  id: number;
  name: string;
  displayName: string;
  email: string;
  groups: string[];
  source: "local" | "ldap";
  enabled: boolean;
  hasPassword: boolean;
  passkeys: number;
  lastLogin: number;
  version: number;
}

/** Passkey d'un membre. */
export interface Passkey {
  id: number;
  name: string;
  createdAt: number;
  lastUsed: number;
}

/** Annuaire LDAP ; status.code n'est pas vide quand il est en panne. */
export interface Directory {
  enabled: boolean;
  url: string;
  startTls: boolean;
  ca: string;
  bindDn: string;
  hasPassword: boolean;
  base: string;
  filter: string;
  attrId: string;
  attrName: string;
  attrDisplay: string;
  attrMail: string;
  attrGroups: string;
  groupFilter: string;
  version: number;
  status: { code: string; detail: string; since: number };
}

/** Durées des sessions des membres, en secondes. */
export interface PortalSettings {
  idle: number;
  lifetime: number;
  remember: number;
  version: number;
}

/** Ce que le pare-feu fait d'une requête suspecte : rien, la signaler, la refuser. */
export type WafMode = "off" | "observe" | "block";

/** Règle du pare-feu qui a reconnu une requête. */
export interface WafRule {
  id: number;
  message: string;
  target: string;
  excludable: boolean;
  excluded: boolean;
}

/** Requête refusée, ou qui l'aurait été ; hostId vaut 0 si le site n'existe plus. */
export interface SecurityEvent {
  ref: string;
  host: string;
  path: string;
  /** Type de contenu envoyé, sans ses paramètres ; vide si absent. */
  type: string;
  ip: string;
  country: string;
  at: number;
  blocked: boolean;
  hostId: number;
  hostVersion: number;
  rules: WafRule[];
}

/** Protections actives ; blocked et observed comptent les dernières 24 heures. */
export interface SecurityStatus {
  waf: { protected: number; observing: number; blocked: number; observed: number; diskLow: boolean };
  crowdsec: { state: "disabled" | "ok" | "unreachable" | "bad_key"; protected: number; active: number; populated: boolean; sharedAddress: string };
}

/** Adresse ou plage bannie jusqu'à until (secondes Unix). */
export interface Ban {
  address: string;
  country: string;
  reason: string;
  until: number;
  allowed: boolean; // sans effet : l'administrateur a autorisé cette adresse
}

/** Adresse ou plage que CrowdSec ne refuse jamais. */
export interface AllowedAddress {
  id: number;
  address: string;
  note: string;
}

/** Port TCP ou UDP relayé vers une cible. */
export interface Stream {
  id: number;
  name: string;
  protocol: "tcp" | "udp";
  listenPort: number;
  targetHost: string;
  targetPort: number;
  connectorId: number | null;
  enabled: boolean;
  version: number;
}

/** Connecteur : conteneur lancé près de services distants. users : sites et streams
 *  qui en dépendent ; outdated : d'une autre version que Gatewarden. */
export interface Connector {
  id: number;
  name: string;
  enabled: boolean;
  version: number;
  outdated: boolean;
  users: string[];
  status: { connected: boolean; lastSeen: number; address: string; version: string; duplicate: boolean; received: number; sent: number };
}

/** Connecteurs et réglages communs ; port est null si rien ne leur est ouvert. */
export interface ConnectorList {
  port: number | null;
  error: string;
  image: string;
  settings: { endpoint: string; version: number };
  connectors: Connector[];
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
    /** Clé présentée par un serveur SSH, avec backup_host_key. */
    public host: { key: string; fingerprint: string } | null = null,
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

/** Envoie une requête et renvoie la réponse si elle réussit, ou lève ApiError. */
async function send(method: string, path: string, body?: string | FormData, signal?: AbortSignal): Promise<Response> {
  const headers: Record<string, string> = {};
  // Pour un FormData, le navigateur fixe lui-même le type et sa frontière.
  if (typeof body === "string") headers["Content-Type"] = "application/json";
  if (method !== "GET" && csrf) headers["X-CSRF-Token"] = csrf;
  let response: Response;
  try {
    response = await fetch(path, { method, headers, body, signal });
  } catch {
    throw new ApiError("network");
  }
  const left = response.headers.get("X-Recovery-Codes"); // un code de secours vient de servir
  if (left) session.recoveryCodes = Number(left);
  if (response.ok) return response;
  const data = await response.json().catch(() => null);
  const code: string = data?.error ?? "internal";
  if (code === "unauthorized") expired();
  learn(code, data?.now);
  throw new ApiError(code, data?.fields ?? [], data?.detail ?? "", data?.hostKey ? { key: data.hostKey, fingerprint: data.fingerprint } : null);
}

/** Appelle l'API et renvoie le corps décodé, ou lève ApiError. signal l'abandonne. */
export async function api<T = unknown>(method: string, path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
  const response = await send(method, path, body === undefined ? undefined : JSON.stringify(body), signal);
  return (await response.json().catch(() => null)) as T;
}

/** Demande un fichier ; name est le nom proposé par le serveur. */
export async function download(path: string, body: unknown): Promise<{ blob: Blob; name: string }> {
  const response = await send("POST", path, JSON.stringify(body));
  const name = /filename="([^"]+)"/.exec(response.headers.get("Content-Disposition") ?? "")?.[1] ?? "gatewarden.age";
  try {
    return { blob: await response.blob(), name };
  } catch {
    throw new ApiError("network"); // coupé en route
  }
}

/** Envoie un formulaire contenant un fichier. */
export async function upload(path: string, form: FormData): Promise<void> {
  await send("POST", path, form);
}

/** Identifiant du processus qui répond : il change à chaque redémarrage. */
export async function instance(): Promise<string> {
  return (await send("GET", "/api/health")).headers.get("X-Gatewarden-Instance") ?? "";
}

/** Accès des outils de supervision ; les heures sont en secondes Unix, 0 pour jamais. */
export interface Monitoring {
  enabled: boolean;
  created: number;
  lastRead: number; // depuis le démarrage de Gatewarden
  token?: string; // seulement à sa création
}
