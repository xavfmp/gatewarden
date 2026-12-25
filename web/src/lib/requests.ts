/** Requêtes reçues par les sites : filtres, adresses des pages et avertissements. */
import type { LogSettings } from "./api";

/** Filtres de la page « Requêtes », dans l'ordre du formulaire. */
export const filterNames = ["site", "status", "text", "refused", "slower", "ip", "country", "member", "method", "from", "to"] as const;
export type FilterName = (typeof filterNames)[number];
export type Filters = Partial<Record<FilterName, string>>;

/** Valeur du filtre « site » pour tous les sites, sans les noms inconnus. */
export const allSites = "*";

/** Valeur du filtre « pays » pour les adresses qui n'en ont pas (voir internal/logs/search.go). */
export const noCountry = "none";

/** Durée au-delà de laquelle les statistiques comptent une réponse comme lente, en
 *  millisecondes (voir durationLimits, internal/logs/hours.go). */
export const slowLimit = 1000;

/** Lit les filtres d'une adresse « #/requests?site=a.fr ». Un site vide désigne les noms inconnus. */
export function readFilters(hash: string): Filters {
  const query = new URLSearchParams(hash.split("?").slice(1).join("?"));
  return Object.fromEntries(filterNames.filter((n) => (n === "site" ? query.has(n) : query.get(n))).map((n) => [n, query.get(n)!]));
}

/** Adresse de la page « Requêtes » avec ces filtres. */
export function requestsLink(filters: Filters): string {
  const query = new URLSearchParams(filterNames.filter((n) => (n === "site" ? filters[n] !== undefined : filters[n])).map((n) => [n, filters[n]!]));
  return query.size ? `#/requests?${query}` : "#/requests";
}

/** Ce qui empêche de tout enregistrer : clés de traduction et valeurs. */
export function logWarnings(s: LogSettings): { key: string; params?: Record<string, number> }[] {
  if (s.unavailable) return [{ key: `error.${s.unavailable}` }];
  const out: { key: string; params?: Record<string, number> }[] = [];
  if (s.status.paused) out.push({ key: "logs.paused" });
  if (s.status.failing) out.push({ key: "logs.failing" });
  if (s.status.lost && !s.status.paused) out.push({ key: "logs.lost", params: { n: s.status.lost } });
  // Une semaine suffit pour l'apprendre.
  if (s.status.damaged > Date.now() / 1000 - 7 * 86400) out.push({ key: "logs.damaged" });
  return out;
}
