/** Protections : avertissements, communs au tableau de bord et à la page Sécurité, et requêtes signalées. */
import type { Ban, SecurityEvent, SecurityStatus, WafRule } from "./api";

/** Clés de traduction des problèmes en cours. */
export function warnings({ waf, crowdsec }: SecurityStatus): string[] {
  const disk = waf.diskLow ? ["security.warn.disk"] : [];
  return [...disk, ...crowdsecWarnings(crowdsec).map((key) => `crowdsec.warn.${key}`)];
}

/** Problèmes de CrowdSec ; aucun si aucun site ne l'utilise. */
function crowdsecWarnings(crowdsec: SecurityStatus["crowdsec"]): string[] {
  if (!crowdsec.protected) return [];
  if (crowdsec.state === "disabled") return ["disabled"];
  if (crowdsec.state === "bad_key") return ["badKey"];
  // Caddy garde les bannissements connus jusqu'au prochain changement.
  if (crowdsec.state === "unreachable") return [crowdsec.populated ? "unreachable" : "empty"];
  // CrowdSec répond, mais Caddy n'a pas encore lu sa liste (il réessaie seul).
  if (!crowdsec.populated) return ["loading"];
  return crowdsec.sharedAddress ? ["shared"] : [];
}

/** Règle vue dans un groupe : count requêtes l'ont déclenchée ; type est leur type de
 *  contenu, vide s'il varie. */
export type SeenRule = WafRule & { count: number; type: string };

/** Requêtes signalées pour la même adresse d'un site, avec la même issue. */
export interface EventGroup {
  key: string;
  events: SecurityEvent[]; // la plus récente d'abord, jamais vide
  ips: string[];
  rules: SeenRule[]; // la plus fréquente d'abord
}

/** Rassemble les requêtes signalées, reçues de la plus récente à la plus ancienne : une
 *  caméra ou un robot qui insiste ne prend qu'une ligne. */
export function groupEvents(events: SecurityEvent[]): EventGroup[] {
  const groups = new Map<string, EventGroup>();
  for (const e of events) {
    const key = JSON.stringify([e.host, e.path, e.blocked]);
    let g = groups.get(key);
    if (!g) groups.set(key, (g = { key, events: [], ips: [], rules: [] }));
    g.events.push(e);
    if (!g.ips.includes(e.ip)) g.ips.push(e.ip);
    for (const rule of e.rules) {
      const seen = g.rules.find((r) => r.id === rule.id);
      if (!seen) {
        g.rules.push({ ...rule, count: 1, type: e.type });
        continue;
      }
      seen.count++;
      if (seen.type !== e.type) seen.type = "";
    }
  }
  for (const g of groups.values()) g.rules.sort((a, b) => b.count - a.count);
  return [...groups.values()];
}

/** Site le plus signalé, ou undefined ; un nom inconnu ne compte pas. */
export function topSite(events: SecurityEvent[]): { host: string; count: number } | undefined {
  const counts = new Map<string, number>();
  for (const { host } of events) if (host) counts.set(host, (counts.get(host) ?? 0) + 1);
  return [...counts].map(([host, count]) => ({ host, count })).sort((a, b) => b.count - a.count)[0];
}

/** Adresse bannie, avec toutes ses raisons, sans le nom de leur auteur. */
export interface BannedAddress {
  address: string;
  country: string;
  reasons: string[];
  until: number; // fin du dernier bannissement, secondes Unix
  allowed: boolean; // autorisée par l'administrateur
}

/** Rassemble les bannissements d'une même adresse : la lever les retire tous. */
export function groupBans(bans: Ban[]): BannedAddress[] {
  const groups = new Map<string, BannedAddress>();
  for (const b of bans) {
    let g = groups.get(b.address);
    if (!g) groups.set(b.address, (g = { address: b.address, country: b.country, reasons: [], until: 0, allowed: b.allowed }));
    // « crowdsecurity/http-probing » : le début est le même presque partout.
    const reason = b.reason.replace(/^crowdsecurity\//, "");
    if (!g.reasons.includes(reason)) g.reasons.push(reason);
    g.until = Math.max(g.until, b.until);
  }
  return [...groups.values()];
}

/** Raison donnée pour le plus d'adresses, ou undefined. */
export function topReason(groups: BannedAddress[]): { reason: string; count: number } | undefined {
  const counts = new Map<string, number>();
  for (const g of groups) for (const reason of g.reasons) counts.set(reason, (counts.get(reason) ?? 0) + 1);
  return [...counts].map(([reason, count]) => ({ reason, count })).sort((a, b) => b.count - a.count)[0];
}
