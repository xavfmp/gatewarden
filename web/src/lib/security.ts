/** Avertissements sur les protections, communs au tableau de bord et à la page Sécurité. */
import type { SecurityStatus } from "./api";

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
