/** Avertissements sur les protections, communs au tableau de bord et à la page Sécurité. */
import type { SecurityStatus } from "./api";

/** Clés crowdsec.warn.* des problèmes en cours ; aucun si aucun site n'utilise CrowdSec. */
export function warnings({ crowdsec }: SecurityStatus): string[] {
  if (!crowdsec.protected) return [];
  if (crowdsec.state === "disabled") return ["disabled"];
  if (crowdsec.state === "bad_key") return ["badKey"];
  // Caddy garde les bannissements connus jusqu'au prochain changement.
  if (crowdsec.state === "unreachable") return [crowdsec.populated ? "unreachable" : "empty"];
  return crowdsec.sharedAddress ? ["shared"] : [];
}
