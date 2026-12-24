/** Certificat d'un hôte, résumé en quelques mots pour les listes. */
import type { Certificate, Host } from "./api";
import { translator, type Locale } from "./i18n";

/** Résumé du certificat de h ; tone est la classe qui le colore, "" sans rien de particulier. */
export function certificateOf(h: Host, all: Certificate[], locale: Locale, now = Date.now()): { text: string; tone: "" | "bad" | "warn" | "meta" } {
  const t = translator(locale);
  if (h.tls === "none") return { text: t("tls.none.short"), tone: "warn" };
  const mine = all.filter((c) => c.hostId === h.id);
  const bad = mine.find((c) => c.state === "failed" || c.state === "expired");
  if (bad) return { text: t(`certState.${bad.state}`), tone: "bad" };
  const dated = mine.filter((c) => c.notAfter);
  if (!dated.length) return { text: mine.length ? t("certState.pending") : "", tone: "meta" };
  // Renouvelé chaque jour : le compte n'apprendrait rien.
  if (h.tls === "internal") return { text: t("certState.valid"), tone: "" };
  // Le premier à expirer compte pour l'hôte.
  const days = Math.max(0, Math.floor((Math.min(...dated.map((c) => c.notAfter)) - now / 1000) / 86400));
  const text = new Intl.NumberFormat(locale, { style: "unit", unit: "day", unitDisplay: "long" }).format(days);
  return { text, tone: mine.some((c) => c.state === "expiring") ? "warn" : "" };
}
