/** Nombres, tailles, durées et dates, écrits dans la langue de l'interface. */

/** Nombre entier, avec séparateurs. */
export function integer(n: number, locale: string): string {
  return new Intl.NumberFormat(locale).format(n);
}

/** Taille en octets, en unités de 1024. */
export function bytes(n: number, locale: string): string {
  const units = locale === "fr" ? ["o", "Kio", "Mio", "Gio", "Tio"] : ["B", "KiB", "MiB", "GiB", "TiB"];
  let i = 0;
  for (; n >= 1024 && i < units.length - 1; i++) n /= 1024;
  return `${new Intl.NumberFormat(locale, { maximumFractionDigits: i && n < 10 ? 1 : 0 }).format(n)} ${units[i]}`;
}

/** Durée en millisecondes ; négative : inconnue. */
export function duration(ms: number, locale: string): string {
  if (ms < 0) return "–";
  if (ms < 1000) return `${ms} ms`;
  if (ms < 60_000) return `${new Intl.NumberFormat(locale, { maximumFractionDigits: 1 }).format(ms / 1000)} s`;
  const minutes = Math.floor(ms / 60_000);
  return minutes < 60 ? `${minutes} min` : `${Math.floor(minutes / 60)} h ${minutes % 60} min`;
}

/** Date et heure à la seconde, d'un nombre de millisecondes. */
export function moment(ms: number, locale: string): string {
  return new Date(ms).toLocaleString(locale, { dateStyle: "short", timeStyle: "medium" });
}

/** Nom d'un pays, d'après son code à deux lettres ; le code même s'il est inconnu du navigateur. */
export function countryName(code: string, locale: string): string {
  return new Intl.DisplayNames(locale, { type: "region" }).of(code) ?? code;
}

/** Mois « 2026-12 », en toutes lettres. */
export function monthName(month: string, locale: string): string {
  return new Date(`${month}-01T00:00:00Z`).toLocaleDateString(locale, { month: "long", year: "numeric", timeZone: "UTC" });
}

/** Fuseau horaire du navigateur. */
export function timeZone(): string {
  return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
}
