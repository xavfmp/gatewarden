/** Calculs des graphiques : graduations et étiquettes de temps. */

export type Period = "24h" | "7d" | "30d" | "12m";
export const periods: Period[] = ["24h", "7d", "30d", "12m"];

/** Série d'un graphique : son libellé, sa couleur (variable CSS) et sa valeur dans chaque barre. */
export interface Series {
  name: string;
  color: string;
  values: number[];
}

/** Graduations rondes de 0 à max ou un peu plus ; base vaut 1024 pour des octets. */
export function ticks(max: number, base: number): number[] {
  // Une taille se gradue dans son unité : 500 Kio, pas 512 000 octets.
  let unit = 1;
  if (base === 1024) while (max / unit >= 1024) unit *= 1024;
  const wanted = max / unit / 4;
  const power = 10 ** Math.floor(Math.log10(wanted || 1));
  const step = Math.max(1, [1, 2, 5, 10].map((n) => n * power * unit).find((s) => s * 4 >= max)!);
  const out = [0];
  do out.push(Math.round(out.length * step)); while (out.at(-1)! < max);
  return out;
}

/** Début d'une barre (secondes Unix), court sous le graphique, complet dans le tableau. */
export function timeLabel(at: number, period: Period, locale: string, full = false): string {
  const date = new Date(at * 1000);
  if (period === "24h") return date.toLocaleString(locale, full ? { weekday: "long", day: "numeric", hour: "2-digit", minute: "2-digit" } : { hour: "2-digit", minute: "2-digit" });
  if (period === "12m") return date.toLocaleDateString(locale, full ? { month: "long", year: "numeric" } : { month: "short", year: "2-digit" });
  return date.toLocaleDateString(locale, full ? { weekday: "long", day: "numeric", month: "long" } : { day: "2-digit", month: "2-digit" });
}
