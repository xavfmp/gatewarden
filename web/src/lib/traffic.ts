/** Phrases qui expliquent les chiffres du trafic : évolution et moment d'un pic. */
import type { Stats, Totals } from "./api";
import { timeLabel, type Period } from "./chart";
import { translator, type Locale } from "./i18n";

/** Part de n dans of, en pour cent ; ce qui existe n'est jamais dit nul. */
export function share(n: number, of: number, locale: Locale): string {
  const { format } = new Intl.NumberFormat(locale, { style: "percent", maximumFractionDigits: 1 });
  const part = of ? n / of : 0;
  return part > 0 && part < 0.0005 ? translator(locale)("traffic.under", { n: format(0.001) }) : format(part);
}

/** Évolution de read depuis la période précédente ; vide si rien n'est comparable. */
export function change(stats: Stats, period: Period, read: (t: Totals) => number, locale: Locale): string {
  if (!stats.compared) return "";
  const now = read(stats.compared.current), then = read(stats.compared.previous);
  if (!then) return "";
  const t = translator(locale), ratio = now / then - 1, since = t(`traffic.since.${period}`);
  if (Math.abs(ratio) < 0.01) return t("traffic.same", { since });
  const n = new Intl.NumberFormat(locale, { style: "percent", maximumFractionDigits: 0 }).format(Math.abs(ratio));
  return t(ratio > 0 ? "traffic.more" : "traffic.less", { n, since });
}

/** Moment où tombe plus de la moitié de read ; vide si rien ne ressort. */
export function peak(stats: Stats, period: Period, read: (t: Totals) => number, locale: Locale): string {
  const total = read(stats.total);
  const bar = total < 5 ? undefined : stats.bars.find((b) => read(b) > total / 2);
  return bar ? translator(locale)(`traffic.peak.${period}`, { when: timeLabel(bar.at, period, locale) }) : "";
}

/** Sites dont trop de requêtes échouent : au moins vingt, et une sur cent. */
export function failing(stats: Stats): Stats["sites"] {
  return stats.sites.filter((s) => s.serverErrors >= 20 && s.serverErrors >= s.requests / 100);
}
