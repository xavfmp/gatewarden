/** Traductions : langue du navigateur, puis choix mémorisé. */
import { writable } from "svelte/store";
import en from "./locales/en.json";
import fr from "./locales/fr.json";

export type Locale = "fr" | "en";
const dictionaries: Record<Locale, Record<string, string>> = { fr, en };

/** Langue initiale. */
function initial(): Locale {
  const saved = globalThis.localStorage?.getItem("locale");
  if (saved === "fr" || saved === "en") return saved;
  return globalThis.navigator?.language.startsWith("fr") ? "fr" : "en";
}

/** Langue courante ; les composants s'y abonnent. */
export const locale = writable<Locale>(initial());

/** Change et mémorise la langue. */
export function setLocale(value: Locale): void {
  globalThis.localStorage?.setItem("locale", value);
  locale.set(value);
}

/** Fonction de traduction de la langue l ; {nom} est remplacé par params.nom. */
export function translator(l: Locale) {
  return (key: string, params: Record<string, string | number> = {}): string =>
    (dictionaries[l][key] ?? key).replace(/\{(\w+)\}/g, (_, name) => String(params[name] ?? ""));
}
