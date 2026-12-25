/** Ce que l'interface sait de la double authentification du compte connecté. L'état est tenu
 *  à jour par la connexion, puis par les refus du serveur : un autre onglet, ou un autre
 *  administrateur, peut l'avoir changé. */
import type { Session } from "./api";

export const session = $state({
  secondFactor: false,
  /** Exigée de tous les administrateurs. */
  required: false,
  /** Codes de secours restants. */
  recoveryCodes: 0,
  /** Heures du serveur et de ce navigateur au dernier code refusé, en ms. */
  clocks: null as { server: number; browser: number } | null,
});

/** Retient l'état de la session ouverte ; sans argument, l'oublie. */
export function remember(s?: Session): void {
  session.secondFactor = s?.secondFactor ?? false;
  session.required = s?.required ?? false;
  session.recoveryCodes = s?.recoveryCodes ?? 0;
  session.clocks = null;
}

/** Tire les conséquences d'un refus du serveur. */
export function learn(code: string, now?: number): void {
  if (now) session.clocks = { server: now * 1000, browser: Date.now() };
  if (code === "code_required" || code === "second_factor_on") session.secondFactor = true;
  if (code === "second_factor_missing") session.secondFactor = false;
  if (code === "second_factor_required") Object.assign(session, { required: true, secondFactor: false });
}

const codeErrors = ["code_required", "bad_code", "used_code", "code_throttled"];

/** Dit si une erreur porte sur le code saisi. */
export const isCodeError = (error: string) => codeErrors.includes(error);

/** Dit si une erreur s'affiche sous un champ de ConfirmFields, et non en tête de page. */
export const isConfirmError = (error: string) => error === "invalid_credentials" || isCodeError(error);
