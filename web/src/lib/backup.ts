/** Aides de la page Sauvegarde : taille admise, avertissement HTTP, attente du
 *  redémarrage qui suit une restauration. */
import { instance } from "./api";

/** Taille maximale d'une sauvegarde, comme maxBackup côté serveur. */
export const MAX_BACKUP = 64 * 1024 * 1024;

/** Intervalle entre deux essais et attente totale, en ms ; réglables par les tests. */
export const restartDelays = { poll: 1000, limit: 60_000 };

/** Dit si ce qu'on saisit ici circule en clair sur le réseau. */
export function insecure({ protocol, hostname }: { protocol: string; hostname: string }): boolean {
  return protocol === "http:" && !["localhost", "127.0.0.1", "[::1]"].includes(hostname);
}

/** Attend qu'un autre processus que before réponde ; faux s'il ne vient pas. */
export async function restarted(before: string): Promise<boolean> {
  const deadline = Date.now() + restartDelays.limit;
  while (Date.now() < deadline) {
    await new Promise((resolve) => setTimeout(resolve, restartDelays.poll));
    const now = await instance().catch(() => before); // injoignable : pas encore revenu
    if (now !== before) return true;
  }
  return false;
}
