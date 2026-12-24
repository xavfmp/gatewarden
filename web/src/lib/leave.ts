/** Laisse la page ouverte retenir un changement de page.
 *
 *  L'application la consulte avant d'en changer. Un écouteur posé par la page elle-même
 *  arriverait trop tard : sur window, les navigateurs suivent l'ordre d'inscription. */
type Retain = (target: string) => boolean;

let retain: Retain | null = null;

/** Consulte f avant chaque changement de page. Renvoie de quoi y mettre fin. */
export function onLeave(f: Retain): () => void {
  retain = f;
  return () => {
    if (retain === f) retain = null;
  };
}

/** Dit si la page ouverte s'oppose au passage à target. */
export const retained = (target: string) => retain?.(target) ?? false;
