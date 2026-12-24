/** Connecteurs : lecture, et état en clair. */
import { api, type Connector, type ConnectorList } from "./api";
import { duration } from "./format";
import { translator, type Locale } from "./i18n";

/** Connecteurs, pour les pages dont ce n'est pas le sujet : aucun si la lecture échoue. */
export async function loadConnectors(): Promise<Connector[]> {
  const list = await api<Partial<ConnectorList>>("GET", "/api/connectors").catch(() => null);
  return list?.connectors ?? [];
}

/** État de c en clair ; tone est la classe qui le colore. */
export function connectorState(c: Connector, locale: Locale): { text: string; tone: "ok" | "bad" | "meta" } {
  const t = translator(locale);
  if (!c.enabled) return { text: t("hosts.disabled"), tone: "meta" };
  if (c.status.duplicate) return { text: t("connectors.duplicate"), tone: "bad" };
  if (c.status.connected) return { text: t("connectors.connected"), tone: "ok" };
  if (!c.status.lastSeen) return { text: t("connectors.never"), tone: "meta" };
  // À la minute : les horloges du serveur et du navigateur diffèrent un peu.
  const silence = Math.max(1, Math.floor((Date.now() - c.status.lastSeen) / 60_000)) * 60_000;
  return { text: t("connectors.silent", { time: duration(silence, locale) }), tone: "bad" };
}
