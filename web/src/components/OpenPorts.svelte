<!-- Mode d'emploi pour publier les ports des streams ou des connecteurs. Gatewarden ne
     sait pas comment il est installé : les deux façons sont montrées, chacune sous un
     titre qui permet de se reconnaître. -->
<script lang="ts">
  import { locale, translator } from "../lib/i18n";

  let { feature }: { feature: "streams" | "connectors" } = $props();
  let t = $derived(translator($locale));
  // Les lignes de single sont en commentaire dans deploy/docker-compose.yml ; un test
  // vérifie qu'elles y restent, au même alignement.
  const settings = {
    streams: {
      single: `    ports:
      - "20000-20019:20000-20019"
      - "20000-20019:20000-20019/udp"
    environment:
      GATEWARDEN_STREAM_PORTS: 20000-20019`,
      several: `COMPOSE_FILE=docker-compose.yml:docker-compose.streams.yml
GATEWARDEN_STREAM_PORTS=20000-20019`,
    },
    connectors: {
      single: `    ports:
      - "51820:51820/udp"
    environment:
      GATEWARDEN_WIREGUARD_PORT: 51820`,
      several: `COMPOSE_FILE=docker-compose.yml:docker-compose.connectors.yml
GATEWARDEN_WIREGUARD_PORT=51820`,
    },
  };
</script>

<div class="panel add">
  <h2>{t(`${feature}.closedTitle`)}</h2>
  <p>{t(`${feature}.closedHelp`)}</p>
  <section>
    <h3>{t("ports.single")}</h3>
    <p>{t("ports.singleHelp")}</p>
    <pre>{settings[feature].single}</pre>
  </section>
  <section>
    <h3>{t("ports.several")}</h3>
    <p>{t("ports.severalHelp")}</p>
    <pre>{settings[feature].several}</pre>
  </section>
  <h3>{t("ports.apply")}</h3>
  <p><code>docker compose up -d</code></p>
  <p>{t(`${feature}.closedApply`)}</p>
</div>
