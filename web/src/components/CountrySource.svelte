<!-- Origine des pays : la licence de DB-IP Lite demande ce lien sur les pages qui en affichent. -->
<script lang="ts">
  import { locale, translator } from "../lib/i18n";

  let t = $derived(translator($locale));
</script>

<p class="help">{t("countries.help")} <a href="https://db-ip.com" target="_blank" rel="noreferrer">IP Geolocation by DB-IP</a></p>
