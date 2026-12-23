<script lang="ts">
  import Aliases from "../components/Aliases.svelte";
  import Page from "../components/Page.svelte";
  import { t } from "../lib/i18n.svelte";
</script>

<Page title={t("terms.aliases")}><div><Aliases /></div></Page>
