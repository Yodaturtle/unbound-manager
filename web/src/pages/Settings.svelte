<script lang="ts">
  import Page from "../components/Page.svelte";
  import Tabs from "../components/Tabs.svelte";
  import { t } from "../lib/i18n.svelte";
  import { router } from "../lib/router.svelte";
  import Connection from "../settings/Connection.svelte";
  import General from "../settings/General.svelte";
  import Identity from "../settings/Identity.svelte";
  import Privacy from "../settings/Privacy.svelte";
  import Retention from "../settings/Retention.svelte";
  import Users from "../settings/Users.svelte";

  let { tab }: { tab: string } = $props();
  const parts = { general: General, connection: Connection, login: Identity, users: Users, retention: Retention, privacy: Privacy };
  type Id = keyof typeof parts;
  let id = $derived<Id>(tab in parts ? (tab as Id) : "general");
  let Content = $derived(parts[id]);
</script>

<Page title={t("nav.settings")}>
  <div>
    <Tabs label={t("nav.settings")} active={id} onselect={(x) => router.go(x === "general" ? "/settings" : `/settings/${x}`, true)} tabs={(Object.keys(parts) as Id[]).map((x) => ({ id: x, label: t(`settings.${x}`) }))} />
    <Content />
  </div>
</Page>
