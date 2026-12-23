<script lang="ts">
  import ConfirmHost from "./components/ConfirmHost.svelte";
  import Page from "./components/Page.svelte";
  import Sidebar from "./components/Sidebar.svelte";
  import ToastHost from "./components/ToastHost.svelte";
  import { app } from "./lib/app.svelte";
  import { lang, t } from "./lib/i18n.svelte";
  import { router } from "./lib/router.svelte";
  import Access from "./pages/Access.svelte";
  import Addresses from "./pages/Addresses.svelte";
  import Aliases from "./pages/Aliases.svelte";
  import Blocklists from "./pages/Blocklists.svelte";
  import Diagnostics from "./pages/Diagnostics.svelte";
  import Login from "./pages/Login.svelte";
  import LoginTest from "./pages/LoginTest.svelte";
  import Logs from "./pages/Logs.svelte";
  import Message from "./pages/Message.svelte";
  import Overview from "./pages/Overview.svelte";
  import Queue from "./pages/Queue.svelte";
  import Records from "./pages/Records.svelte";
  import Resolver from "./pages/Resolver.svelte";
  import Settings from "./pages/Settings.svelte";
  import Setup from "./pages/Setup.svelte";
  import Templates from "./pages/Templates.svelte";
  import ZonePage from "./pages/ZonePage.svelte";
  import Zones from "./pages/Zones.svelte";

  let area = $derived(router.parts[0] ?? "");
  let tab = $derived(router.parts[1] ?? "");
  let admin = $derived(app.can("admin"));
  // Without a connection there is nothing to show in the DNS areas.
  let connected = $derived(app.state.backend !== "");
</script>

{#key lang.current}
  {#if !app.session}
    {#if app.offline}<main class="gate"><div class="gate-card"><p>{t("errors.server_unreachable")}</p></div></main>{/if}
  {:else if app.session.setupRequired}<Setup />
  {:else if area === "logged-out" && !app.session.user || area === "login-error"}<Message />
  {:else if !app.session.user || (area === "login" && !app.session.user)}<Login />
  {:else if area === "login-test"}<LoginTest />
  {:else}
    <div class="shell">
      <Sidebar />
      <main class="main">
        {#if area === "" || area === "login" || area === "logged-out"}<Overview />
        {:else if area === "settings" && admin}<Settings {tab} />
        {:else if area === "logs" && admin}<Logs {tab} />
        {:else if area === "templates"}<Templates />
        {:else if app.loaded && !connected}<Overview />
        {:else if area === "zones" && tab}{#key tab}<ZonePage name={tab} tab={router.parts[2] ?? ""} />{/key}
        {:else if area === "zones"}<Zones />
        {:else if area === "records"}<Records {tab} />
        {:else if area === "aliases"}<Aliases />
        {:else if area === "addresses"}<Addresses />
        {:else if area === "queue"}<Queue />
        {:else if area === "diagnostics"}<Diagnostics {tab} />
        {:else if area === "resolver" && admin}<Resolver {tab} />
        {:else if area === "access" && admin}<Access />
        {:else if area === "blocklists" && admin}<Blocklists />
        {:else}<Page title={t("app.not_found")}><div class="empty">{t("app.not_found_text")}<a class="btn" href="/">{t("nav.overview")}</a></div></Page>{/if}
      </main>
    </div>
  {/if}
  <ConfirmHost />
  <ToastHost />
{/key}
