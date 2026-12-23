<script lang="ts">
  import Gate from "../components/Gate.svelte";
  import Note from "../components/Note.svelte";
  import { errorText, t } from "../lib/i18n.svelte";
  import { router } from "../lib/router.svelte";
  // Pages after signing out and after a failed login at the provider.
  let failed = $derived(router.path === "/login-error");
</script>

<Gate title={t(failed ? "login.failed" : "login.signed_out")}>
  {#if failed}<Note tone="bad">{errorText({ code: router.query.get("code") ?? "login_failed" })}</Note><a class="btn primary" href="/auth/oidc/login">{t("login.retry")}</a><a class="btn" href="/login?local=1">{t("login.local")}</a>
  {:else}<a class="btn primary" href="/">{t("login.again")}</a>{/if}
</Gate>
