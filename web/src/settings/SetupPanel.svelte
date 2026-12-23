<script lang="ts">
  import Copy from "@lucide/svelte/icons/copy";
  import type { Provider } from "../lib/identity";
  import { t } from "../lib/i18n.svelte";
  import { copy } from "../lib/ui.svelte";

  // Values and settings that have to be entered at the identity provider.
  let { provider, base }: { provider: Provider; base: string } = $props();
  let url = $derived(base || "https://dns.example.com");
  let values = $derived<[string, string][]>(provider.profile === "keycloak" ? [
    ["Root URL", url], ["Home URL", `${url}/`], ["Valid redirect URIs", `${url}/auth/oidc/callback`], ["Valid post logout redirect URIs", `${url}/logged-out`], ["Web origins", url],
    ["Backchannel logout URL", `${url}/auth/oidc/backchannel-logout`],
  ] : provider.profile === "entra" ? [
    [t("setup.redirect"), `${url}/auth/oidc/callback`], [t("setup.frontchannel"), `${url}/auth/oidc/frontchannel-logout`],
  ] : [
    ["Redirect URI", `${url}/auth/oidc/callback`], ["Post-Logout-Redirect", `${url}/logged-out`],
    [`Backchannel-Logout (${t("setup.if_supported")})`, `${url}/auth/oidc/backchannel-logout`], [`Front-Channel-Logout (${t("setup.if_supported")})`, `${url}/auth/oidc/frontchannel-logout`],
  ]);
  let steps = $derived(provider.profile === "keycloak"
    ? ["client", "pkce", "mapper", "backchannel", "admin_url", ...(provider.directory ? ["service_account", "roles_catalog", "roles_accounts"] : [])]
    : provider.profile === "entra" ? ["registration", "web", "secret", "groups", "assignment", "delegated", ...(provider.directory ? ["application"] : []), "frontchannel_only"] : []);
</script>

<section class="card form">
  <h2>{t("setup.title")}</h2>
  {#each values as [label, value] (label)}
    <div class="field"><span class="label">{label}</span>
      <div class="line-row"><input class="input mono" readonly {value} aria-label={label} /><button type="button" class="btn square" aria-label={t("common.copy")} title={t("common.copy")} onclick={() => copy(value, t("common.copied"))}><Copy class="icon" /></button></div>
    </div>
  {/each}
  {#if steps.length > 0}<ul class="small">{#each steps as s (s)}<li>{t(`setup.${provider.profile}.${s}`)}</li>{/each}</ul>{/if}
</section>

<style>ul { margin: 0; padding-left: 1.1rem; display: grid; gap: .25rem; }</style>
