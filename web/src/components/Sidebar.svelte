<script lang="ts">
  import AtSign from "@lucide/svelte/icons/at-sign";
  import Ban from "@lucide/svelte/icons/ban";
  import Bookmark from "@lucide/svelte/icons/bookmark";
  import FolderTree from "@lucide/svelte/icons/folder-tree";
  import Gauge from "@lucide/svelte/icons/gauge";
  import LayoutDashboard from "@lucide/svelte/icons/layout-dashboard";
  import Link2 from "@lucide/svelte/icons/link-2";
  import ListIcon from "@lucide/svelte/icons/list";
  import LogOut from "@lucide/svelte/icons/log-out";
  import Monitor from "@lucide/svelte/icons/monitor";
  import Moon from "@lucide/svelte/icons/moon";
  import ScrollText from "@lucide/svelte/icons/scroll-text";
  import ServerIcon from "@lucide/svelte/icons/server";
  import Settings from "@lucide/svelte/icons/settings";
  import ShieldCheck from "@lucide/svelte/icons/shield-check";
  import Sun from "@lucide/svelte/icons/sun";
  import AccountDialog from "../dialogs/AccountDialog.svelte";
  import { app } from "../lib/app.svelte";
  import { t } from "../lib/i18n.svelte";
  import { router } from "../lib/router.svelte";
  import { theme } from "../lib/ui.svelte";
  import { navigation } from "./Page.svelte";

  let account = $state(false);
  let s = $derived(app.state);
  let admin = $derived(app.can("admin"));
  let groups = $derived([
    { label: "", items: [{ href: "/", label: t("nav.overview"), icon: LayoutDashboard, count: undefined as number | undefined }] },
    { label: t("nav.dns"), items: [
      { href: "/zones", label: t("terms.zones"), icon: FolderTree, count: s.zones.length },
      { href: "/records", label: t("nav.records"), icon: ListIcon, count: s.records.length },
      { href: "/aliases", label: t("terms.aliases"), icon: Link2, count: s.aliases.length },
      { href: "/addresses", label: t("terms.addresses"), icon: AtSign, count: undefined },
      { href: "/templates", label: t("terms.templates"), icon: Bookmark, count: s.templates.length },
    ] },
    { label: t("nav.service"), items: [
      ...(admin ? [
        { href: "/resolver", label: t("nav.resolver"), icon: ServerIcon, count: undefined },
        { href: "/access", label: t("nav.access"), icon: ShieldCheck, count: undefined },
        { href: "/blocklists", label: t("nav.blocklists"), icon: Ban, count: undefined },
      ] : []),
      { href: "/diagnostics", label: t("nav.diagnostics"), icon: Gauge, count: undefined },
    ] },
    ...(admin ? [{ label: t("nav.system"), items: [
      { href: "/logs", label: t("nav.logs"), icon: ScrollText, count: undefined },
      { href: "/settings", label: t("nav.settings"), icon: Settings, count: undefined },
    ] }] : []),
  ]);
  const active = (href: string) => (href === "/" ? router.path === "/" : router.path === href || router.path.startsWith(`${href}/`));
  const next = { system: "light", light: "dark", dark: "system" } as const;
  let ThemeIcon = $derived({ system: Monitor, light: Sun, dark: Moon }[theme.mode]);
  let user = $derived(app.session!.user!);
  $effect(() => { void router.path; navigation.open = false; });
</script>

<aside class={["side", { open: navigation.open }]}>
  <a class="brand" href="/"><img src="/logo.svg" alt="" /><div><strong class="ellipsis" title={app.session?.instance}>{app.session?.instance}</strong>{#if s.backend}<span class="ellipsis">{t(`backend.${s.backend}`)}</span>{/if}</div></a>
  <nav class="nav" aria-label={t("nav.main")}>
    {#each groups as g (g.label)}
      {#if g.label}<h2>{g.label}</h2>{/if}
      {#each g.items as i (i.href)}
        <a class={{ active: active(i.href) }} href={i.href} aria-current={active(i.href) ? "page" : undefined}><i.icon class="icon" /><span class="ellipsis">{i.label}</span>{#if i.count !== undefined}<span class="count">{i.count}</span>{/if}</a>
      {/each}
    {/each}
  </nav>
  <div class="side-foot">
    <div class="line">
      <button type="button" class="account" onclick={() => (account = true)}><span><b class="ellipsis">{user.displayName || user.username}</b><small>{t(`role.${user.role}`)}</small></span></button>
      <button type="button" class="btn quiet square" aria-label={t(`theme.${theme.mode}`)} title={`${t("theme.title")}: ${t(`theme.${theme.mode}`)}`} onclick={() => theme.set(next[theme.mode])}><ThemeIcon class="icon" /></button>
      <button type="button" class="btn quiet square" aria-label={t("login.sign_out")} title={t("login.sign_out")} onclick={() => app.logout()}><LogOut class="icon" /></button>
    </div>
    <div class="version">{app.session?.product} {app.session?.version}</div>
  </div>
</aside>
<button type="button" class={["veil", { open: navigation.open }]} aria-label={t("common.close")} onclick={() => (navigation.open = false)}></button>
{#if account}<AccountDialog onclose={() => (account = false)} />{/if}
