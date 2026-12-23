<script lang="ts">
  import Plus from "@lucide/svelte/icons/plus";
  import Trash2 from "@lucide/svelte/icons/trash-2";
  import Badge from "../components/Badge.svelte";
  import Table, { type Column } from "../components/Table.svelte";
  import UserDialog from "../dialogs/UserDialog.svelte";
  import { api } from "../lib/api";
  import { app } from "../lib/app.svelte";
  import { dateTime, t } from "../lib/i18n.svelte";
  import type { User } from "../lib/types";
  import { confirm, toasts, type Action } from "../lib/ui.svelte";

  let users = $state<User[] | null>(null);
  let selected = $state<string[]>([]);
  let editing = $state<User | null>(null);
  let creating = $state(false);
  const load = () => api.get<User[]>("/users").then((u) => (users = u), (e) => toasts.error(e));
  $effect(() => void load());
  let columns = $derived<Column<User>[]>([
    { id: "username", label: t("user.username"), value: (u) => u.username, name: true, width: "22%" },
    { id: "name", label: t("user.name"), value: (u) => u.displayName, hide: "s" },
    { id: "email", label: t("user.email"), value: (u) => u.email, hide: "m" },
    { id: "role", label: t("user.role"), value: (u) => (u.role ? t(`role.${u.role}`) : ""), width: "160px" },
    { id: "source", label: t("user.source"), value: (u) => (u.external ? (app.session?.provider?.name ?? t("user.external")) : t("user.local")), width: "150px", hide: "m" },
    { id: "login", label: t("user.last_login"), value: (u) => dateTime(u.lastLoginAt), sort: (u) => u.lastLoginAt, descending: true, width: "190px", hide: "m" },
    { id: "state", label: t("common.state"), value: (u) => (u.disabled ? t("user.blocked") : u.orphanedSince ? t("user.no_access") : u.emergency ? t("user.emergency") : t("common.active")), width: "170px", hide: "s" },
  ]);
  async function remove() {
    const list = users!.filter((u) => selected.includes(String(u.id)));
    if (!(await confirm.ask({ title: t("user.delete_many", { number: list.length }), items: list.map((u) => u.username), action: t("common.delete"), danger: true }))) return;
    try { await api.post("/users/delete", { ids: list.map((u) => u.id) }); toasts.add(t("common.deleted")); } catch (e) { toasts.error(e); }
    await load();
  }
  let actions = $derived<Action[]>([
    { id: "delete", label: t("common.delete"), icon: Trash2, danger: true, disabled: selected.length === 0, run: remove },
    { id: "create", label: t("user.create"), icon: Plus, primary: true, run: () => (creating = true) },
  ]);
</script>

{#snippet cell(u: User, c: Column<User>)}
  {#if c.id === "state"}<Badge tone={u.disabled || u.orphanedSince ? "warn" : "ok"} label={String(c.value(u))} />{:else}<span title={String(c.value(u))}>{c.value(u)}</span>{/if}
{/snippet}

{#if users}<Table id="users" rows={users} {columns} {cell} key={(u) => String(u.id)} empty="" {actions} bind:selected pickable={(u) => u.id !== app.session?.user?.id} off={(u) => u.disabled || !!u.orphanedSince} onrow={(u) => (editing = u)} />{/if}
{#if editing}<UserDialog user={editing} onclose={() => { editing = null; void load(); }} />{/if}
{#if creating}<UserDialog onclose={() => { creating = false; void load(); }} />{/if}
