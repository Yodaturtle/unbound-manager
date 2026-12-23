<script lang="ts">
  import Trash2 from "@lucide/svelte/icons/trash-2";
  import Dialog from "../components/Dialog.svelte";
  import Table, { type Column } from "../components/Table.svelte";
  import { api, bodyOf } from "../lib/api";
  import { date, t } from "../lib/i18n.svelte";
  import type { User } from "../lib/types";
  import { confirm, Form, toasts } from "../lib/ui.svelte";

  let { onclose }: { onclose: () => void } = $props();
  let rows = $state<User[] | null>(null);
  let selected = $state<string[]>([]);
  const form = new Form([]);
  const load = () => api.get<User[]>("/identity/orphans").then((r) => (rows = r), (e) => { rows = []; form.show(bodyOf(e)); });
  $effect(() => void load());
  let columns = $derived<Column<User>[]>([
    { id: "name", label: t("user.name"), value: (u) => u.displayName || u.username, name: true },
    { id: "email", label: t("user.email"), value: (u) => u.email, hide: "s" },
    { id: "reason", label: t("event.detail"), value: (u) => t(`identity.orphan.${u.orphanReason}`), width: "190px" },
    { id: "since", label: t("identity.orphan_since"), value: (u) => date(u.orphanedSince), sort: (u) => u.orphanedSince, width: "130px", hide: "s" },
    { id: "login", label: t("user.last_login"), value: (u) => date(u.lastLoginAt), sort: (u) => u.lastLoginAt, width: "130px", hide: "m" },
  ]);
  async function remove() {
    const list = rows!.filter((u) => selected.includes(String(u.id)));
    if (!(await confirm.ask({ title: t("user.delete_many", { number: list.length }), items: list.map((u) => u.username), action: t("common.delete"), danger: true }))) return;
    if (await form.run(() => api.post("/users/delete", { ids: list.map((u) => u.id) }))) { toasts.add(t("common.deleted")); await load(); }
  }
</script>

<Dialog title={t("identity.orphans")} size="l" actions={[{ id: "delete", label: t("common.delete"), icon: Trash2, danger: true, disabled: selected.length === 0 || form.busy, run: remove }]} {form} {onclose}>
  {#if rows}<div><Table id="orphans" {rows} {columns} key={(u) => String(u.id)} empty={t("identity.no_orphans")} bind:selected /></div>{:else}<p class="muted">{t("common.loading")}</p>{/if}
</Dialog>
