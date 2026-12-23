<script lang="ts">
  import Download from "@lucide/svelte/icons/download";
  import RefreshCw from "@lucide/svelte/icons/refresh-cw";
  import Badge from "../components/Badge.svelte";
  import Note from "../components/Note.svelte";
  import Page from "../components/Page.svelte";
  import Select from "../components/Select.svelte";
  import Table, { type Column } from "../components/Table.svelte";
  import Tabs from "../components/Tabs.svelte";
  import EventDialog from "../dialogs/EventDialog.svelte";
  import { api, bodyOf } from "../lib/api";
  import { app } from "../lib/app.svelte";
  import { csvCell } from "../lib/dns";
  import { dateTime, errorText, has, t } from "../lib/i18n.svelte";
  import { router } from "../lib/router.svelte";
  import { download } from "../lib/ui.svelte";
  import { objectName, type AuditEvent } from "../lib/events";

  let { tab }: { tab: string } = $props();
  interface Line { id: string; time: string; level: string; message: string }

  let current = $derived(tab || "changes");
  let events = $state.raw<AuditEvent[]>([]);
  let lines = $state.raw<Line[]>([]);
  let total = $state(0);
  let days = $state(7);
  let error = $state("");
  let loaded = $state(false);
  let open = $state<AuditEvent | null>(null);
  let round = $state(0);

  $effect(() => {
    void round;
    const which = current;
    const span = days;
    loaded = false;
    const load = async () => {
      if (which === "service") {
        const l = await api.get<{ time: string; level: string; message: string }[]>(`/service/logs?hours=${span * 24}`);
        return () => { lines = l.map((x, i) => ({ ...x, id: String(i) })); };
      }
      if (which === "application") {
        const l = await api.get<{ time: string; level: string; message: string; attrs?: Record<string, string> }[]>("/logs");
        return () => { lines = l.map((x, i) => ({ id: String(i), time: x.time, level: x.level.toLowerCase(), message: [x.message, ...Object.entries(x.attrs ?? {}).map(([k, v]) => `${k}=${v}`)].join("  ") })); };
      }
      const r = await api.get<{ events: AuditEvent[]; total: number }>(`/events?area=${which === "logins" ? "login" : "-login"}&days=${span}&limit=5000`);
      return () => { events = r.events; total = r.total; };
    };
    load().then((apply) => { if (which === current && span === days) { apply(); error = ""; loaded = true; } }, (e) => { if (which === current) { error = errorText(bodyOf(e)); loaded = true; } });
  });

  const reason = (e: AuditEvent) => String(e.detail.reason ?? e.detail.method ?? "");
  const actionText = (e: AuditEvent) => (has(`event.${e.action}`) ? t(`event.${e.action}`) : e.action);
  let changeColumns = $derived<Column<AuditEvent>[]>([
    { id: "time", label: t("common.time"), value: (e) => dateTime(e.at), sort: (e) => e.id, descending: true, width: "190px" },
    { id: "user", label: t("terms.user"), value: (e) => (e.username === "system" ? t("event.system") : e.username), width: "150px" },
    { id: "action", label: t("queue.action"), value: actionText, width: "24%" },
    { id: "object", label: t("queue.object"), value: (e) => objectName(e), name: true, hide: "s" },
    { id: "ip", label: t("terms.address"), value: (e) => e.clientIp, mono: true, width: "150px", hide: "m" },
  ]);
  let loginColumns = $derived<Column<AuditEvent>[]>([
    { id: "time", label: t("common.time"), value: (e) => dateTime(e.at), sort: (e) => e.id, descending: true, width: "190px" },
    { id: "user", label: t("terms.user"), value: (e) => e.username, name: true },
    { id: "result", label: t("query.result"), value: (e) => t(e.success ? "event.login.success" : "event.login.failed"), width: "150px" },
    { id: "reason", label: t("event.detail"), value: (e) => (has(`event.reason.${reason(e)}`) ? t(`event.reason.${reason(e)}`) : reason(e)), hide: "s" },
    { id: "ip", label: t("terms.address"), value: (e) => e.clientIp, mono: true, width: "190px", hide: "s" },
  ]);
  let lineColumns = $derived<Column<Line>[]>([
    { id: "time", label: t("common.time"), value: (l) => dateTime(l.time), sort: (l) => -Number(l.id), descending: true, width: "190px" },
    { id: "level", label: t("event.level"), value: (l) => l.level, width: "110px" },
    { id: "message", label: t("event.message"), value: (l) => l.message, mono: true, wrap: true },
  ]);
  function save() {
    const list = current === "changes" || current === "logins"
      ? events.map((e) => [e.at, e.username, e.action, objectName(e), e.clientIp, JSON.stringify(e.detail)])
      : lines.map((l) => [l.time, l.level, l.message]);
    download(`${current}-${new Date().toISOString().slice(0, 10)}.csv`, `${list.map((r) => r.map(csvCell).join(";")).join("\r\n")}\r\n`);
  }
  let actions = $derived([{ id: "export", label: t("common.export"), icon: Download, run: save }, { id: "refresh", label: t("common.refresh"), icon: RefreshCw, run: () => { round++; } }]);
</script>

{#snippet filters()}
  {#if current !== "application"}<div class="filter"><Select label={t("common.period")} bind:value={days} options={[1, 7, 30, 90, 365].map((d) => ({ value: d, label: t(d === 1 ? "period.day" : "period.days", { days: d }) }))} /></div>{/if}
{/snippet}
{#snippet loginCell(e: AuditEvent, c: Column<AuditEvent>)}
  {#if c.id === "result"}<Badge tone={e.success ? "ok" : "bad"} label={String(c.value(e))} />{:else}<span title={String(c.value(e))}>{c.value(e)}</span>{/if}
{/snippet}
{#snippet lineCell(l: Line, c: Column<Line>)}
  {#if c.id === "level"}{#if l.level}<Badge tone={/err|crit|fatal/i.test(l.level) ? "bad" : /warn/i.test(l.level) ? "warn" : ""} label={l.level} />{/if}{:else}<span title={String(c.value(l))}>{c.value(l)}</span>{/if}
{/snippet}

<Page title={t("nav.logs")}>
  <div>
    <Tabs label={t("nav.logs")} active={current} onselect={(id) => router.go(id === "changes" ? "/logs" : `/logs/${id}`, true)} tabs={[
      { id: "changes", label: t("log.changes") }, { id: "logins", label: t("log.logins") }, ...(app.state.backend ? [{ id: "service", label: t("log.service") }] : []), { id: "application", label: t("log.application") }]} />
    {#if error}<Note tone="bad">{error}</Note>
    {:else if loaded}
      {#if current === "changes"}
        {#if total > events.length}<Note tone="plain">{t("table.limited", { shown: events.length, total })}</Note>{/if}
        <Table id="events" rows={events} columns={changeColumns} key={(e) => String(e.id)} empty={t("log.empty")} {filters} {actions} onrow={(e) => (open = e)} searchText={(e) => JSON.stringify(e.detail)} />
      {:else if current === "logins"}<Table id="logins" rows={events} columns={loginColumns} cell={loginCell} key={(e) => String(e.id)} empty={t("log.empty")} {filters} {actions} />
      {:else}<Table id="lines" rows={lines} columns={lineColumns} cell={lineCell} key={(l) => l.id} empty={t("log.empty")} {filters} {actions} />{/if}
    {/if}
  </div>
</Page>
{#if open}<EventDialog event={open} label={actionText(open)} onclose={() => (open = null)} />{/if}

<style>.filter { width: 160px; flex: none; }</style>
