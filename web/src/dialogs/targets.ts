import type { SuggestionGroup } from "../components/Suggest.svelte";
import { app } from "../lib/app.svelte";
import { templateNames } from "../lib/dns";
import { t } from "../lib/i18n.svelte";

/** Names with addresses, found by name, address, description and template. */
export function targetGroups(): SuggestionGroup[] {
  const items = app.names.flatMap((n) => {
    const ips = n.records.filter((r) => r.type === "A" || r.type === "AAAA").map((r) => r.value);
    if (ips.length === 0) return [];
    const search = [...ips.map((ip) => templateNames(app.state.templates, ip)), ...n.records.map((r) => r.description)].join(" ");
    return [{ key: n.name, label: n.name, detail: ips.join(", "), value: n.name, search }];
  });
  return [{ label: t("terms.records"), items }];
}
