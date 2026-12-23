import { app } from "../lib/app.svelte";
import { t } from "../lib/i18n.svelte";
import { confirm } from "../lib/ui.svelte";

export async function deleteZones(names: string[]): Promise<boolean> {
  const zones = app.state.zones.filter((z) => names.includes(z.name));
  const records = zones.reduce((n, z) => n + z.records, 0);
  const aliases = zones.reduce((n, z) => n + z.aliases, 0);
  const ok = await confirm.ask({
    title: names.length === 1 ? t("zone.delete_title", { name: names[0] }) : t("zone.delete_many", { number: names.length }),
    text: records + aliases > 0 ? t("zone.delete_content", { records, aliases }) : undefined,
    items: names.length > 1 ? names : undefined,
    action: t("common.delete"),
    danger: true,
  });
  return ok && app.tryChange({ zones: { delete: names } }, t("common.deleted"));
}
