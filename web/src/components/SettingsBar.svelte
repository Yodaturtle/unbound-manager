<script lang="ts">
  import type { Action } from "../lib/ui.svelte";
  import { t } from "../lib/i18n.svelte";
  import ActionBar from "./ActionBar.svelte";
  import type { Snippet } from "svelte";
  // Save and reset stay visible at the top of each settings area.
  let { dirty, busy, onsave, onreset, more = [], children }: { dirty: boolean; busy: boolean; onsave: () => void; onreset: () => void; more?: Action[]; children?: Snippet } = $props();
</script>

<div class="tools">
  {@render children?.()}
  <ActionBar end actions={[...more, { id: "reset", keep: true, label: t("common.reset"), disabled: !dirty || busy, run: onreset }, { id: "save", label: t("common.save"), primary: true, disabled: !dirty || busy, run: onsave }]} />
</div>
