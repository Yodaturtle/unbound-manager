<script lang="ts">
  import type { Snippet } from "svelte";
  let { tone = "warn", children }: { tone?: "ok" | "warn" | "bad" | "plain"; children: Snippet } = $props();
</script>

<div class="note {tone}" role={tone === "bad" ? "alert" : undefined}>{@render children()}</div>
