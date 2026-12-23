<script lang="ts">
  let { tone = "", label, title }: { tone?: "" | "ok" | "warn" | "bad"; label: string; title?: string } = $props();
</script>

<span class="badge {tone}" title={title ?? label}>{label}</span>
