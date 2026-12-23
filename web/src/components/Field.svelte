<script lang="ts">
  import type { Snippet } from "svelte";
  let { label, error = "", all = false, children }: { label: string; error?: string; all?: boolean; children: Snippet<[string]> } = $props();
  const id = $props.id();
</script>

<div class={["field", { bad: !!error, "col-all": all }]}>
  <label for={id}>{label}</label>
  {@render children(id)}
  {#if error}<span class="field-error" role="alert">{error}</span>{/if}
</div>
