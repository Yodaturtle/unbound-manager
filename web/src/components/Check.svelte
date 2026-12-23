<script lang="ts">
  let { label, checked = $bindable(), disabled = false, onchange }: { label: string; checked: boolean; disabled?: boolean; onchange?: (v: boolean) => void } = $props();
</script>

<label class="check"><input type="checkbox" bind:checked {disabled} onchange={() => onchange?.(checked)} />{label}</label>
