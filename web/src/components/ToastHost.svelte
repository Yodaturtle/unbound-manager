<script lang="ts">
  import { toasts } from "../lib/ui.svelte";

  // The top layer keeps messages visible above dialogs.
  function top(node: HTMLElement) {
    node.popover = "manual";
    if (node.matches(":popover-open")) node.hidePopover();
    if (toasts.list.length > 0) node.showPopover();
  }
</script>

<div class="toasts" role="status" aria-live="polite" {@attach top}>
  {#each toasts.list as toast (toast.id)}
    <button type="button" class={["toast", { bad: toast.bad }]} onclick={() => toasts.remove(toast.id)}>{toast.text}</button>
  {/each}
</div>
