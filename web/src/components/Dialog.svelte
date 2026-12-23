<script lang="ts">
  import type { Snippet } from "svelte";
  import X from "@lucide/svelte/icons/x";
  import { t } from "../lib/i18n.svelte";
  import { confirm, type Action, type Form } from "../lib/ui.svelte";
  import ActionBar from "./ActionBar.svelte";
  import Note from "./Note.svelte";

  interface Props {
    title: string;
    size?: "xs" | "s" | "m" | "l" | "xl";
    /** Shown on the right of the title; the submit button comes last. */
    actions?: Action[];
    submit?: string;
    danger?: boolean;
    dirty?: boolean;
    disabled?: boolean;
    form?: Form;
    onsubmit?: () => void;
    onclose: () => void;
    children: Snippet;
  }
  let { title, size = "s", actions = [], submit, danger = false, dirty = false, disabled = false, form, onsubmit, onclose, children }: Props = $props();

  let element: HTMLDialogElement;
  const headingId = $props.id();

  $effect(() => {
    element.showModal();
    // The first input is the natural starting point; the close button is not.
    const first = element.querySelector<HTMLElement>("[data-autofocus]") ?? element.querySelector<HTMLElement>(".dialog-body :is(input, textarea, button):not(:disabled)");
    first?.focus();
    return () => element.close();
  });

  async function leave() {
    if (form?.busy) return;
    if (dirty && !(await confirm.ask({ title: t("dialog.discard_title"), text: t("dialog.discard_text"), action: t("dialog.discard"), danger: true }))) return;
    onclose();
  }

  let all = $derived<Action[]>([
    ...actions,
    ...(submit ? [{ id: "submit", label: submit, run: () => element.querySelector("form")!.requestSubmit(), primary: !danger, danger, disabled: disabled || form?.busy }] : []),
  ]);
</script>

<!-- svelte-ignore a11y_no_noninteractive_element_interactions, a11y_click_events_have_key_events -->
<dialog
  bind:this={element}
  class={size}
  aria-labelledby={headingId}
  oncancel={(e) => { if (e.target === element) { e.preventDefault(); void leave(); } }}
  onmousedown={(e) => { if (e.target === element && !dirty) void leave(); }}
>
  <div class="dialog-head">
    <h2 id={headingId} class="ellipsis" {title}>{title}</h2>
    {#if all.length > 0}<ActionBar actions={all} end />{/if}
    <button type="button" class="btn quiet square" aria-label={t("common.close")} title={t("common.close")} onclick={leave}><X class="icon" /></button>
  </div>
  <form class="dialog-body" novalidate onsubmit={(e) => { e.preventDefault(); if (!disabled && !form?.busy) onsubmit?.(); }}>
    <div class="form">
      {#if form?.general}<Note tone="bad">{form.general}</Note>{/if}
      {@render children()}
    </div>
    {#if submit}<button type="submit" class="sr" tabindex="-1" aria-hidden="true">{submit}</button>{/if}
  </form>
</dialog>

<style>
</style>
