interface Options {
  anchor: HTMLElement;
  onclose: () => void;
  /** Uses at least the width of the anchor. */
  match?: boolean;
  align?: "start" | "end";
}

/**
 * Shows an element in the top layer next to its anchor, so that neither
 * scrolling areas nor dialogs cut it off.
 */
export const float = (o: Options) => (node: HTMLElement) => {
  node.popover = "manual";
  if (!node.matches(":popover-open")) node.showPopover();

  function place() {
    const a = o.anchor.getBoundingClientRect();
    const gap = 4;
    const edge = 8;
    const s = node.style;
    s.setProperty("max-width", `${innerWidth - 2 * edge}px`);
    s.setProperty("min-width", o.match ? `${Math.min(a.width, innerWidth - 2 * edge)}px` : "0");
    s.setProperty("max-height", "320px");
    const below = innerHeight - a.bottom - gap - edge;
    const above = a.top - gap - edge;
    const height = Math.min(node.scrollHeight + 2, 320);
    const up = below < height && above > below;
    s.setProperty("max-height", `${Math.min(320, Math.max(up ? above : below, 90))}px`);
    const box = node.getBoundingClientRect();
    const left = o.align === "end" ? a.right - box.width : a.left;
    s.setProperty("left", `${Math.max(edge, Math.min(left, innerWidth - box.width - edge))}px`);
    s.setProperty("top", `${up ? a.top - gap - box.height : a.bottom + gap}px`);
  }
  function outside(e: Event) {
    const target = e.target as Node;
    if (!node.contains(target) && !o.anchor.contains(target)) o.onclose();
  }
  place();
  const watch = new ResizeObserver(place);
  watch.observe(node);
  watch.observe(o.anchor);
  addEventListener("scroll", place, true);
  addEventListener("resize", place);
  document.addEventListener("pointerdown", outside, true);
  return () => {
    watch.disconnect();
    removeEventListener("scroll", place, true);
    removeEventListener("resize", place);
    document.removeEventListener("pointerdown", outside, true);
  };
};
