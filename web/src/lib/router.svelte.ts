class Router {
  path = $state(location.pathname);
  query = $state(new URLSearchParams(location.search));

  constructor() {
    addEventListener("popstate", () => this.read());
    // Links inside the application change the view without loading the page.
    document.addEventListener("click", (event) => {
      const link = (event.target as Element | null)?.closest?.("a[href]");
      if (!link || event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
      const href = link.getAttribute("href")!;
      if (!href.startsWith("/") || link.hasAttribute("download") || link.getAttribute("target") || /^\/(api|auth)\//.test(href)) return;
      event.preventDefault();
      this.go(href);
    });
  }

  private read() {
    this.path = location.pathname;
    this.query = new URLSearchParams(location.search);
  }

  /** The path split into its decoded parts. */
  get parts(): string[] {
    return this.path.split("/").filter(Boolean).map(decodeURIComponent);
  }

  go(href: string, replace = false) {
    if (href === location.pathname + location.search) return;
    history[replace ? "replaceState" : "pushState"](null, "", href);
    this.read();
    if (!replace) scrollTo(0, 0);
  }
}

export const router = new Router();
