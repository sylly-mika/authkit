export function coverPage(keep: HTMLElement): () => void {
  const marked = new Set<Element>();
  const mark = () => {
    for (const element of Array.from(document.body.children)) {
      if (element === keep || element.hasAttribute("inert")) {
        continue;
      }
      element.setAttribute("inert", "");
      marked.add(element);
    }
  };
  const observer = new MutationObserver(mark);
  const types = ["keydown", "keyup", "keypress"];
  const keys = (event: KeyboardEvent) => {
    event.stopImmediatePropagation();
    if (event.key === "Escape") {
      event.preventDefault();
    }
  };

  mark();
  observer.observe(document.body, { childList: true });
  for (const type of types) {
    window.addEventListener(type, keys as EventListener, true);
  }

  return () => {
    observer.disconnect();
    for (const type of types) {
      window.removeEventListener(type, keys as EventListener, true);
    }
    for (const element of marked) {
      element.removeAttribute("inert");
    }
    marked.clear();
  };
}

export function reloadPage(reload: () => void = () => window.location.reload()): void {
  window.addEventListener("beforeunload", (event) => event.stopImmediatePropagation(), true);
  reload();
}
