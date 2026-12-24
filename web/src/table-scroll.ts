export interface ScrollState {
  scrolls: boolean;
  moreBefore: boolean;
  moreAfter: boolean;
}

export function scrollState(
  scrollLeft: number,
  clientWidth: number,
  scrollWidth: number
): ScrollState {
  const hidden = scrollWidth - clientWidth;
  const scrolls = hidden > 1;
  const passed = Math.abs(scrollLeft);
  return {
    scrolls,
    moreBefore: scrolls && passed > 1,
    moreAfter: scrolls && hidden - passed > 1,
  };
}

function setupTable(region: HTMLElement): void {
  const box = region.parentElement;
  const hint = box?.querySelector<HTMLElement>(".table-hint");
  if (!box || !hint) throw new Error("A table that scrolls needs a hint beside it");
  const update = (): void => {
    const state = scrollState(region.scrollLeft, region.clientWidth, region.scrollWidth);
    hint.hidden = !state.scrolls;
    if (state.scrolls) {
      region.tabIndex = 0;
    } else {
      region.removeAttribute("tabindex");
    }
    box.classList.toggle("more-before", state.moreBefore);
    box.classList.toggle("more-after", state.moreAfter);
  };
  const observer = new ResizeObserver(update);
  observer.observe(region);
  for (const child of Array.from(region.children)) observer.observe(child);
  region.addEventListener("scroll", update, { passive: true });
  update();
}

export function setupTableScroll(): void {
  document.querySelectorAll<HTMLElement>(".table-scroll").forEach(setupTable);
}
