export function scrollState(scrollLeft, clientWidth, scrollWidth) {
    const hidden = scrollWidth - clientWidth;
    const scrolls = hidden > 1;
    const passed = Math.abs(scrollLeft);
    return {
        scrolls,
        moreBefore: scrolls && passed > 1,
        moreAfter: scrolls && hidden - passed > 1,
    };
}
function setupTable(region) {
    const box = region.parentElement;
    const hint = box?.querySelector(".table-hint");
    if (!box || !hint)
        throw new Error("A table that scrolls needs a hint beside it");
    const update = () => {
        const state = scrollState(region.scrollLeft, region.clientWidth, region.scrollWidth);
        hint.hidden = !state.scrolls;
        if (state.scrolls) {
            region.tabIndex = 0;
        }
        else {
            region.removeAttribute("tabindex");
        }
        box.classList.toggle("more-before", state.moreBefore);
        box.classList.toggle("more-after", state.moreAfter);
    };
    const observer = new ResizeObserver(update);
    observer.observe(region);
    for (const child of Array.from(region.children))
        observer.observe(child);
    region.addEventListener("scroll", update, { passive: true });
    update();
}
export function setupTableScroll() {
    document.querySelectorAll(".table-scroll").forEach(setupTable);
}
