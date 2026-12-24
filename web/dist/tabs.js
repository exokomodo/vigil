// Keys of the ARIA authoring practices for a horizontal list of tabs.
export function tabForKey(key, current, count) {
    if (key === "ArrowRight")
        return (current + 1) % count;
    if (key === "ArrowLeft")
        return (current + count - 1) % count;
    if (key === "Home")
        return 0;
    if (key === "End")
        return count - 1;
    return null;
}
