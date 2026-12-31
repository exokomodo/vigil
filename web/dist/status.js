// Screen readers read out a live region when its text changes: news when they next pause, and errors at once.
// Each kind has a region of its own, because changing the role of one is not announced reliably.
export function showStatus(banner, message, isError) {
    banner.className = `banner ${isError ? "banner-error" : "banner-ok"}`;
    region(banner, "status").textContent = isError ? "" : message;
    region(banner, "alert").textContent = isError ? message : "";
}
function region(banner, role) {
    const el = banner.querySelector(`[role="${role}"]`);
    if (!el) {
        throw new Error(`Missing the ${role} region of #${banner.id}`);
    }
    return el;
}
// A result stays at the top of the window while the reader scrolls, but only while it leaves most of the window free.
// On a phone on its side, or at a high zoom, a long one would hide the form that it is about.
const LARGEST_SHARE = 0.3;
export function staysInView(bannerHeight, windowHeight) {
    return bannerHeight > 0 && bannerHeight <= windowHeight * LARGEST_SHARE;
}
// Returns what to call after `showStatus`. `isResult` is false for news that nobody has to see again further down.
export function keepResultsInView(banners) {
    const results = new Set();
    const update = () => {
        let covered = 0;
        for (const banner of banners) {
            const height = banner.getBoundingClientRect().height;
            const stays = results.has(banner) && staysInView(height, window.innerHeight);
            banner.classList.toggle("banner-stays", stays);
            if (stays)
                covered = height;
        }
        // `scroll-padding-top` uses it, so that the browser never scrolls a focused field under the banner.
        document.documentElement.style.setProperty("--banner-height", `${covered}px`);
    };
    const observer = new ResizeObserver(update);
    for (const banner of banners)
        observer.observe(banner);
    window.addEventListener("resize", update);
    return (banner, isResult) => {
        if (isResult)
            results.add(banner);
        else
            results.delete(banner);
        update();
        if (!isResult)
            return;
        if (!banner.classList.contains("banner-stays")) {
            // Too tall to stay, so go to it. In the view that is not open, this does nothing.
            banner.scrollIntoView({ block: "nearest" });
            return;
        }
        const focused = document.activeElement;
        if (!focused || focused.contains(banner))
            return;
        const { top, bottom } = focused.getBoundingClientRect();
        const isUnder = top < banner.getBoundingClientRect().bottom && bottom > 0;
        if (isUnder && !banner.contains(focused) && banner.getBoundingClientRect().top <= 0)
            focused.scrollIntoView({ block: "nearest" });
    };
}
