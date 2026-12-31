// Screen readers read out a live region when its text changes: news when they next pause, and errors at once.
// Each kind has a region of its own, because changing the role of one is not announced reliably.
export function showStatus(banner, message, isError) {
    clearProblem.get(banner)?.();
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
/** Takes the problem that `showProblem` shows off the page. There is one at a time for each banner. */
const clearProblem = new WeakMap();
/**
 * Shows why a form was refused where the reader is: below the field to correct, which gets the focus, or above the button if
 * no field is at fault. It goes away when the reader corrects it, and with the next message. Returns the line, or `null` if the
 * form is not on the screen and the banner says it.
 */
export function showProblem(banner, form, message, field = null) {
    if (form.offsetParent === null) {
        // The form went away with the failure, such as when a session has ended.
        showStatus(banner, message, true);
        banner.scrollIntoView({ block: "nearest" });
        return null;
    }
    showStatus(banner, "", true);
    // The words are on the page once, and the banner may be far above what is on the screen.
    banner.className = "visually-hidden";
    const problem = document.createElement("p");
    // A row of a table has a form without an ID.
    problem.id = `${form.id || "form"}-problem`;
    problem.className = "form-problem";
    problem.textContent = message;
    const alert = region(banner, "alert");
    // A field can have a text that explains it. It keeps that.
    const help = field?.getAttribute("aria-describedby") ?? null;
    const clear = () => {
        if (clearProblem.get(banner) !== clear)
            return;
        clearProblem.delete(banner);
        problem.remove();
        alert.textContent = "";
        field?.removeAttribute("aria-invalid");
        if (help === null)
            field?.removeAttribute("aria-describedby");
        else
            field?.setAttribute("aria-describedby", help);
    };
    clearProblem.set(banner, clear);
    // A screen reader reads a field out with its description when the focus moves there, so the live region would say it twice.
    if (!field || document.activeElement === field)
        alert.textContent = message;
    if (field) {
        (field.closest("label") ?? field).after(problem);
        field.setAttribute("aria-invalid", "true");
        field.setAttribute("aria-describedby", help === null ? problem.id : `${problem.id} ${help}`);
        field.focus();
    }
    else {
        const submit = form.querySelector('[type="submit"]');
        (submit?.closest(".actions") ?? submit)?.before(problem);
    }
    problem.scrollIntoView({ block: "nearest" });
    (field ?? form).addEventListener("input", clear, { once: true });
    for (const type of ["submit", "reset"])
        form.addEventListener(type, clear, { once: true });
    return problem;
}
