// Creates elements from plain text. Nothing here reads HTML.
export function textEl(tag, text, className = "") {
    const el = document.createElement(tag);
    el.textContent = text;
    el.className = className;
    return el;
}
/** A link that saves signed rules as a file, without sending them. */
export function saveRulesLink(signed) {
    const link = textEl("a", "Save the Signed Rules", "btn btn-primary");
    link.href = `data:application/json,${encodeURIComponent(JSON.stringify(signed))}`;
    link.download = "vigil-rules.signed.json";
    return link;
}
export function button(label, action, isPrimary = false) {
    const el = textEl("button", label, isPrimary ? "btn btn-primary" : "btn");
    el.type = "button";
    el.addEventListener("click", () => {
        if (el.getAttribute("aria-busy") === "true")
            return;
        el.setAttribute("aria-busy", "true");
        void Promise.resolve(action()).finally(() => el.removeAttribute("aria-busy"));
    });
    return el;
}
