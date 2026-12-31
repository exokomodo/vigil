// Creates elements from plain text. Nothing here reads HTML.
export function textEl(tag, text, className = "") {
    const el = document.createElement(tag);
    el.textContent = text;
    el.className = className;
    return el;
}
/** Marks the field that a line is about, for screen readers, and takes the mark off again. The line stands in the page for good. */
export function markField(field, line, isWrong) {
    if (isWrong) {
        field.setAttribute("aria-invalid", "true");
        field.setAttribute("aria-describedby", line.id);
    }
    else {
        field.removeAttribute("aria-invalid");
        field.removeAttribute("aria-describedby");
    }
}
/** Says in the form's own line why it was refused, and goes to the field at fault, if one is. "" takes that back. */
export function problemLine(line) {
    let marked;
    return (message, field) => {
        if (marked)
            markField(marked, line, false);
        marked = field;
        line.textContent = message;
        if (!field)
            return;
        markField(field, line, true);
        field.focus();
    };
}
/** A link that saves something signed as a file, without sending it. */
export function saveLink(label, fileName, signed) {
    const link = textEl("a", label, "btn btn-primary");
    link.href = `data:application/json,${encodeURIComponent(JSON.stringify(signed))}`;
    link.download = fileName;
    return link;
}
/** A link that saves signed rules. */
export function saveRulesLink(signed) {
    return saveLink("Save the Signed Rules", "vigil-rules.signed.json", signed);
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
