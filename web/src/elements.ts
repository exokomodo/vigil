// Creates elements from plain text. Nothing here reads HTML.

export function textEl<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  text: string,
  className = ""
): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  el.textContent = text;
  el.className = className;
  return el;
}

/** Marks the field that a line is about, for screen readers, and takes the mark off again. The line stands in the page for good. */
export function markField(field: HTMLElement, line: HTMLElement, isWrong: boolean): void {
  if (isWrong) {
    field.setAttribute("aria-invalid", "true");
    field.setAttribute("aria-describedby", line.id);
  } else {
    field.removeAttribute("aria-invalid");
    field.removeAttribute("aria-describedby");
  }
}

/** Says in the form's own line why it was refused, and goes to the field at fault, if one is. "" takes that back. */
export function problemLine(line: HTMLElement): (message: string, field?: HTMLElement) => void {
  let marked: HTMLElement | undefined;
  return (message, field) => {
    if (marked) markField(marked, line, false);
    marked = field;
    line.textContent = message;
    if (!field) return;
    markField(field, line, true);
    field.focus();
  };
}

/** A link that saves something signed as a file, without sending it. */
export function saveLink(label: string, fileName: string, signed: object): HTMLAnchorElement {
  const link = textEl("a", label, "btn btn-primary");
  link.href = `data:application/json,${encodeURIComponent(JSON.stringify(signed))}`;
  link.download = fileName;
  return link;
}

/** A link that saves signed rules. */
export function saveRulesLink(signed: object): HTMLAnchorElement {
  return saveLink("Save the Signed Rules", "vigil-rules.signed.json", signed);
}

export function button(
  label: string,
  action: () => void | Promise<void>,
  isPrimary = false
): HTMLButtonElement {
  const el = textEl("button", label, isPrimary ? "btn btn-primary" : "btn");
  el.type = "button";
  el.addEventListener("click", () => {
    if (el.getAttribute("aria-busy") === "true") return;
    el.setAttribute("aria-busy", "true");
    void Promise.resolve(action()).finally(() => el.removeAttribute("aria-busy"));
  });
  return el;
}
