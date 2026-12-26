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
