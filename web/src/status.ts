// Screen readers read out a live region when its text changes: news when they next pause, and errors at once.
// Each kind has a region of its own, because changing the role of one is not announced reliably.

export function showStatus(banner: HTMLElement, message: string, isError: boolean): void {
  clearProblem?.();
  banner.className = `banner ${isError ? "banner-error" : "banner-ok"}`;
  region(banner, "status").textContent = isError ? "" : message;
  region(banner, "alert").textContent = isError ? message : "";
}

function region(banner: HTMLElement, role: "status" | "alert"): Element {
  const el = banner.querySelector(`[role="${role}"]`);
  if (!el) {
    throw new Error(`Missing the ${role} region of #${banner.id}`);
  }
  return el;
}

/** Takes the problem that `showProblem` shows off the page. There is one at a time. */
let clearProblem: (() => void) | null = null;

/**
 * Shows why a form was refused where the reader is: below the field to correct, which gets the focus, or above the button if
 * no field is at fault. It goes away when the reader corrects it, and with the next message.
 */
export function showProblem(
  banner: HTMLElement,
  form: HTMLFormElement,
  message: string,
  field: HTMLElement | null = null
): void {
  if (form.offsetParent === null) {
    // The form went away with the failure, such as when a session has ended.
    showStatus(banner, message, true);
    banner.scrollIntoView({ block: "nearest" });
    return;
  }
  showStatus(banner, "", true);
  // The words are on the page once, and the banner may be far above what is on the screen.
  banner.className = "visually-hidden";
  const problem = document.createElement("p");
  problem.id = `${form.id}-problem`;
  problem.className = "form-problem";
  problem.textContent = message;
  const alert = region(banner, "alert");
  const clear = (): void => {
    if (clearProblem !== clear) return;
    clearProblem = null;
    problem.remove();
    alert.textContent = "";
    field?.removeAttribute("aria-invalid");
    field?.removeAttribute("aria-describedby");
  };
  clearProblem = clear;
  // A screen reader reads a field out with its description when the focus moves there, so the live region would say it twice.
  if (!field || document.activeElement === field) alert.textContent = message;
  if (field) {
    (field.closest("label") ?? field).after(problem);
    field.setAttribute("aria-invalid", "true");
    field.setAttribute("aria-describedby", problem.id);
    field.focus();
  } else {
    form.querySelector('[type="submit"]')?.before(problem);
  }
  problem.scrollIntoView({ block: "nearest" });
  (field ?? form).addEventListener("input", clear, { once: true });
  form.addEventListener("submit", clear, { once: true });
}
