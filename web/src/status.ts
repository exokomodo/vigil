// Screen readers read out a live region when its text changes: news when they next pause, and errors at once.
// Each kind has a region of its own, because changing the role of one is not announced reliably.

export function showStatus(banner: HTMLElement, message: string, isError: boolean): void {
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
