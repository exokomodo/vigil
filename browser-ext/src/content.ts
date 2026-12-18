// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Lightweight DOM safe-mode content script.
// Privacy invariant: inspects configured safe-mode CSS selectors strictly in local browser
// RAM to hide blocked containers/iframes — NEVER captures, serializes, or uploads page content.

declare const chrome: {
  runtime: {
    sendMessage(
      msg: { type: string; host: string },
      cb: (resp?: { selectors?: string[] }) => void,
    ): void;
  };
};

function hideMatchingElements(selectors: readonly string[]): void {
  for (const selector of selectors) {
    try {
      const nodes = document.querySelectorAll<HTMLElement>(selector);
      for (const el of nodes) {
        if (el.dataset.vigilHidden === "1") continue;
        el.dataset.vigilHidden = "1";
        el.style.setProperty("display", "none", "important");
      }
    } catch {
      // Ignore malformed custom selectors safely.
    }
  }
}

function initSafeMode(): void {
  const host = window.location.hostname;
  if (!host) return;

  chrome.runtime.sendMessage({ type: "vigil:get_safe_mode_selectors", host }, (resp) => {
    const selectors = resp?.selectors ?? [];
    if (selectors.length === 0) return;

    hideMatchingElements(selectors);
    const observer = new MutationObserver(() => {
      hideMatchingElements(selectors);
    });
    if (document.body) {
      observer.observe(document.body, { childList: true, subtree: true });
    }
  });
}

initSafeMode();
