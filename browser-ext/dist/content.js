// Compiled from browser-ext/src/content.ts (MIT-0, Copyright 2026 ExoKomodo).

function hideMatchingElements(selectors) {
  for (const selector of selectors) {
    try {
      const nodes = document.querySelectorAll(selector);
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

function initSafeMode() {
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
