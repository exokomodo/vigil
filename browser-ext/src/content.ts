// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Content script for DOM safe mode and for holding a document back until its address is allowed.
// Privacy invariant: inspects configured safe-mode CSS selectors strictly in local browser
// RAM to hide blocked containers/iframes — NEVER captures, serializes, or uploads page content.

declare const chrome: {
  runtime: {
    lastError?: { message?: string };
    sendMessage(
      msg: { type: string; host?: string },
      cb: (resp?: { selectors?: string[]; blockedUrl?: string | null; hidePictures?: boolean }) => void,
    ): void;
    onMessage: {
      addListener(cb: (msg: { type?: string; blockedUrl?: string; hidePictures?: boolean }) => void): void;
    };
  };
};

/**
 * Keep the document hidden until the background script has allowed its address, and show the block page
 * in its place otherwise. A document that gets no answer stays hidden.
 *
 * The background script also redirects tabs, but its first read of the managed settings after the browser
 * starts can take seconds.
 */
function guardDocument(): void {
  // Only an HTML document has a style to hide it by. The block page replaces any kind.
  const root = document.documentElement instanceof HTMLElement ? document.documentElement : null;
  const hide = (): void => root?.style.setProperty("visibility", "hidden", "important");
  const block = (blockedUrl: string): void => {
    hide();
    window.stop();
    window.location.replace(blockedUrl);
  };

  // For pictures.css.
  const hidePictures = (on: boolean): void => void root?.toggleAttribute("data-vigil-hide-pictures", on);

  hide();
  chrome.runtime.sendMessage({ type: "vigil:check_document" }, (resp) => {
    if (chrome.runtime.lastError || resp?.blockedUrl === undefined) return;
    if (resp.blockedUrl === null) {
      // Before anything is shown.
      hidePictures(resp.hidePictures === true);
      root?.style.removeProperty("visibility");
    } else {
      block(resp.blockedUrl);
    }
  });
  chrome.runtime.onMessage.addListener((msg) => {
    if (msg.type === "vigil:block_frame" && msg.blockedUrl) {
      block(msg.blockedUrl);
    } else if (msg.type === "vigil:hide_pictures") {
      hidePictures(msg.hidePictures === true);
    }
  });
}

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

guardDocument();
if (window === window.top) {
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initSafeMode);
  } else {
    initSafeMode();
  }
}
