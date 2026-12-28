// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// After a redirect, Firefox sometimes tells of the address it led to before the one it came from, or of that one never.
// A step, such as signing in, is then blocked as if no site had led to it. The requests of the tab show what led to it,
// so this finds out when a tab may go on from the block page after all. It keeps addresses in memory only, and drops
// them once the tab went on, or after a few seconds.

/** How long an address is kept. The daemon may take 2 seconds to answer, and the block page has to load. */
const KEEP_MS = 5000;

interface TopRequest {
  tabId: number;
  /** The same for all requests of a chain of redirects. */
  requestId: string;
  url: string;
  method: string;
}

/** A step that was blocked in a tab. */
interface BlockedStep {
  readonly url: string;
  /** The block pages for it, and for steps that were blocked just before it. */
  readonly blockedUrls: Set<string>;
  /** Where else the tab went since. */
  readonly went: string[];
  /** Whether the tab shows one of the block pages. */
  isBlockShown: boolean;
}

/** Requests are made without what follows the `#`. */
const withoutFragment = (url: string): string => url.replace(/#.*$/s, "");

/** Drops what `kept` has for the tab now, unless something newer is there by then. */
function forgetLater<T>(kept: Map<number, T>, tabId: number): void {
  const old = kept.get(tabId);
  setTimeout(() => {
    if (kept.get(tabId) === old) kept.delete(tabId);
  }, KEEP_MS);
}

export class LateRedirects {
  readonly #requests = new Map<number, { id: string; hops: { url: string; method: string }[] }>();
  readonly #steps = new Map<number, BlockedStep>();

  /** A tab asks a server for a page. */
  request({ tabId, requestId, url, method }: TopRequest): void {
    const before = this.#requests.get(tabId);
    const hops = before?.id === requestId ? before.hops : [];
    this.#requests.set(tabId, { id: requestId, hops: [...hops, { url: withoutFragment(url), method }] });
  }

  /** The last request of a chain was answered, or failed. */
  requestEnded({ tabId, requestId }: Pick<TopRequest, "tabId" | "requestId">): void {
    if (this.#requests.get(tabId)?.id === requestId) forgetLater(this.#requests, tabId);
  }

  /** A tab goes to `url`. */
  begin(tabId: number, url: string): void {
    const step = this.#steps.get(tabId);
    if (step?.url === url) {
      this.#steps.delete(tabId);
    } else if (step && !step.blockedUrls.has(url)) {
      step.went.push(withoutFragment(url));
    }
  }

  /** The step at `url` is blocked in the tab. */
  block(tabId: number, url: string, blockedUrl: string): void {
    const before = this.#steps.get(tabId);
    if (before?.url === url) {
      before.blockedUrls.add(blockedUrl);
      return;
    }
    this.#steps.set(tabId, {
      url,
      blockedUrls: new Set([...(before?.blockedUrls ?? []), blockedUrl]),
      went: before?.went ?? [],
      isBlockShown: before?.isBlockShown ?? false,
    });
    forgetLater(this.#steps, tabId);
  }

  /** The tab shows the document at `url`. */
  show(tabId: number, url: string): void {
    const step = this.#steps.get(tabId);
    if (step) step.isBlockShown = step.blockedUrls.has(url);
  }

  /**
   * The step whose block page the tab shows, and the pages that redirected to it, the first one first. Null if there are
   * none, if the tab went elsewhere, or if the step was not asked for by a plain GET, which alone can be repeated by going
   * to the address.
   */
  redirected(tabId: number): { step: BlockedStep; origins: string[] } | null {
    const step = this.#steps.get(tabId);
    if (!step?.isBlockShown) return null;
    const hops = this.#requests.get(tabId)?.hops ?? [];
    const urls = hops.map(({ url }) => url);
    const at = urls.lastIndexOf(withoutFragment(step.url));
    if (at < 1 || hops[at]?.method !== "GET" || !step.went.every((url) => urls.includes(url))) return null;
    return { step, origins: urls.slice(0, at) };
  }

  /** Whether the tab still shows the block page of `step`. True only once. */
  leaveBlock(tabId: number, step: BlockedStep): boolean {
    if (this.redirected(tabId)?.step !== step) return false;
    this.close(tabId);
    return true;
  }

  close(tabId: number): void {
    this.#requests.delete(tabId);
    this.#steps.delete(tabId);
  }
}
