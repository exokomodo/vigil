// What the drivers of both browsers in this directory share.

import assert from "node:assert/strict";
import { setTimeout as sleep } from "node:timers/promises";

export const TIMEOUT_MS = 20_000;
// The first start on a fresh CI machine reads the whole browser from a slow disk, which took up to 19 seconds.
const START_TIMEOUT_MS = 60_000;

/** Calls `probe` until it returns something, and fails with `what` when it never does. */
export async function until(what, probe, timeout = TIMEOUT_MS) {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    const found = await probe();
    if (found) return found;
    await sleep(100);
  }
  throw new Error(`timed out: ${what}`);
}

/** Waits for `probe`, which finds out how to talk to the `browser` that was just started. */
export function untilStarted(browser, probe) {
  const attempt = () => {
    if (browser.process.exitCode) throw new Error("it has ended");
    return probe();
  };
  return until("the browser starts", attempt, START_TIMEOUT_MS).catch((error) => {
    const exit = browser.process.exitCode ?? browser.process.signalCode ?? "still running";
    browser.process.kill("SIGKILL");
    throw new Error(`the browser did not start (${exit})\n${browser.log}`, { cause: error });
  });
}

/** A page in a tab or in a frame. Each driver adds `eval`, and `blockPage`, the address of the block page. */
export class Page {
  /** Fails unless the page ends up on the block page for `reason`. */
  async assertBlocked(reason) {
    const url = await until(`the block page for ${reason}`, async () => {
      const current = await this.eval("location.href");
      return current?.startsWith(this.blockPage) && current;
    });
    assert.equal(new URL(url).searchParams.get("reason"), reason);
  }

  /** Fails unless the page at `url` is shown, and still is a moment later. */
  async assertShown(url) {
    const state = () =>
      this.eval("[location.href, getComputedStyle(document.getElementById('page')).visibility].join(' ')");
    await until(`${url} is shown`, async () => (await state()) === `${url} visible`);
    await sleep(500);
    assert.equal(await state(), `${url} visible`);
  }
}
