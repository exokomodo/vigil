// Copies what a page shows. The key setup page uses it too, so it may send, store and log nothing.

/** What to say if the browser does not allow it. The text is selected then, so that the reader sees where it is. */
export const COPY_REFUSED = "The browser did not allow copying. The text is selected now, so copy it yourself.";

/** Copies the text of `source` and says whether that worked. Returns whether it is on the clipboard. */
export async function copyText(
  source: HTMLElement,
  done: string,
  say: (message: string, isError?: boolean) => void
): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(source.textContent ?? "");
  } catch {
    getSelection()?.selectAllChildren(source);
    say(COPY_REFUSED, true);
    return false;
  }
  say(done);
  return true;
}
