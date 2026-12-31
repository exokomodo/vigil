// Keeps what somebody typed in a list while the list is drawn again, because a signed grant is made by hand on another
// computer. It stays in the memory of this page: never put it in storage, an address, a request or a log.

import { holdsPrivateKey } from "./grant-text.js";

interface Work {
  isOpen: boolean;
  // By place in the box, for each field that differs from how it was drawn.
  typed: Map<number, string>;
}

type Field = HTMLInputElement | HTMLTextAreaElement;

/** The fields that hold text. A page cannot fill in a file, and a choice in a select is not typed. */
function fieldsOf(box: HTMLElement): Field[] {
  return Array.from(box.querySelectorAll<Field>("textarea, input:not([type=file])"));
}

/**
 * For the boxes in `list` that have `data-work` with the ID of what they are about. Call `take` before the list is
 * drawn again or emptied, and `putBack` once it is there. Work whose box is gone is forgotten then.
 */
export function keepWork(list: HTMLElement) {
  const kept = new Map<string, Work>();
  const boxes = (): [string, HTMLElement][] =>
    Array.from(list.querySelectorAll<HTMLElement>("[data-work]"), (box) => [box.dataset.work ?? "", box]);

  function take(): void {
    for (const [id, box] of boxes()) {
      const typed = new Map<number, string>();
      fieldsOf(box).forEach((field, place) => {
        // Nobody should paste their key, and one that is there by mistake is not kept.
        if (field.value !== field.defaultValue && !holdsPrivateKey(field.value)) typed.set(place, field.value);
      });
      kept.set(id, { isOpen: !box.hidden, typed });
    }
  }

  /** `isWhole` is false if a part of the list could not be loaded. Work without a box then waits for the next time. */
  function putBack(isWhole = true): void {
    for (const [id, box] of boxes()) {
      const work = kept.get(id);
      kept.delete(id);
      if (!work) continue;
      const fields = fieldsOf(box);
      for (const [place, text] of work.typed) {
        const field = fields[place];
        // What was saved in the meantime is not work any more.
        if (!field || field.value === text.trim()) continue;
        field.value = text;
        const folded = field.closest("details");
        if (folded) folded.open = true;
        // Whatever the page says about the text belongs to it again.
        field.dispatchEvent(new Event("input"));
      }
      if (work.isOpen && box.hidden) {
        box.hidden = false;
        box.parentElement?.querySelector("[aria-expanded]")?.setAttribute("aria-expanded", "true");
      }
    }
    if (isWhole) kept.clear();
  }

  return { take, putBack, clear: (): void => kept.clear() };
}
