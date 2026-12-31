// The closed parts of a view. A warning, an "unknown" or a failed load in a closed part would not be seen, so the line that
// opens the part repeats it. It is read from what the sections show, so a section cannot forget to pass it on.

import { escapeHtml } from "./readable.js";

/** Something in a section that the reader must not miss. */
export interface Mark {
  text: string;
  badge: string;
  /** Whether it opens its part. What is only unknown does not. */
  isWarning: boolean;
}

export interface SectionMarks {
  name: string;
  marks: Mark[];
}

type Marked = Pick<Element, "className" | "textContent" | "childNodes" | "children"> & { hidden?: boolean };

const UNKNOWN = "Unknown";
const SAYS_UNKNOWN = /\bunknown\b|\bnot known\b|\bnot (be )?loaded\b|\bcould not load\b/i;
// Not after a title such as "Dr." in the name of an ally.
const SENTENCE_END = /(?<=[a-z\d]{3})(?<!\bProf)\. .*$/;
const TEXT_NODE = 3;

/**
 * Every warning, "unknown" and failed load in an element, each once. What is hidden says nothing, and neither do the
 * `explanations`, which are the same for everybody.
 */
export function marksIn(root: Marked, explanations: ReadonlySet<unknown> = new Set()): Mark[] {
  const marks = new Map<string, Mark>();
  const add = (text: string, badge: string, isWarning: boolean): void => {
    // The same word can stand there twice, and once as something worse.
    if (!marks.has(text) || isWarning) marks.set(text, { text, badge, isWarning });
  };
  const read = (el: Marked): void => {
    if (el.hidden || explanations.has(el)) return;
    const classes = el.className.split(/\s+/);
    // The raw data repeats what other sections say.
    if (classes.includes("json-box")) return;
    const text = (el.textContent ?? "").replace(/\s+/g, " ").trim();
    if (classes.includes("badge")) {
      const tone = classes.find((name) => name === "badge-bad" || name === "badge-warn");
      const isUnknown = SAYS_UNKNOWN.test(text);
      if (tone || isUnknown) add(text, tone ?? "badge-warn", tone === "badge-bad" || !isUnknown);
      return;
    }
    if (classes.includes("banner-error")) {
      // The first sentence says what is wrong, and the section says the rest.
      if (text !== "") add(text.replace(SENTENCE_END, "").replace(/\.$/, ""), "badge-bad", true);
      return;
    }
    const own = Array.from(el.childNodes).filter(({ nodeType }) => nodeType === TEXT_NODE).map(({ textContent }) => textContent);
    if (SAYS_UNKNOWN.test(own.join(" "))) add(UNKNOWN, "badge-warn", false);
    for (const child of Array.from(el.children)) read(child as Marked);
  };
  read(root);
  return [...marks.values()];
}

/** What the line of a part says about its sections. Empty if there is nothing to say. */
export function marksHtml(sections: SectionMarks[]): string {
  return sections
    .filter(({ marks }) => marks.length > 0)
    .map(({ name, marks }) => {
      const badges = marks.map(({ text, badge }) => `<span class="badge ${badge}">${escapeHtml(text)}</span>`);
      return `<span class="part-mark"><strong>${escapeHtml(name)}:</strong> ${badges.join(" ")}</span>`;
    })
    .join(" ");
}

/** Opens every closed box around an element, so that it can be seen. */
export function openAround(el: Element): void {
  for (let box = el.closest("details"); box; box = box.parentElement?.closest("details") ?? null) box.open = true;
}

/**
 * The closed parts of one view. A part with a warning opens by itself, until the reader has opened or closed it. Nothing
 * closes by itself while the session lasts.
 */
export function setupParts(view: HTMLElement) {
  const parts = Array.from(view.querySelectorAll<HTMLDetailsElement>("details.part")).map((part) => {
    const cards = Array.from(part.querySelectorAll<HTMLElement>(".card")).map((card) => ({
      card,
      name: card.querySelector("h2")?.textContent ?? "",
      // The page draws only into elements with an ID.
      explanations: new Set(Array.from(card.querySelectorAll("p")).filter((p) => p.closest("[id]") === part)),
    }));
    const summary = part.querySelector<HTMLElement>(":scope > summary");
    const marks = summary?.querySelector<HTMLElement>(".part-marks");
    const names = summary?.querySelector<HTMLElement>(".part-names");
    if (!summary || !marks || !names) throw new Error(`Incomplete part #${part.id}`);
    return { part, cards, summary, marks, names, shown: "", isChosen: false };
  });
  let isShown = false;
  /** What the reader pressed last. If that fails, the part around it opens. */
  let acted: Element | null = null;

  function update(): void {
    for (const entry of parts) {
      const sections = entry.cards
        // One section can move to another place while the page is open.
        .filter(({ card }) => entry.part.contains(card))
        .map(({ card, name, explanations }) => ({ card, name, marks: isShown ? marksIn(card, explanations) : [] }));
      entry.names.textContent = sections.map(({ name }) => name).join(" · ");
      const html = marksHtml(sections);
      if (entry.shown !== html) entry.marks.innerHTML = html;
      entry.shown = html;
      const warns = sections.some(({ card, marks }) => !("past" in card.dataset) && marks.some(({ isWarning }) => isWarning));
      if (warns && !entry.isChosen) entry.part.open = true;
    }
  }

  const observer = new MutationObserver(update);
  for (const entry of parts) {
    entry.summary.addEventListener("click", () => {
      entry.isChosen = true;
    });
    for (const { card } of entry.cards) {
      observer.observe(card, { subtree: true, childList: true, characterData: true, attributeFilter: ["hidden", "class"] });
    }
  }

  view.addEventListener(
    "click",
    (ev) => {
      const target = ev.target instanceof Element ? ev.target : null;
      const link = target?.closest('a[href^="#"]');
      const linked = link && document.getElementById(link.getAttribute("href")?.slice(1) ?? "");
      if (linked) {
        ev.preventDefault();
        openAround(linked);
        linked.scrollIntoView({ block: "start" });
        linked.focus({ preventScroll: true });
      } else if (target?.closest("button")) {
        acted = target;
      }
    },
    true
  );
  // Before the form's own listener, which can refuse what was typed at once.
  view.addEventListener(
    "submit",
    (ev) => {
      acted = ev.target instanceof Element ? ev.target : null;
    },
    true
  );

  update();
  return {
    /** A result is about to be shown. Returns the button or form that it answers, if the reader pressed one. */
    result(isError: boolean): Element | null {
      const cause = acted;
      acted = null;
      if (isError && cause?.isConnected) openAround(cause);
      return cause;
    },
    /** The sections show what the server said, or that it said nothing. */
    show(): void {
      isShown = true;
      update();
    },
    /** The session is over, so nothing of it stays: no mark, and not which parts were open. */
    clear(): void {
      isShown = false;
      acted = null;
      for (const entry of parts) {
        entry.isChosen = false;
        entry.part.open = false;
      }
      update();
    },
  };
}
