// What every page that takes the signing key does with its form. Such a page may send nothing: what was signed leaves it
// as a file that the ally saves or a text that they copy, and the console takes either.

import { copyText } from "./copy-text.js";
import { button, saveLink, textEl } from "./elements.js";

export function byId<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing element #${id}`);
  return el as T;
}

export interface SigningPage {
  form: HTMLFormElement;
  key: HTMLInputElement;
  say: (message: string, isError?: boolean) => void;
  sign: () => Promise<void>;
  /** Fills the page, once it is known that it may take a key. */
  start: () => void;
}

/** Offers what was signed, to save or to copy. Only the signed text goes to the clipboard, never the key. */
export function offerSigned(box: HTMLElement, label: string, fileName: string, signed: object): void {
  const text = textEl("pre", JSON.stringify(signed), "key-text");
  const shown = textEl("details", "", "details-box");
  shown.append(textEl("summary", "The signed text"), text);
  const said = textEl("p", "", "field-note");
  said.setAttribute("role", "status");
  const actions = textEl("div", "", "actions");
  actions.append(
    saveLink(label, fileName, signed),
    button("Copy the Signed Text", async () => {
      said.textContent = "";
      const isCopied = await copyText(text, "Copied. Paste it in the tab that you came from.", (message) => {
        said.textContent = message;
      });
      if (!isCopied) shown.open = true;
    })
  );
  box.replaceChildren(actions, said, shown);
}

/** Starts the page. Over an unencrypted connection it shows no field for the key. */
export function startSigningPage({ form, key, say, sign, start }: SigningPage): void {
  let pending = false;
  form.addEventListener("submit", (ev) => {
    ev.preventDefault();
    if (pending) return;
    pending = true;
    void sign().finally(() => {
      pending = false;
    });
  });
  window.addEventListener("pagehide", () => {
    key.value = "";
  });
  if (!window.isSecureContext) {
    say(
      "Open this page over HTTPS. On an unencrypted connection, someone on the network could change the page and read your key.",
      true
    );
    return;
  }
  form.hidden = false;
  say("Nothing is signed until you press the button.");
  start();
}
