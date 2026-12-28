// What every page that takes the signing key does with its form. Such a page may send nothing: what was signed leaves it
// as a file that the ally saves, and that the console takes.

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
