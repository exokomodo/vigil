// A person saves a copy of their record. The server sends rows in pages, and this page makes two files from them: one to
// read and one for programs. Nothing is sent anywhere, and the files go when the session ends.

import { type CopiedPart, copyFile, copyPage, type LeftOut, partTitle, type PrivateNotes, type RecordCopy, type Row } from "./copy-page.js";
import { textEl } from "./elements.js";
import { HttpError, reportFailure } from "./failure-messages.js";

interface CopyStart {
  started_at: number;
  parts: string[];
  left_out: LeftOut[];
  private_notes: PrivateNotes[];
}

interface Page {
  rows: Row[];
  next: string | null;
}

type Request = <T>(path: string, init?: RequestInit) => Promise<T>;

export interface CopyConsole {
  request: Request;
  setStatus: (message: string, isError?: boolean) => void;
}

/** All rows of a part, or those that came before it failed. Fails itself only if the session has ended. */
async function fetchPart(request: Request, path: string, name: string): Promise<CopiedPart> {
  const rows: Row[] = [];
  let after: string | null = null;
  try {
    do {
      const query: string = after === null ? "" : `?after=${encodeURIComponent(after)}`;
      const page: Page = await request<Page>(`${path}/${encodeURIComponent(name)}${query}`);
      for (const row of page.rows) rows.push(row);
      after = page.next;
    } while (after !== null);
    return { name, is_complete: true, rows };
  } catch (err) {
    if (err instanceof HttpError && err.status === 401) throw err;
    reportFailure("record_copy_part", err);
    return { name, is_complete: false, rows };
  }
}

/** Everything that the server has for a copy. A part that fails is in it and is marked. */
export async function fetchCopy(
  request: Request,
  userId: string,
  progress: (done: number, all: number) => void
): Promise<RecordCopy> {
  const path = `/api/v1/user/${encodeURIComponent(userId)}/copy`;
  const { started_at, parts: names, left_out, private_notes } = await request<CopyStart>(path, { method: "POST" });
  const parts: CopiedPart[] = [];
  for (const name of names) {
    progress(parts.length, names.length);
    parts.push(await fetchPart(request, path, name));
  }
  return { started_at, parts, left_out, private_notes };
}

/** What to say when the files are ready. */
export function resultText(copy: RecordCopy): { text: string; isError: boolean } {
  const failed = copy.parts.filter((part) => !part.is_complete).map((part) => partTitle(part.name));
  if (failed.length === 0) return { text: "Your copy is ready. Save both files.", isError: false };
  return {
    text: `Your copy is not complete. These parts could not be loaded in full: ${failed.join(", ")}. The files say so too. Try again later for a complete copy.`,
    isError: true,
  };
}

function required<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing required element #${id}`);
  return el as T;
}

/** The card of a user. */
export function setupRecordCopy(page: CopyConsole) {
  const start = required<HTMLButtonElement>("user-copy-btn");
  const ask = required<HTMLDivElement>("user-copy-ask");
  const result = required<HTMLDivElement>("user-copy-result");
  let userId = "";
  // Counts up when a copy that is being made is no longer wanted.
  let latest = 0;
  let urls: string[] = [];

  function forget(): void {
    latest++;
    for (const url of urls) URL.revokeObjectURL(url);
    urls = [];
    result.replaceChildren();
    ask.hidden = true;
  }

  function fileLink(label: string, name: string, type: string, text: string): HTMLAnchorElement {
    const url = URL.createObjectURL(new Blob([text], { type }));
    urls.push(url);
    const link = textEl("a", label, "btn btn-primary");
    link.href = url;
    link.download = name;
    return link;
  }

  async function make(): Promise<void> {
    forget();
    const thisCopy = latest;
    start.disabled = true;
    const status = textEl("p", "Making the copy…", "muted");
    result.replaceChildren(status);
    result.focus();
    try {
      const copy = await fetchCopy(page.request, userId, (done, all) => {
        if (thisCopy === latest) status.textContent = `Making the copy: ${done} of ${all} parts…`;
      });
      if (thisCopy !== latest) return;
      const { text, isError } = resultText(copy);
      const day = new Date(copy.started_at * 1000).toISOString().slice(0, 10);
      const links = textEl("div", "", "actions");
      links.append(
        fileLink("Save the Page to Read", `vigil-record-${day}.html`, "text/html", copyPage(copy)),
        fileLink("Save the File for Programs", `vigil-record-${day}.json`, "application/json", copyFile(copy))
      );
      result.replaceChildren(textEl("p", text), links);
      page.setStatus(text, isError);
    } catch (err) {
      const text = reportFailure("start_record_copy", err);
      if (thisCopy === latest) result.replaceChildren(textEl("p", text));
      page.setStatus(text, true);
    } finally {
      start.disabled = userId === "";
    }
  }

  start.addEventListener("click", () => {
    ask.hidden = false;
    ask.focus();
  });
  required<HTMLButtonElement>("user-copy-cancel").addEventListener("click", () => {
    ask.hidden = true;
    start.focus();
  });
  required<HTMLButtonElement>("user-copy-confirm").addEventListener("click", () => {
    if (userId !== "") void make();
  });

  /** Offer a copy to this user. Files of somebody else go. */
  function show(id: string): void {
    if (id !== userId) forget();
    userId = id;
    start.disabled = false;
  }

  function showUnavailable(): void {
    forget();
    userId = "";
    start.disabled = true;
  }

  return { show, showUnavailable };
}
