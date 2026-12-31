// What the cards in the console have in common in which one key holder after the other signs a message. Nothing here takes
// a private key, and nothing is sent before the moderator confirms it.

import type { AnswerConsole } from "./answer-request.js";
import { commandBox, CONTROLS_PAGE, countsNote, KEY_STAYS, type RefusedWords, takeFile } from "./approve-panel.js";
import { button, textEl } from "./elements.js";
import { reportFailure } from "./failure-messages.js";
import type { CosignedEnvelope } from "./sign-release.js";

/** What to say after the server took a signature. */
export interface SentNotices {
  /** It was the last one that was missing. */
  complete: string;
  asked: string;
  signed: string;
}

/** Sends a signed message after the moderator confirmed it. */
export async function sendCosigned(
  envelope: CosignedEnvelope,
  path: string,
  question: string,
  action: "ask_release" | "sign_release" | "ask_holders" | "sign_holders",
  notices: SentNotices,
  page: AnswerConsole
): Promise<"cancelled" | "failed" | "sent"> {
  if (!page.confirm(question)) return "cancelled";
  let answer: { quorum?: { status: string } };
  try {
    answer = await page.request(path, { method: "POST", body: JSON.stringify({ envelope }) });
  } catch (err) {
    page.setStatus(reportFailure(action, err), true);
    return "failed";
  }
  const isAsked = action === "ask_release" || action === "ask_holders";
  await page.reload(
    answer.quorum?.status === "approved" ? notices.complete : isAsked ? notices.asked : notices.signed
  );
  return "sent";
}

export interface MessageToSign {
  /** The ID of the request, under which what was pasted is kept while the list is drawn again. */
  requestId: string;
  envelope: CosignedEnvelope;
  /** The page for signing, or null if it cannot be opened for this message. */
  address: string | null;
  noPage: string;
  /** What the signer has to compare there. */
  compare: (string | Node)[];
  saveAs: string;
  command: string;
  /** What is signed, in one word. */
  noun: "release" | "change";
  region: string;
  refused: RefusedWords;
}

/** The steps in which somebody adds their signature to a message that waits. `submit` returns what became of it. */
export function signPanel(
  { requestId, envelope, address, noPage, compare, saveAs, command, noun, region, refused }: MessageToSign,
  submit: (text: string) => Promise<string>,
  page: AnswerConsole
): HTMLElement {
  const saved = textEl("a", saveAs);
  saved.href = `data:application/json,${encodeURIComponent(JSON.stringify(envelope))}`;
  saved.download = saveAs;
  const save = textEl("li", "");
  save.append("Save the message that you sign as ", saved, ".");
  const open = textEl("li", "");
  if (address === null) {
    open.append(noPage);
  } else {
    const link = textEl("a", "Open the Page for Signing", "btn");
    link.href = address;
    link.target = "_blank";
    link.rel = "noopener";
    const actions = textEl("div", "", "actions");
    actions.append(link);
    open.append(actions, "It opens in a new tab. Choose the saved file there and enter your signing key. The page cannot send your key anywhere.");
  }
  const look = textEl("li", "");
  look.append(...compare);
  const steps = textEl("ol", "");
  steps.append(save, open, look, textEl("li", `Save or copy the signed ${noun} there, and choose the file or paste the text below.`));

  const file = textEl("input", "");
  file.type = "file";
  file.name = `signed_${noun}_file`;
  file.accept = ".json,application/json";
  file.autocomplete = "off";
  const fileField = textEl("label", `Signed ${noun} that you saved`);
  fileField.append(file);

  const signed = textEl("textarea", "");
  signed.name = `signed_${noun}`;
  signed.rows = 6;
  signed.autocomplete = "off";
  signed.spellcheck = false;
  const field = textEl("label", `Or paste the signed ${noun}`);
  field.append(signed);
  const own = textEl("details", "", "details-box");
  own.append(
    textEl("summary", "Or sign with vigilctl on your own computer"),
    textEl("p", CONTROLS_PAGE),
    textEl("p", `${KEY_STAYS} Run it in the folder of the saved file.`),
    commandBox(command, page),
    textEl("p", `Compare what it shows in the same way. Then paste everything it printed below. It is a signed ${noun}, not your key.`)
  );

  const taken = takeFile(file, signed, refused, page);
  const actions = textEl("div", "", "actions");
  actions.append(
    button(
      noun === "release" ? "Sign This Release" : "Sign This Change",
      async () => {
        await taken.ready();
        if ((await submit(signed.value)) === "private_key") taken.drop();
      },
      true
    )
  );
  const panel = textEl("div", "", "approve-panel form-stack");
  panel.dataset.work = requestId;
  panel.setAttribute("role", "region");
  panel.setAttribute("aria-label", region);
  panel.append(steps, own, fileField, field, countsNote(signed, requestId), actions);
  return panel;
}
