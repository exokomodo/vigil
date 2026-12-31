// The part of an access request in which a moderator hands in a grant that they signed with vigilctl, or a pause that
// they signed on a page.

import { type AnswerConsole, PAUSE_PROBLEMS, approveRequest, pastedGrantNote } from "./answer-request.js";
import { button, textEl } from "./elements.js";
import { type RequestedAccess, readScope, signGrantCommand, wholeSiteName } from "./grant-text.js";
import { askedName } from "./request-details.js";
import { type PauseLength, offeredLength, pausePage } from "./sign-pause.js";

const CANNOT_GRANT =
  "This request asks for something that Vigil does not know how to grant, so it cannot be approved here.";
const ENDS_PROTECTION =
  "Approving this would remove Vigil from the device, so it cannot be done here. It takes two key holders, under Release a Device in the console. Talk with the person first.";

/** What to say before a command that signs. */
export const KEY_STAYS =
  "On the computer that has your signing key, run this command. Put the path of your key file in it first, or replace --key with --key-cmd if a password manager holds the key. The key stays with you: never paste it here.";

/** Much more than a message with all its signatures has. */
const LARGEST_MESSAGE = 64 * 1024;

/** Why the command is offered beside a page for signing. */
export const CONTROLS_PAGE =
  "Whoever runs this server controls the page for signing, and could change it to keep your key. If you do not trust them, use this command instead.";

export function commandBox(command: string, page: Pick<AnswerConsole, "setStatus">): HTMLElement {
  const box = textEl("div", "", "held-secret");
  box.append(
    textEl("code", command),
    button("Copy Command", async () => {
      try {
        await navigator.clipboard.writeText(command);
        page.setStatus("Copied the command. Put the path of your key file in it before you run it");
      } catch {
        page.setStatus("This browser did not allow copying. Select the text instead", true);
      }
    })
  );
  return box;
}

/** Puts a chosen file in the field for the signed message, where it is checked like a pasted one. */
export function takeFile(file: HTMLInputElement, signed: HTMLTextAreaElement, sayUnreadable: () => void) {
  let reading: Promise<void> = Promise.resolve();
  let latestRead = 0;
  function drop(): void {
    latestRead++;
    file.value = "";
    signed.value = "";
  }
  async function readFile(): Promise<void> {
    const read = ++latestRead;
    signed.value = "";
    const chosen = file.files?.[0];
    if (!chosen) return;
    let text = "";
    try {
      if (chosen.size <= LARGEST_MESSAGE) text = await chosen.text();
    } catch {
      // It is refused below like any other file without a message.
    }
    if (read !== latestRead) return;
    if (text.trim() === "") {
      drop();
      sayUnreadable();
      return;
    }
    signed.value = text;
  }
  file.addEventListener("change", () => {
    reading = readFile();
  });
  return { drop, ready: () => reading };
}

/** How long the pause is that this asks for, if a page can sign it, or null. */
export function pauseToSign(asked: RequestedAccess): PauseLength | null {
  return readScope(asked.requested_scope)?.type === "pause_filtering" ? offeredLength(String(asked.requested_ttl_s)) : null;
}

/** The link to the page that signs the pause that was asked for. `keyId` is null if the key could not be looked up. */
function pageStep(
  { device_id: deviceId }: RequestedAccess,
  seconds: PauseLength,
  moderatorId: string,
  keyId: Promise<string | null | undefined>,
  onUnknown: () => void
): HTMLElement {
  const step = textEl("div", "", "form-stack");
  step.append(textEl("p", "Looking up your key…"));
  void keyId.then((id) => {
    const address = id ? pausePage({ deviceId, seconds, moderatorId, keyId: id }) : null;
    if (address === null) {
      step.replaceChildren(
        textEl("p", "Your key could not be looked up, so the page for signing cannot be opened from here. Use the command instead.")
      );
      onUnknown();
      return;
    }
    const link = textEl("a", "Sign on a page that cannot send your key");
    link.href = address;
    link.target = "_blank";
    link.rel = "noopener";
    const start = textEl("p", "If you have it at hand on this device: ");
    start.append(link);
    step.replaceChildren(
      start,
      textEl("p", "It opens in a new tab. Write the reason there, enter your key and save the file. Then come back and choose that file.")
    );
  });
  return step;
}

function signingStep(asked: RequestedAccess, moderatorId: string, page: AnswerConsole): HTMLElement {
  const step = document.createElement("li");
  const command = signGrantCommand(asked, moderatorId);
  if (command === null) {
    step.append(
      "This request has characters in it that do not belong in a command, so check it with care. If it is right, sign a grant for exactly what it asks for with vigilctl sign-grant."
    );
    return step;
  }
  step.append(
    "On the computer that has your signing key, run this command. Put the path of your key file in it first, or replace --key with --key-cmd if a password manager holds the key. The time starts when you sign, and you can change how long it lasts.",
    commandBox(command, page)
  );
  const scope = readScope(asked.requested_scope);
  const site = scope && wholeSiteName(scope);
  const narrower = site ? signGrantCommand(asked, moderatorId, true) : null;
  if (narrower !== null) {
    step.append(
      `That allows ${site} and every address under it. To allow only ${site}, run this one instead. You can also write one address under it there, such as www.${site}.`,
      commandBox(narrower, page)
    );
  }
  return step;
}

/** `keyId` gives the ID of the moderator's own key, for the page that signs a pause. */
export function approvePanel(
  asked: RequestedAccess,
  moderatorId: string,
  page: AnswerConsole,
  onClose: () => void,
  keyId: Promise<string | null | undefined>
): HTMLElement {
  const scope = readScope(asked.requested_scope);
  if (scope === null) {
    const note = textEl("p", CANNOT_GRANT, "approve-panel");
    note.tabIndex = -1;
    return note;
  }
  if (scope.type === "unenroll") {
    const note = textEl("p", ENDS_PROTECTION, "approve-panel");
    note.tabIndex = -1;
    return note;
  }

  const seconds = pauseToSign(asked);
  const file = textEl("input", "");
  file.type = "file";
  file.name = "signed_pause_file";
  file.accept = ".json,application/json";
  file.autocomplete = "off";
  const grant = document.createElement("textarea");
  grant.rows = 6;
  grant.autocomplete = "off";
  grant.spellcheck = false;
  const label = textEl("label", "Signed grant");
  label.append(grant);

  // A live region has to be on the page before its text changes, or a screen reader may miss it.
  const note = textEl("p", "");
  note.setAttribute("role", "status");
  const showNote = (): void => {
    note.textContent = pastedGrantNote(asked, grant.value, Date.now() / 1000);
  };
  grant.addEventListener("input", showNote);

  const steps = document.createElement("ol");
  steps.append(
    signingStep(asked, moderatorId, page),
    textEl("li", "Paste everything it prints below. It is a signed grant, not your key.")
  );

  const taken = seconds === null ? null : takeFile(file, grant, () => page.setStatus(PAUSE_PROBLEMS.not_a_grant, true));
  file.addEventListener("change", () => void taken?.ready().then(showNote));
  const actions = textEl("div", "", "actions");
  actions.append(
    button(
      "Approve With This Grant",
      async () => {
        await taken?.ready();
        const result = await approveRequest(asked, grant.value, page);
        if (result === "private_key") {
          grant.value = "";
          file.value = "";
          note.textContent = "";
        }
      },
      true
    )
  );
  actions.append(button("Cancel", onClose));

  const panel = textEl("div", "", "approve-panel form-stack");
  panel.tabIndex = -1;
  panel.setAttribute("role", "region");
  panel.setAttribute("aria-label", `Approve ${askedName(asked.requested_scope)}`);
  panel.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape") {
      ev.preventDefault();
      onClose();
    }
  });
  if (seconds === null) {
    panel.append(
      textEl(
        "p",
        "Only a grant signed with your key can approve this. The key stays with you: never paste it here."
      ),
      steps,
      label,
      note,
      actions
    );
    return panel;
  }

  const fileField = textEl("label", "Signed pause that you saved");
  fileField.append(file);
  const own = textEl("details", "", "details-box");
  own.append(textEl("summary", "Or sign with vigilctl on your own computer"), textEl("p", CONTROLS_PAGE), steps, label);
  panel.append(
    textEl("p", "Only a pause signed with your key can approve this. Never paste the key here."),
    pageStep(asked, seconds, moderatorId, keyId, () => {
      own.open = true;
    }),
    fileField,
    own,
    note,
    actions
  );
  return panel;
}
