// The part of an access request in which a moderator pastes a grant that they signed with vigilctl.

import { type AnswerConsole, approveRequest, pastedGrantNote } from "./answer-request.js";
import { button, textEl } from "./elements.js";
import { type RequestedAccess, readScope, signGrantCommand, wholeSiteName } from "./grant-text.js";

const CANNOT_GRANT =
  "This request asks for something that Vigil does not know how to grant, so it cannot be approved here.";
const ENDS_PROTECTION =
  "Approving this would remove Vigil from the device, so it cannot be done here. It takes two key holders, under Release a Device in the console. Talk with the person first.";

/** What to say before a command that signs. */
export const KEY_STAYS =
  "On the computer that has your signing key, run this command. Put the path of your key file in it first, or replace --key with --key-cmd if a password manager holds the key. The key stays with you: never paste it here.";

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

export function approvePanel(
  asked: RequestedAccess,
  moderatorId: string,
  page: AnswerConsole,
  onClose?: () => void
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

  const grant = document.createElement("textarea");
  grant.rows = 6;
  grant.autocomplete = "off";
  grant.spellcheck = false;
  const label = textEl("label", "Signed grant");
  label.append(grant);

  // A live region has to be on the page before its text changes, or a screen reader may miss it.
  const note = textEl("p", "");
  note.setAttribute("role", "status");
  grant.addEventListener("input", () => {
    note.textContent = pastedGrantNote(asked, grant.value, Date.now() / 1000);
  });

  const steps = document.createElement("ol");
  steps.append(
    signingStep(asked, moderatorId, page),
    textEl("li", "Paste everything it prints below. It is a signed grant, not your key.")
  );

  const actions = textEl("div", "", "actions");
  actions.append(
    button(
      "Approve With This Grant",
      async () => {
        const result = await approveRequest(asked, grant.value, page);
        if (result === "private_key") {
          grant.value = "";
          note.textContent = "";
        }
      },
      true
    )
  );
  if (onClose) {
    actions.append(button("Cancel", onClose));
  }

  const panel = textEl("div", "", "approve-panel form-stack");
  panel.setAttribute("role", "region");
  panel.setAttribute("aria-label", `Approve ${asked.requested_scope}`);
  if (onClose) {
    panel.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape") {
        ev.preventDefault();
        onClose();
      }
    });
  }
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
