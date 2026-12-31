// The page that an invitation leads to. It holds no session, and keeps the secret of the link only while it is open.

import { acceptInvitation, secretIn } from "./accept-invitation.js";
import { copyText } from "./copy-text.js";
import { HttpError } from "./failure-messages.js";
import { looksLikeVigilKey } from "./key-text.js";
import { serverRequest } from "./server-request.js";
import { showProblem, showStatus } from "./status.js";

function byId<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) {
    throw new Error(`Missing required element #${id}`);
  }
  return el as T;
}

const banner = byId<HTMLDivElement>("invitation-status");
const form = byId<HTMLFormElement>("invitation-form");
const done = byId<HTMLElement>("invitation-done");
const moderatorId = byId<HTMLElement>("invitation-moderator");
const fields = {
  name: byId<HTMLInputElement>("invitation-name"),
  publicKey: byId<HTMLInputElement>("invitation-key"),
  email: byId<HTMLInputElement>("invitation-email"),
  password: byId<HTMLInputElement>("invitation-password"),
  repeated: byId<HTMLInputElement>("invitation-repeated"),
};
let secret: string | null = null;

function setStatus(message: string, isError = false): void {
  showStatus(banner, message, isError);
}

function openLink(): void {
  const found = secretIn(location.hash);
  // Out of the address, so that it is not in the history, a bookmark or a picture of the screen.
  if (location.hash !== "") history.replaceState(null, "", location.pathname);
  if (found !== null) secret = found;
  form.hidden = secret === null;
  if (secret === null) {
    setStatus("This page needs the link from your invitation. Open the link again, or copy all of it.", true);
  } else {
    done.hidden = true;
    setStatus("You are invited to be a moderator. Create your account below");
  }
}

async function submit(): Promise<void> {
  if (secret === null) return;
  const accepted = await acceptInvitation(
    secret,
    {
      name: fields.name.value,
      email: fields.email.value,
      publicKey: fields.publicKey.value,
      password: fields.password.value,
      repeated: fields.repeated.value,
    },
    {
      request: (path, init) => serverRequest(path, init, null),
      setStatus: (message, isError, field) =>
        isError ? showProblem(banner, form, message, field && fields[field]) : setStatus(message),
      failed: (err) => {
        if (!(err instanceof HttpError && err.status === 401)) return;
        secret = null;
        form.reset();
        form.hidden = true;
      },
    }
  );
  for (const field of Object.values(fields)) {
    if (looksLikeVigilKey(field.value)) field.value = "";
  }
  if (accepted === null) return;
  secret = null;
  form.reset();
  form.hidden = true;
  moderatorId.textContent = accepted.moderator_id;
  byId<HTMLElement>("invitation-no-role").hidden = accepted.has_role;
  byId<HTMLElement>("invitation-has-role").hidden = !accepted.has_role || accepted.awaits_approval;
  byId<HTMLElement>("invitation-awaits-approval").hidden = !accepted.awaits_approval;
  done.hidden = false;
  done.querySelector("h2")?.focus();
}

byId<HTMLButtonElement>("invitation-copy").addEventListener("click", () => {
  void copyText(moderatorId, "Copied your ID", setStatus);
});
let sending = false;
form.addEventListener("submit", (ev) => {
  ev.preventDefault();
  if (sending) return;
  sending = true;
  void submit().finally(() => {
    sending = false;
  });
});
// Another link that is opened in the same tab changes only the part after the `#`, which loads nothing.
window.addEventListener("hashchange", openLink);
openLink();
