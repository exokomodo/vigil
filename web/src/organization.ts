// Shows a moderator which organization they belong to, and lets them name it. The default organization of a server has
// no name until somebody gives it one, and then nothing is shown.

import { reportFailure } from "./failure-messages.js";

// DEFAULT_ORGANIZATION in crates/vigil-server/src/db/organizations.rs.
const DEFAULT_ID = "org_default";

export interface Organization {
  id: string;
  display_name: string | null;
}

export interface OrganizationControls {
  box: { hidden: boolean };
  text: { textContent: string | null };
  // The ID, which an invitation to the organization needs.
  note: { textContent: string | null };
  // Holds the form, which is closed again after a change.
  change: { hidden: boolean; open: boolean };
  input: { value: string };
  request: (init?: RequestInit) => Promise<Organization>;
  setStatus: (message: string, isError?: boolean) => void;
}

export interface OrganizationSection {
  show: () => Promise<void>;
  submit: () => Promise<void>;
  clear: () => void;
}

export function setupOrganization(controls: OrganizationControls): OrganizationSection {
  const { box, text, note, change, input, request, setStatus } = controls;
  // Raised by every request and by signing out, so that a late answer cannot replace a newer one.
  let latest = 0;

  function clear(): void {
    latest += 1;
    box.hidden = true;
    text.textContent = "";
    note.textContent = "";
    input.value = "";
    change.open = false;
  }

  function render(organization: Organization): void {
    box.hidden = organization.display_name === null;
    change.hidden = false;
    text.textContent = `Organization: ${organization.display_name ?? ""}`;
    // An invitation without an ID is for the default organization.
    note.textContent =
      organization.id === DEFAULT_ID
        ? ""
        : `Its ID is ${organization.id}. Whoever runs the server needs it to invite a moderator to your organization.`;
  }

  async function show(): Promise<void> {
    const load = ++latest;
    try {
      const organization = await request();
      if (load === latest) render(organization);
    } catch (err) {
      if (load !== latest) return;
      // An old name could be wrong now.
      text.textContent = reportFailure("load_organization", err);
      note.textContent = "";
      box.hidden = false;
      change.hidden = true;
    }
  }

  async function submit(): Promise<void> {
    const load = ++latest;
    const body = JSON.stringify({ display_name: input.value.trim() });
    try {
      const organization = await request({ method: "PATCH", body });
      if (load !== latest) return;
      render(organization);
      input.value = "";
      change.open = false;
      setStatus(`Your organization is now called ${organization.display_name ?? ""}`);
    } catch (err) {
      if (load === latest) setStatus(reportFailure("rename_organization", err), true);
    }
  }

  return { show, submit, clear };
}
