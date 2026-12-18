// Vigil Moderator Console & Transparent User View (MIT-0)
// Source TypeScript; precompiled to web/dist/app.js for zero-Node embedding in vigil-server.

interface DeviceSummary {
  id: string;
  user_id: string;
  name: string;
  platform: string;
  protection_tier: string;
  deadman_state: string;
  active_policy_version: number;
  last_heartbeat_at: number | null;
  last_heartbeat_seq: number;
}

interface AccessRequestSummary {
  id: string;
  device_id: string;
  user_id: string;
  requested_scope: string;
  requested_ttl_s: number;
  user_reason: string;
  status: string;
  created_at: number;
}

interface EventSummary {
  id: string;
  device_id: string;
  severity: string;
  kind: string;
  event_ts: number;
  metadata_json: string;
}

interface DashboardResponse {
  moderator_id: string;
  devices: DeviceSummary[];
  pending_requests: AccessRequestSummary[];
  recent_events: EventSummary[];
}

interface UserPortalSummary {
  user_id: string;
  display_name: string;
  status: string;
  devices: DeviceSummary[];
  active_policy_version: number | null;
  active_policy_summary: unknown;
  recent_requests: AccessRequestSummary[];
}

let sessionToken = localStorage.getItem("vigil_mod_token") ?? "";

function byId<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) {
    throw new Error(`Missing DOM element #${id}`);
  }
  return el as T;
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function formatTs(ts: number | null): string {
  if (!ts) return "never";
  return new Date(ts * 1000).toISOString().replace("T", " ").slice(0, 19) + "Z";
}

function tierBadgeClass(tier: string): string {
  if (tier === "TIER_2_HARDENED") return "badge badge-ok";
  if (tier === "TIER_1_STANDARD") return "badge badge-warn";
  return "badge badge-danger";
}

function stateBadgeClass(state: string): string {
  if (state === "healthy") return "badge badge-ok";
  if (state === "travel") return "badge badge-info";
  if (state === "degraded") return "badge badge-warn";
  if (state === "unenrolled") return "badge badge-muted";
  return "badge badge-danger";
}

async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers ?? {});
  if (!headers.has("Content-Type") && init.body) {
    headers.set("Content-Type", "application/json");
  }
  if (sessionToken) {
    headers.set("Authorization", `Bearer ${sessionToken}`);
  }
  const resp = await fetch(path, { ...init, headers });
  const text = await resp.text();
  if (!resp.ok) {
    throw new Error(`${resp.status} ${resp.statusText}: ${text}`);
  }
  return text ? (JSON.parse(text) as T) : ({} as T);
}

function setStatus(msg: string, isError = false): void {
  const banner = byId<HTMLDivElement>("status-banner");
  banner.textContent = msg;
  banner.className = isError ? "banner banner-error" : "banner banner-ok";
}

async function loadDashboard(): Promise<void> {
  try {
    const data = await apiFetch<DashboardResponse>("/api/v1/mod/dashboard");
    renderDevices(data.devices);
    renderRequests(data.pending_requests);
    renderEvents(data.recent_events);
    setStatus(`Connected as moderator ${data.moderator_id}`);
  } catch (err) {
    setStatus(`Sign in to load Moderator Console (${String(err)})`, true);
  }
}

function renderDevices(devices: DeviceSummary[]): void {
  const tbody = byId<HTMLTableSectionElement>("devices-tbody");
  if (devices.length === 0) {
    tbody.innerHTML = `<tr><td colspan="7" class="muted">No devices enrolled yet.</td></tr>`;
    return;
  }
  tbody.innerHTML = devices
    .map(
      (d) => `
      <tr>
        <td><code>${escapeHtml(d.id)}</code></td>
        <td>${escapeHtml(d.name)} <span class="muted">(${escapeHtml(d.platform)})</span></td>
        <td><code>${escapeHtml(d.user_id)}</code></td>
        <td><span class="${tierBadgeClass(d.protection_tier)}">${escapeHtml(d.protection_tier)}</span></td>
        <td><span class="${stateBadgeClass(d.deadman_state)}">${escapeHtml(d.deadman_state)}</span></td>
        <td>v${d.active_policy_version}</td>
        <td>${formatTs(d.last_heartbeat_at)} (#${d.last_heartbeat_seq})</td>
      </tr>`
    )
    .join("");
}

function renderRequests(requests: AccessRequestSummary[]): void {
  const list = byId<HTMLDivElement>("requests-list");
  if (requests.length === 0) {
    list.innerHTML = `<p class="muted">No pending access requests.</p>`;
    return;
  }
  list.innerHTML = requests
    .map(
      (r) => `
      <div class="card-row">
        <div>
          <strong>${escapeHtml(r.requested_scope)}</strong>
          <span class="muted">for ${r.requested_ttl_s}s on <code>${escapeHtml(r.device_id)}</code></span>
          <p>${escapeHtml(r.user_reason)}</p>
        </div>
        <div class="actions">
          <button data-deny-id="${escapeHtml(r.id)}" class="btn btn-danger">Deny</button>
        </div>
      </div>`
    )
    .join("");

  list.querySelectorAll<HTMLButtonElement>("button[data-deny-id]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = btn.dataset.denyId;
      if (!id) return;
      try {
        await apiFetch(`/api/v1/mod/requests/${encodeURIComponent(id)}/resolve`, {
          method: "POST",
          body: JSON.stringify({ approve: false }),
        });
        setStatus(`Denied access request ${id}`);
        await loadDashboard();
      } catch (err) {
        setStatus(`Failed to deny request: ${String(err)}`, true);
      }
    });
  });
}

function renderEvents(events: EventSummary[]): void {
  const tbody = byId<HTMLTableSectionElement>("events-tbody");
  if (events.length === 0) {
    tbody.innerHTML = `<tr><td colspan="5" class="muted">No tamper or telemetry events recorded.</td></tr>`;
    return;
  }
  tbody.innerHTML = events
    .map(
      (e) => `
      <tr>
        <td>${formatTs(e.event_ts)}</td>
        <td><code>${escapeHtml(e.device_id)}</code></td>
        <td><span class="badge ${e.severity === "CRITICAL_DEADMAN" || e.severity === "HIGH_TAMPER" ? "badge-danger" : "badge-info"}">${escapeHtml(e.severity)}</span></td>
        <td><code>${escapeHtml(e.kind)}</code></td>
        <td><code>${escapeHtml(e.metadata_json)}</code></td>
      </tr>`
    )
    .join("");
}

async function handleLogin(ev: Event): Promise<void> {
  ev.preventDefault();
  const email = byId<HTMLInputElement>("login-email").value.trim();
  const password = byId<HTMLInputElement>("login-password").value;
  try {
    const res = await apiFetch<{ token: string; moderator_id: string }>("/api/v1/mod/login", {
      method: "POST",
      body: JSON.stringify({ email, password }),
    });
    sessionToken = res.token;
    localStorage.setItem("vigil_mod_token", sessionToken);
    setStatus(`Signed in as ${res.moderator_id}`);
    await loadDashboard();
  } catch (err) {
    setStatus(`Login failed: ${String(err)}`, true);
  }
}

async function handleOfflineCalc(ev: Event): Promise<void> {
  ev.preventDefault();
  const deviceId = byId<HTMLInputElement>("offline-device-id").value.trim();
  const challenge = byId<HTMLInputElement>("offline-challenge").value.trim();
  const action = byId<HTMLSelectElement>("offline-action").value;
  try {
    const res = await apiFetch<{ response_code: string; action: string }>(
      `/api/v1/mod/devices/${encodeURIComponent(deviceId)}/offline-code`,
      {
        method: "POST",
        body: JSON.stringify({ challenge, action }),
      }
    );
    byId<HTMLElement>("offline-result").textContent = `${res.response_code} (${res.action})`;
    setStatus(`Generated offline code for ${deviceId}`);
  } catch (err) {
    setStatus(`Offline code error: ${String(err)}`, true);
  }
}

async function handleUserSummary(ev: Event): Promise<void> {
  ev.preventDefault();
  const userId = byId<HTMLInputElement>("user-portal-id").value.trim();
  if (!userId) return;
  try {
    const summary = await apiFetch<UserPortalSummary>(
      `/api/v1/user/${encodeURIComponent(userId)}/summary`
    );
    byId<HTMLPreElement>("user-portal-output").textContent = JSON.stringify(summary, null, 2);
    setStatus(`Loaded transparent accountability summary for ${summary.display_name}`);
  } catch (err) {
    setStatus(`Could not load user summary: ${String(err)}`, true);
  }
}

function setupTabs(): void {
  const buttons = document.querySelectorAll<HTMLButtonElement>("[data-tab]");
  buttons.forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.dataset.tab;
      buttons.forEach((b) => b.classList.toggle("active", b === btn));
      document.querySelectorAll<HTMLElement>("[data-panel]").forEach((panel) => {
        panel.hidden = panel.dataset.panel !== target;
      });
    });
  });
}

window.addEventListener("DOMContentLoaded", () => {
  setupTabs();
  byId<HTMLFormElement>("login-form").addEventListener("submit", (e) => void handleLogin(e));
  byId<HTMLFormElement>("offline-form").addEventListener("submit", (e) => void handleOfflineCalc(e));
  byId<HTMLFormElement>("user-portal-form").addEventListener(
    "submit",
    (e) => void handleUserSummary(e)
  );
  byId<HTMLButtonElement>("refresh-btn").addEventListener("click", () => void loadDashboard());
  if (sessionToken) {
    void loadDashboard();
  }
});
