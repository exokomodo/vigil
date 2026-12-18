// Compiled from web/src/app.ts (MIT-0)
let sessionToken = localStorage.getItem("vigil_mod_token") ?? "";

function byId(id) {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing DOM element #${id}`);
  return el;
}

function escapeHtml(text) {
  return String(text)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function formatTs(ts) {
  if (!ts) return "never";
  return new Date(ts * 1000).toISOString().replace("T", " ").slice(0, 19) + "Z";
}

function tierBadgeClass(tier) {
  if (tier === "TIER_2_HARDENED") return "badge badge-ok";
  if (tier === "TIER_1_STANDARD") return "badge badge-warn";
  return "badge badge-danger";
}

function stateBadgeClass(state) {
  if (state === "healthy") return "badge badge-ok";
  if (state === "travel") return "badge badge-info";
  if (state === "degraded") return "badge badge-warn";
  if (state === "unenrolled") return "badge badge-muted";
  return "badge badge-danger";
}

async function apiFetch(path, init = {}) {
  const headers = new Headers(init.headers ?? {});
  if (!headers.has("Content-Type") && init.body) {
    headers.set("Content-Type", "application/json");
  }
  if (sessionToken) {
    headers.set("Authorization", `Bearer ${sessionToken}`);
  }
  const resp = await fetch(path, { ...init, headers });
  const text = await resp.text();
  if (!resp.ok) throw new Error(`${resp.status} ${resp.statusText}: ${text}`);
  return text ? JSON.parse(text) : {};
}

function setStatus(msg, isError = false) {
  const banner = byId("status-banner");
  banner.textContent = msg;
  banner.className = isError ? "banner banner-error" : "banner banner-ok";
}

async function loadDashboard() {
  try {
    const data = await apiFetch("/api/v1/mod/dashboard");
    renderDevices(data.devices);
    renderRequests(data.pending_requests);
    renderEvents(data.recent_events);
    setStatus(`Connected as moderator ${data.moderator_id}`);
  } catch (err) {
    setStatus(`Sign in to load Moderator Console (${String(err)})`, true);
  }
}

function renderDevices(devices) {
  const tbody = byId("devices-tbody");
  if (!devices.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="muted">No devices enrolled yet.</td></tr>`;
    return;
  }
  tbody.innerHTML = devices
    .map(
      (d) => `<tr>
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

function renderRequests(requests) {
  const list = byId("requests-list");
  if (!requests.length) {
    list.innerHTML = `<p class="muted">No pending access requests.</p>`;
    return;
  }
  list.innerHTML = requests
    .map(
      (r) => `<div class="card-row">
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

  list.querySelectorAll("button[data-deny-id]").forEach((btn) => {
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

function renderEvents(events) {
  const tbody = byId("events-tbody");
  if (!events.length) {
    tbody.innerHTML = `<tr><td colspan="5" class="muted">No tamper or telemetry events recorded.</td></tr>`;
    return;
  }
  tbody.innerHTML = events
    .map(
      (e) => `<tr>
        <td>${formatTs(e.event_ts)}</td>
        <td><code>${escapeHtml(e.device_id)}</code></td>
        <td><span class="badge ${e.severity === "CRITICAL_DEADMAN" || e.severity === "HIGH_TAMPER" ? "badge-danger" : "badge-info"}">${escapeHtml(e.severity)}</span></td>
        <td><code>${escapeHtml(e.kind)}</code></td>
        <td><code>${escapeHtml(e.metadata_json)}</code></td>
      </tr>`
    )
    .join("");
}

async function handleLogin(ev) {
  ev.preventDefault();
  const email = byId("login-email").value.trim();
  const password = byId("login-password").value;
  try {
    const res = await apiFetch("/api/v1/mod/login", {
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

async function handleOfflineCalc(ev) {
  ev.preventDefault();
  const deviceId = byId("offline-device-id").value.trim();
  const challenge = byId("offline-challenge").value.trim();
  const action = byId("offline-action").value;
  try {
    const res = await apiFetch(`/api/v1/mod/devices/${encodeURIComponent(deviceId)}/offline-code`, {
      method: "POST",
      body: JSON.stringify({ challenge, action }),
    });
    byId("offline-result").textContent = `${res.response_code} (${res.action})`;
    setStatus(`Generated offline code for ${deviceId}`);
  } catch (err) {
    setStatus(`Offline code error: ${String(err)}`, true);
  }
}

async function handleUserSummary(ev) {
  ev.preventDefault();
  const userId = byId("user-portal-id").value.trim();
  if (!userId) return;
  try {
    const summary = await apiFetch(`/api/v1/user/${encodeURIComponent(userId)}/summary`);
    byId("user-portal-output").textContent = JSON.stringify(summary, null, 2);
    setStatus(`Loaded transparent accountability summary for ${summary.display_name}`);
  } catch (err) {
    setStatus(`Could not load user summary: ${String(err)}`, true);
  }
}

function setupTabs() {
  const buttons = document.querySelectorAll("[data-tab]");
  buttons.forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.dataset.tab;
      buttons.forEach((b) => b.classList.toggle("active", b === btn));
      document.querySelectorAll("[data-panel]").forEach((panel) => {
        panel.hidden = panel.dataset.panel !== target;
      });
    });
  });
}

window.addEventListener("DOMContentLoaded", () => {
  setupTabs();
  byId("login-form").addEventListener("submit", (e) => void handleLogin(e));
  byId("offline-form").addEventListener("submit", (e) => void handleOfflineCalc(e));
  byId("user-portal-form").addEventListener("submit", (e) => void handleUserSummary(e));
  byId("refresh-btn").addEventListener("click", () => void loadDashboard());
  if (sessionToken) void loadDashboard();
});
