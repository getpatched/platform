const message = document.querySelector("#account-message");
const signedOut = document.querySelector("#signed-out");
const signedIn = document.querySelector("#signed-in");
const eligiblePanel = document.querySelector("#eligible-panel");
const notEligiblePanel = document.querySelector("#not-eligible-panel");
const deviceList = document.querySelector("#device-list");
const deviceCount = document.querySelector("#device-count");
const deviceError = document.querySelector("#device-error");
const tokenReveal = document.querySelector("#one-time-token");
const devicesHeading = document.querySelector("#devices-title");
const authLine = document.querySelector("#auth-line");
const EARLY_BINARY_LICENSE_ID = "LicenseRef-GetPatched-Early-Binary-1.2";

function setMessage(text, kind = "info") {
  message.textContent = text;
  message.dataset.kind = kind;
  message.hidden = !text;
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    credentials: "same-origin",
    cache: "no-store",
    ...options,
    headers: { accept: "application/json", ...(options.body ? { "content-type": "application/json" } : {}), ...options.headers },
  });
  let body = {};
  try { body = await response.json(); } catch { /* Keep the transport error generic. */ }
  if (!response.ok) {
    const error = new Error(body.error || `Request failed (${response.status})`);
    error.status = response.status;
    throw error;
  }
  return body;
}

function formatDate(value) {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "unknown" : new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeZone: "UTC" }).format(date);
}

const SIGN_IN_PROBLEMS = {
  cancelled: "GitHub sign-in was cancelled. You can try again below.",
  expired: "That sign-in attempt expired or was already used. Please sign in again.",
  failed: "GitHub sign-in could not be completed. Please try again.",
  unavailable: "GitHub sign-in is temporarily unavailable. Please try again later.",
};

function dismissToken() {
  authLine.textContent = "";
  tokenReveal.hidden = true;
}

function showSignedOut(text, kind) {
  signedIn.hidden = true;
  signedOut.hidden = false;
  dismissToken();
  deviceList.replaceChildren();
  setMessage(text, kind);
}

function showError(error) {
  if (error.status === 401) {
    // A new credential is shown only once, so keep it until the person dismisses it.
    if (tokenReveal.hidden) {
      showSignedOut("Your session has ended. Sign in again to manage device credentials.", "error");
      return;
    }
    error = new Error("Your session has ended. Store the new credential above, then reload the page to sign in again.");
  }
  deviceError.hidden = false;
  deviceError.textContent = error.message || "Device credentials could not be loaded.";
}

function renderDevices(devices) {
  deviceList.replaceChildren();
  const now = Date.now();
  const active = devices.filter((device) => !device.revoked_at && Number.isFinite(Date.parse(device.expires_at)) && Date.parse(device.expires_at) > now).length;
  deviceCount.textContent = `${active} active / ${devices.length} total`;
  if (devices.length === 0) {
    const empty = document.createElement("p");
    empty.className = "empty-devices";
    empty.textContent = "No machines have credentials yet. Create one for each Ubuntu host that needs early package access.";
    deviceList.append(empty);
    return;
  }
  for (const device of devices) {
    const row = document.createElement("div");
    row.className = "device-row";
    const name = document.createElement("div");
    name.className = "device-name";
    name.textContent = device.label;
    const meta = document.createElement("span");
    meta.className = "device-meta";
    meta.textContent = `Created ${formatDate(device.created_at)} · Expires ${formatDate(device.expires_at)}`;
    name.append(meta);
    const state = document.createElement("span");
    const expired = !device.revoked_at && !(Number.isFinite(Date.parse(device.expires_at)) && Date.parse(device.expires_at) > now);
    state.className = `device-state${device.revoked_at || expired ? " is-revoked" : ""}`;
    state.textContent = device.revoked_at ? `REVOKED ${formatDate(device.revoked_at)}` : expired ? `EXPIRED ${formatDate(device.expires_at)}` : "ACTIVE";
    row.append(name, state);
    if (!device.revoked_at && !expired) {
      const revoke = document.createElement("button");
      revoke.className = "revoke-button";
      revoke.type = "button";
      revoke.textContent = "Revoke";
      revoke.setAttribute("aria-label", `Revoke credential for ${device.label}`);
      revoke.addEventListener("click", async () => {
        if (!window.confirm(`Revoke the credential for “${device.label}”? That machine will lose sponsor-period access.`)) return;
        revoke.disabled = true;
        try {
          await api(`/api/device-tokens/${device.id}/revoke`, { method: "POST" });
        } catch (error) {
          revoke.disabled = false;
          showError(error);
          return;
        }
        // The credential is revoked now, even if the refreshed list cannot load.
        device.revoked_at = new Date().toISOString();
        renderDevices(devices);
        setMessage(`Credential for ${device.label} was revoked.`, "success");
        devicesHeading.focus();
        await refreshDevices();
      });
      row.append(revoke);
    }
    deviceList.append(row);
  }
}

async function refreshDevices() {
  deviceError.hidden = true;
  try {
    const result = await api("/api/device-tokens");
    renderDevices(result.devices);
  } catch (error) {
    if (deviceCount.textContent === "Loading…") deviceCount.textContent = "Unavailable";
    showError(error.status === 401 ? error : new Error(tokenReveal.hidden
      ? "The machine list could not be refreshed. Reload the page to try again."
      : "The machine list could not be refreshed. Store the new credential above before you reload the page."));
  }
}

function showTokenOnce(token) {
  authLine.textContent = `machine early.getpatched.dev login apt password ${token}`;
  tokenReveal.hidden = false;
  tokenReveal.focus();
}

async function start() {
  const address = new URL(window.location.href);
  const problem = SIGN_IN_PROBLEMS[address.searchParams.get("signin")];
  if (address.searchParams.has("signin")) window.history.replaceState(null, "", address.pathname);
  let user;
  try {
    user = await api("/api/me");
  } catch (error) {
    signedIn.hidden = true;
    if (error.status === 401) {
      showSignedOut(problem || "You are signed out. Sign in with GitHub to check sponsor eligibility.", problem ? "error" : "info");
    } else if (error.status === 503) {
      signedOut.hidden = true;
      setMessage("GitHub sign-in is not configured yet. The public catalogue and package sources remain available.", "error");
    } else {
      signedOut.hidden = true;
      setMessage("Your account status could not be loaded. Try reloading this page.", "error");
    }
    return;
  }

  signedOut.hidden = true;
  signedIn.hidden = false;
  document.querySelector("#github-login").textContent = `@${user.github_login}`;
  eligiblePanel.hidden = false;
  showEligibility(user);
  await refreshDevices();
}

function showEligibility(user) {
  if (user.sponsorship === "eligible") {
    notEligiblePanel.hidden = true;
    document.querySelector("#device-form").hidden = false;
    document.querySelector("#sponsor-status").textContent = "An active GitHub Sponsors sponsorship is confirmed. Every tier is eligible, and device credentials are checked against current sponsor status when used.";
    setMessage("Sponsor status verified. Manage credentials for your machines below.", "success");
    return;
  }

  document.querySelector("#device-form").hidden = true;
  tokenReveal.hidden = true;
  notEligiblePanel.hidden = false;
  const statusCopy = document.querySelector("#sponsor-status");
  if (user.sponsorship === "unavailable") {
    statusCopy.textContent = "Sponsor status could not be verified right now.";
    document.querySelector("#eligibility-title").textContent = "Sponsor access is temporarily unavailable";
    document.querySelector("#eligibility-copy").textContent = "The current GitHub Sponsors eligibility snapshot is missing or expired. Try again later; no device access will be granted until status can be verified.";
    document.querySelector("#sponsor-link").hidden = true;
    setMessage("Sponsor eligibility is temporarily unavailable.", "error");
  } else {
    statusCopy.textContent = "No active GitHub Sponsors sponsorship was found for this account.";
    document.querySelector("#eligibility-title").textContent = "Sponsor access is not active";
    document.querySelector("#eligibility-copy").textContent = "Public source and build instructions remain available under MIT for GetPatched-authored material. Every active individual GitHub Sponsors tier qualifies, with no tier allowlist or minimum amount. Organization sponsorships are not yet supported because they cannot be securely mapped to one GitHub user; organization membership alone never grants access.";
    document.querySelector("#sponsor-link").hidden = false;
    setMessage("Signed in. Sponsor access is not active for this account.");
  }
}

document.querySelector("#device-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = document.querySelector("#create-device");
  const label = document.querySelector("#device-label").value.trim();
  button.disabled = true;
  deviceError.hidden = true;
  try {
    const result = await api("/api/device-tokens", { method: "POST", body: JSON.stringify({ label, earlyBinaryLicenseId: EARLY_BINARY_LICENSE_ID }) });
    showTokenOnce(result.token);
    document.querySelector("#device-label").value = "";
    setMessage("Credential created. Copy and store it now; it will not be shown again.", "success");
    await refreshDevices();
  } catch (error) {
    showError(error);
    if (error.status === 403 || error.status === 503) setMessage(error.message, "error");
  } finally { button.disabled = false; }
});

document.querySelector("#copy-token").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(authLine.textContent);
    setMessage("APT auth.conf line copied to your clipboard.", "success");
  } catch {
    setMessage("Clipboard access was denied. Select and copy the displayed line manually.", "error");
  }
});

document.querySelector("#dismiss-token").addEventListener("click", () => {
  dismissToken();
  devicesHeading.focus();
});

document.querySelector("#sign-out").addEventListener("click", async (event) => {
  const button = event.currentTarget;
  button.disabled = true;
  try {
    await api("/api/logout", { method: "POST" });
    window.location.reload();
  } catch (error) {
    setMessage(error.message || "Sign-out failed. Please retry.", "error");
    button.disabled = false;
  }
});

start();
