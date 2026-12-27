// HARNESS NEXUS API client. Uses same-origin cookies, CSRF double-submit and
// optional workspace selector header. Never stores credentials in web storage.

let csrfToken = "";
let workspaceId = "";
let unauthorizedHandler = null;

export function setCsrfToken(value) {
  csrfToken = value || "";
}

export function setActiveWorkspace(value) {
  workspaceId = value || "";
}

export function setUnauthorizedHandler(handler) {
  unauthorizedHandler = handler;
}

export function errorMessage(error) {
  if (!error) return "Unknown error";
  if (error.message) return error.message;
  return String(error);
}

export async function api(path, options = {}) {
  const method = (options.method || "GET").toUpperCase();
  const headers = { Accept: "application/json" };
  if (options.body !== undefined) headers["Content-Type"] = "application/json";
  if (method !== "GET" && method !== "HEAD" && csrfToken) {
    headers["X-CSRF-Token"] = csrfToken;
  }
  if (workspaceId) headers["X-Workspace-ID"] = workspaceId;

  let response;
  try {
    response = await fetch(`/api/v1${path}`, {
      method,
      headers,
      credentials: "same-origin",
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
    });
  } catch (_networkError) {
    const error = new Error("The local Nexus server is unreachable. Check that it is running.");
    error.code = "network_error";
    error.status = 0;
    throw error;
  }

  if (response.status === 204) return null;

  let payload = null;
  try {
    payload = await response.json();
  } catch (_parseError) {
    payload = null;
  }

  if (!response.ok) {
    const detail = payload && payload.error ? payload.error : {};
    const error = new Error(detail.message || `Request failed with status ${response.status}`);
    error.status = response.status;
    error.code = detail.code || "request_failed";
    error.fields = detail.fields || {};
    error.requestId = detail.requestId || "";
    if (response.status === 401 && !options.skipAuthRedirect) {
      if (typeof unauthorizedHandler === "function") unauthorizedHandler(error);
    }
    throw error;
  }

  return payload ? payload.data : null;
}

export function queryString(params) {
  const search = new URLSearchParams();
  Object.entries(params || {}).forEach(([key, value]) => {
    if (value !== undefined && value !== null && value !== "") search.set(key, String(value));
  });
  const text = search.toString();
  return text ? `?${text}` : "";
}
