import { h } from "./dom.js";
// Talks to the real SKYNET API on the same origin. Token lives in memory and (dev only) in
// sessionStorage so a page reload does not log you out; it is gone when the tab closes.
const KEY = "skynet_dev_token";
let token = null;
try { token = sessionStorage.getItem(KEY); } catch { /* storage blocked: memory only */ }
let onSignedOut = () => {};

export const session = {
  get token() { return token; },
  set(t) { token = t; try { sessionStorage.setItem(KEY, t); } catch { /* ignore */ } },
  clear() { token = null; try { sessionStorage.removeItem(KEY); } catch { /* ignore */ } },
  onSignedOut(fn) { onSignedOut = fn; },
};

export class ApiError extends Error {
  constructor(status, detail, retryAfter) { super(String(status)); this.status = status; this.detail = detail; this.retryAfter = retryAfter; }
}

export async function api(method, path, body, { auth = true } = {}) {
  const headers = { Accept: "application/json" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (auth && token) headers.Authorization = "Bearer " + token;
  let res;
  try {
    res = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  } catch {
    throw new ApiError(0, "network");
  }
  let data = null;
  try { data = await res.json(); } catch { /* empty body */ }
  if (res.status === 401 && auth) { session.clear(); onSignedOut(); }
  if (!res.ok) throw new ApiError(res.status, data && data.detail !== undefined ? data.detail : data, res.headers.get("Retry-After"));
  return data;
}

export const enc = encodeURIComponent; // every id placed into an API path goes through this
export const get = (p) => api("GET", p);
export const post = (p, b) => api("POST", p, b === undefined ? {} : b);

const CODES = {
  directive_not_allowed: "Only one single rule line is allowed (no extra directives).",
  placeholder: "The rule needs the text id:@@ID@@ where the id goes.",
  integrity: "The rule text changed since it was approved.",
};

// Plain-English text for any API failure (returns a string or a list of strings).
export function friendly(err) {
  if (!(err instanceof ApiError)) return ["Something unexpected went wrong in this page."];
  const d = err.detail;
  const text = typeof d === "string" ? d : "";
  if (err.status === 0) return ["Cannot reach the SKYNET server. Is the dev server still running?"];
  if (err.status === 401) return ["Your session ended. Please sign in again."];
  if (err.status === 403) {
    if (/authored any version/i.test(text)) return ["Four-eyes rule: you wrote this rule (or started the AI run that wrote it), so a DIFFERENT admin has to approve it. Sign in as another admin, for example deployer@demo.test."];
    if (/must not have created or authored/i.test(text)) return ["Four-eyes rule: you helped write, approve or stage this rollout, so a DIFFERENT admin has to do this step. The demo guide lists which login to use."];
    if (/another admin may release/i.test(text)) return ["Only a different admin can lift the emergency stop right away."];
    return ["Your role is not allowed to do this. Ask an admin."];
  }
  if (err.status === 404) return ["That item no longer exists."];
  if (err.status === 409) return [text ? text + "." : "That is not possible in the current state. Refresh and try again."];
  if (err.status === 422) {
    const errs = d && Array.isArray(d.errors) ? d.errors : null;
    if (errs) return errs.map((e) => (CODES[e.code] || e.message) + ` (check: ${e.code})`);
    if (Array.isArray(d)) return d.map((e) => (e.loc ? e.loc.slice(1).join(".") + ": " : "") + e.msg);
    return [text || "Some of the entered values are not valid."];
  }
  if (err.status === 429) return [`Too many requests. Wait ${err.retryAfter || "a few"} seconds and try again.`];
  if (err.status === 503) return ["That feature is not available on this server."];
  return ["The server had a problem. Try again."];
}

export const errorNote = (err) => {
  const lines = friendly(err);
  return h("div", { class: "note bad", role: "alert" }, lines.length === 1 ? lines[0] : h("ul", null, lines.map((l) => h("li", null, l))));
};
