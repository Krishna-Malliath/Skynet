import { h, badge } from "./dom.js";

export const DEMO_AI = "Demo AI (fake, no real model call)";

export function head(title, help) {
  return h("div", null, h("h1", { id: "page-title", tabindex: "-1" }, title),
    h("p", { class: "help" }, h("strong", null, "What am I looking at? "), help));
}

// What each role may do (the server enforces it again: this only explains it up front).
export const perms = (me) => ({
  write: me.role === "admin" || me.role === "operator",
  admin: me.role === "admin",
});
export const NEED_WRITE = "Viewers can look but not change anything. Sign in as operator or admin to do this.";
export const NEED_ADMIN = "Only admins can do this. Sign in as an admin (the demo guide lists the logins).";

export const sev = (s) => h("span", { class: "sev-" + s }, s);

const STATUS = {
  draft: ["Draft (not yet sent for review)", ""], pending_approval: ["Waiting for a human to approve", "b-warn"],
  approved: ["Approved", "b-ok"], rejected: ["Rejected", "b-bad"], disabled: ["Switched off", "b-bad"], archived: ["Archived", ""],
  staged: ["Prepared (0%)", "b-info"], canary: ["Small test group", "b-warn"], rolling: ["Wider group", "b-warn"],
  active: ["Protecting everyone", "b-ok"], superseded: ["Replaced by a newer one", ""], aborted: ["Cancelled", "b-bad"],
  rolled_back: ["Rolled back", "b-bad"], killswitch: ["EMERGENCY STOP", "b-bad"],
};
export const statusBadge = (s) => badge((STATUS[s] || [s, ""])[0], (STATUS[s] || [s, ""])[1]);
export const statusText = (s) => (STATUS[s] || [s])[0];

export const who = (label, id, me) =>
  label ? (label.startsWith("ai:") ? `AI rule writer (${DEMO_AI})` : label)
    : id ? (id === me.id ? "you" : "a team member (" + id.slice(0, 8) + ")") : "nobody yet";

export const empty = (text) => h("div", { class: "empty" }, text);
export const loading = () => h("p", { class: "muted", role: "status" }, "Loading...");

// Short, plain-English reading of a rule (best effort; the raw text is always shown next to it).
export function explain(rule, content) {
  if (rule.rule_type === "dns_block") return `Stops devices from looking up the website address ${content.trim()}. Used to cut off known malware or phishing servers.`;
  const m = /SecRule\s+(\S+)\s+"@(\w+)\s+((?:\\"|[^"])*)"/.exec(content);
  const where = m ? (/ARGS|QUERY|BODY|URI/.test(m[1]) ? "the form fields, address and body of a request" : m[1]) : "the request";
  const how = !m ? "Matches a pattern" : m[2] === "contains" ? `Looks for this exact text: ${m[3]}` : m[2] === "rx" ? `Looks for text matching the pattern: ${m[3]}` : `Uses the "${m[2]}" check on: ${m[3]}`;
  const deny = /\b(deny|block|drop)\b/.test(content);
  return `${how}. It looks inside ${where}. ${deny ? "If found, the request is refused with an error (HTTP 403) and never reaches your website." : "If found, the request is flagged."}`;
}

export const REJECT_WHY = {
  duplicate: "Already covered by an existing rule",
  ungrounded: "Not backed by the attack evidence",
  too_broad: "Too broad: could block real visitors",
  matches_legit_traffic: "Would block normal traffic",
  protected: "Touches a protected page",
  unknown_evidence: "Cited evidence that does not exist",
  no_evidence: "Gave no evidence",
  unsupported_by_evidence: "Not supported by the evidence",
  variable_not_allowed: "Looked at a part of the request the AI may not use",
  over_limit: "More ideas than the limit for one run",
  unparseable: "Could not be read as a valid rule",
  too_costly: "Too expensive to check safely",
};
export const rejectText = (k) => REJECT_WHY[k] || (k.startsWith("v:") ? `Failed a safety check (${k.slice(2)})` : k);
