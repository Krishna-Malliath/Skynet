import { h, clear, toast, fmtTime, action, badge } from "../dom.js";
import { get, post, api, errorNote, enc } from "../api.js";
import { head, empty, perms, NEED_ADMIN, DEMO_AI, rejectText, statusBadge } from "../common.js";

const isDemo = (m) => String(m).startsWith("demo-fake");

export default async function (root, ctx) {
  const can = perms(ctx.me);
  const out = h("div", { "aria-live": "polite" });
  const settingsBox = h("div");
  const hint = h("div", { "aria-live": "polite" });
  const setHint = (on) => { clear(hint); hint.append(on ? h("p", { class: "note ok" }, "It is on. Press the button below to let it draft rules.") : h("p", { class: "note warn" }, "It is off. Tick the box above, then press the button.")); };
  const history = h("div");

  async function loadSettings() {
    clear(settingsBox);
    if (!can.admin) { settingsBox.append(h("p", { class: "muted" }, "Only admins can switch the AI assistant on or off. " + (ctx.me.role === "viewer" ? "You are a viewer." : ""))); return null; }
    try {
      const s = await get("/orgs/me/ai-settings");
      const box = h("input", { type: "checkbox", id: "ai-on", checked: s.enabled || null });
      box.addEventListener("change", async () => {
        try { await api("PUT", "/orgs/me/ai-settings", { enabled: box.checked }); toast(box.checked ? "AI assistant is on." : "AI assistant is off.", "ok"); setHint(box.checked); loadSettings(); }
        catch (e) { box.checked = !box.checked; settingsBox.append(errorNote(e)); }
      });
      settingsBox.append(h("label", { class: "inline", for: "ai-on" }, box, "Let the AI assistant read recent attack events and draft rules (off by default)"),
        h("p", { class: "small muted" }, `Limits per day: ${s.daily_run_limit} runs. The AI used here is a built-in demo stand-in.`));
      setHint(s.enabled);
      return s;
    } catch (e) { settingsBox.append(errorNote(e)); return null; }
  }
  await loadSettings();

  const go = h("button", { type: "button", class: "primary", disabled: !can.admin || null, title: can.admin ? null : NEED_ADMIN }, "Ask AI to propose rules from the last 24 hours of attacks");
  go.addEventListener("click", async () => {
    go.disabled = true;
    clear(out);
    out.append(h("p", { role: "status" }, "The AI is reading the recent attacks and drafting rules..."));
    const now = Date.now();
    try {
      const run = await post("/ai/rule-runs", { events: { since: new Date(now - 24 * 3600e3).toISOString(), until: new Date(now + 60e3).toISOString() }, max_candidates: 4 });
      await showRun(out, run);
      loadHistory();
    } catch (e) {
      clear(out);
      out.append(e.status === 409 && /disabled/i.test(String(e.detail)) ? h("div", { class: "note warn" }, "The AI assistant is switched off. Turn it on with the checkbox above first.") : errorNote(e));
    } finally { go.disabled = !can.admin; }
  });

  async function loadHistory() {
    clear(history);
    try {
      const runs = await get("/ai/rule-runs?limit=10");
      history.append(h("h2", null, "Earlier runs"), runs.length ? h("ul", null, runs.map((r) => h("li", null, fmtTime(r.created_at), ": ", r.status, `, ${r.accepted} draft(s) kept of ${r.candidates} ideas`, " ", badge(isDemo(r.model_id) ? DEMO_AI : r.model_id, "b-info")))) : empty("No runs yet."));
    } catch { /* history is optional */ }
  }

  root.append(head("AI assistant", "An assistant that reads recent attacks and WRITES DRAFT rules for you. It saves you typing; it never decides anything."),
    h("div", { class: "grid wide" },
      h("section", { class: "card" }, h("h2", null, "What it does"), h("p", null, "It looks at the last day of attacks, finds repeating patterns, and drafts a rule for each. Every draft says which attacks it was based on."),
        h("p", null, "It sees only trimmed attack details (no passwords, emails or your hostnames).")),
      h("section", { class: "card" }, h("h2", null, "What it can NEVER do"),
        h("ul", null, h("li", null, "Approve, switch on or roll out a rule. Only humans do that."), h("li", null, "Change or delete existing rules."), h("li", null, "Browse the internet or run anything on your servers."),
          h("li", null, "Skip the safety checks: drafts that are too broad, unproven or touch protected pages are thrown away.")))),
    h("section", { class: "card" }, h("h2", null, "Turn it on"), settingsBox, hint,
      h("div", { class: "row" }, go, can.admin ? null : h("span", { class: "why" }, NEED_ADMIN))),
    out, h("section", { class: "card" }, history));
  loadHistory();
}

async function showRun(out, run) {
  clear(out);
  const rej = Object.entries(run.rejected || {});
  const rules = await Promise.all(run.rule_ids.map((id) => get("/rules/" + enc(id)).catch(() => null)));
  const card = h("section", { class: "card" }, h("h2", null, "Result of this run"),
    h("p", null, badge(isDemo(run.model_id) ? DEMO_AI : run.model_id, "b-info"), " ", run.status === "succeeded" ? badge("finished", "b-ok") : badge(run.status + (run.error ? ": " + run.error : ""), "b-bad")),
    h("p", null, `The AI had ${run.candidates} idea(s) and ${run.accepted} passed every safety check and became a DRAFT rule.`));
  if (rej.length) card.append(h("h3", null, "Ideas that were thrown away, and why"), h("ul", null, rej.map(([k, n]) => h("li", null, `${n} x ${rejectText(k)}`))));
  out.append(card);
  if (!rules.filter(Boolean).length) { out.append(empty(run.accepted ? "Drafts were created but could not be loaded." : "No drafts this time. If you already ran this, the same ideas are dropped as duplicates.")); return; }
  const list = h("section", { class: "card" }, h("h2", null, "Drafted rules (not active, nobody has approved them)"));
  for (const r of rules.filter(Boolean)) {
    const prov = run.provenance.find((p) => p.rule_id === r.id);
    const why = h("div");
    const showWhy = h("button", { type: "button" }, `Why? Show the ${prov ? prov.source_event_ids.length : 0} attack(s) it is based on`);
    showWhy.addEventListener("click", async () => {
      showWhy.disabled = true;
      for (const eid of (prov ? prov.source_event_ids : []).slice(0, 5)) {
        try { const e = await get("/events/" + enc(eid)); why.append(h("p", { class: "small" }, `${e.attack_type} from `, h("code", null, e.source_ip), " sent: ", h("code", null, e.payload_snippet || "(no text)"))); } catch { /* skip */ }
      }
    });
    list.append(h("div", { class: "card" }, h("div", { class: "row" }, h("strong", null, r.name), statusBadge(r.status), badge("written by AI", "b-info")),
      h("p", { class: "muted" }, r.description || ""), h("pre", null, r.current.content), showWhy, why,
      h("div", { class: "row" }, h("a", { href: "#/rules/" + r.id }, "Open the rule"), r.status === "draft" ? h("span", { class: "small muted" }, "Next: send it for review from the rule page.") : null)));
  }
  out.append(list);
}
