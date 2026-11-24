import { h, clear, toast, fmtTime, badge, confirmDialog } from "../dom.js";
import { get, post, errorNote, enc } from "../api.js";
import { head, empty, perms, NEED_ADMIN, statusBadge, sev, who, explain, DEMO_AI } from "../common.js";

export default async function (root, ctx, id) {
  const { me } = ctx;
  if (!id) return queue(root, me);
  let rule, runs;
  try {
    rule = await get("/rules/" + enc(id));
    runs = await get("/ai/rule-runs?limit=100").catch(() => []);
  } catch (e) { root.append(head("Review", "Read the rule, check the evidence, then decide."), errorNote(e)); return; }
  const cur = rule.current;
  const run = runs.find((r) => r.rule_ids.includes(id));
  const detail = run ? await get("/ai/rule-runs/" + enc(run.id)).catch(() => null) : null;
  const prov = detail ? detail.provenance.find((p) => p.rule_id === id) : null;
  const can = perms(me);
  const iStartedIt = run && run.user_id === me.id;
  const iWroteIt = cur.changed_by === me.id || rule.created_by_user === me.id;
  const pending = rule.status === "pending_approval";

  const evid = h("tbody");
  const evBox = h("div", { class: "table-wrap" }, h("table", null, h("thead", null, h("tr", null, ["Attack", "From", "What it sent", "Outcome"].map((c) => h("th", { scope: "col" }, c)))), evid));
  (async () => {
    for (const eid of (prov ? prov.source_event_ids : []).slice(0, 8)) {
      try { const e = await get("/events/" + enc(eid)); evid.append(h("tr", null, h("td", null, e.attack_type.replace("_", " "), " ", sev(e.severity)), h("td", null, h("code", null, e.source_ip)), h("td", { class: "break" }, h("code", null, e.payload_snippet || "(nothing)")), h("td", null, e.action_taken))); } catch { /* skip */ }
    }
  })();

  const why = !pending ? "This rule is not waiting for approval (its status is: " + rule.status + ")."
    : !can.admin ? NEED_ADMIN
    : (iStartedIt || iWroteIt) ? "Four-eyes rule: you " + (iStartedIt ? "started the AI run that wrote" : "wrote") + " this rule, so a different admin must approve it. Sign out and use deployer@demo.test."
    : "";
  const read = h("input", { type: "checkbox", id: "read-it", disabled: why ? true : null });
  const comment = h("textarea", { id: "comment", "aria-describedby": "comment-help", rows: "3", disabled: !pending || !can.admin ? true : null });
  const ok = h("button", { type: "button", class: "primary", disabled: true }, "Approve this rule");
  const no = h("button", { type: "button", class: "danger", disabled: !pending || !can.admin }, "Reject");
  const msg = h("div", { "aria-live": "polite" });
  const sync = () => { ok.disabled = !!why || !read.checked; };
  read.addEventListener("change", sync);
  ok.addEventListener("click", async () => {
    if (!(await confirmDialog({ title: "Approve this rule?", text: "Approval does NOT turn it on. It makes the rule eligible for a staged rollout, which a different person still has to start.", yes: "Approve" }))) return;
    clear(msg);
    try { await post(`/rules/${enc(id)}/approve`, { version: cur.version, content_sha256: cur.content_sha256 }); toast("Approved. It can now be rolled out.", "ok"); location.hash = "#/review"; }
    catch (e) { msg.append(errorNote(e)); }
  });
  no.addEventListener("click", async () => {
    clear(msg);
    if (!comment.value.trim()) { msg.append(h("div", { class: "note warn", role: "alert" }, "Please write a short reason in the comment box. It helps whoever writes the next version.")); comment.focus(); return; }
    try { await post(`/rules/${enc(id)}/reject`, { comment: comment.value.trim() }); toast("Rejected with your comment.", "ok"); location.hash = "#/review"; }
    catch (e) { msg.append(errorNote(e)); }
  });

  root.append(head("Review: " + rule.name, "This is the human checkpoint. SKYNET's AI can only draft rules; nothing goes live until a person reads it like this and approves it."),
    h("p", null, h("a", { href: "#/review" }, "Back to the review list")),
    h("div", { class: "row" }, statusBadge(rule.status), sev(rule.severity), rule.is_ai_generated ? badge(DEMO_AI, "b-info") : null),
    h("div", { class: "grid wide" },
      h("section", { class: "card" }, h("h2", null, "The rule (exact text)"), h("pre", null, cur.content), h("p", { class: "small muted" }, "Version " + cur.version + ", fingerprint " + cur.content_sha256.slice(0, 12) + "... Approval is tied to exactly this text.")),
      h("section", { class: "card" }, h("h2", null, "In plain English"), h("p", null, explain(rule, cur.content)), rule.description ? h("p", { class: "muted" }, rule.description) : null)),
    h("section", { class: "card" }, h("h2", null, "Evidence: the attacks this rule is based on"),
      prov ? [evBox, h("p", { class: "small muted" }, `Showing up to 8 of ${prov.source_event_ids.length} cited attacks.`)] : empty(rule.is_ai_generated ? "No evidence is stored for this rule." : "A person wrote this rule, so there is no AI evidence list.")),
    h("section", { class: "card" }, h("h2", null, "Who did what"),
      h("ul", null, h("li", null, "Written by: ", who(cur.author_label, cur.changed_by, me)), run ? h("li", null, "AI run started by: ", who(null, run.user_id, me), " (", fmtTime(run.created_at), ")") : null,
        h("li", null, "Reason: ", cur.change_reason || "-"), h("li", null, "Approved by: ", who(null, cur.approved_by, me)),
        cur.rejected_at ? h("li", null, "Rejected: ", cur.review_comment || "") : null)),
    h("section", { class: "card" }, h("h2", null, "Your decision"),
      why ? h("div", { class: "note info" }, why) : null,
      h("label", { class: "inline", for: "read-it" }, read, "I read the rule and the evidence above"),
      h("label", { for: "comment" }, "Comment (required if you reject)"), h("p", { id: "comment-help", class: "small muted" }, "Say in a sentence why, for example: too broad, or looks right."), comment,
      h("div", { class: "row" }, ok, no), msg));
}

async function queue(root, me) {
  root.append(head("Review", "Rules waiting for a human decision. Open one to read it, see the evidence and approve or reject it."));
  const box = h("div");
  root.append(box);
  try {
    const [pend, drafts] = await Promise.all([get("/rules?status=pending_approval&limit=100"), get("/rules?status=draft&limit=100")]);
    const row = (r) => h("tr", null, h("td", null, h("a", { href: "#/review/" + r.id }, r.name)), h("td", null, sev(r.severity)), h("td", null, r.is_ai_generated ? "AI" : "a person"), h("td", null, fmtTime(r.updated_at)));
    const tbl = (rows) => h("div", { class: "table-wrap" }, h("table", null, h("thead", null, h("tr", null, ["Rule", "How serious", "Written by", "Updated"].map((c) => h("th", { scope: "col" }, c)))), h("tbody", null, rows.map(row))));
    box.append(h("section", { class: "card" }, h("h2", null, "Waiting for approval (" + pend.items.length + ")"), pend.items.length ? tbl(pend.items) : empty("Nothing is waiting. Ask the AI assistant for drafts, or send a draft for review from the Rules page.")),
      h("section", { class: "card" }, h("h2", null, "Drafts not yet sent for review (" + drafts.items.length + ")"), drafts.items.length ? tbl(drafts.items) : empty("No drafts."),
        h("p", { class: "small muted" }, "Open a draft on the Rules page and press Send for review.")));
  } catch (e) { box.append(errorNote(e)); }
}
