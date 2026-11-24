import { h, clear, modal, toast, fmtTime, action, confirmDialog, badge } from "../dom.js";
import { get, post, api, errorNote, enc } from "../api.js";
import { head, empty, perms, NEED_WRITE, NEED_ADMIN, statusBadge, sev, who, explain, DEMO_AI } from "../common.js";

const EXAMPLE = `SecRule ARGS "@contains union select" "id:@@ID@@,phase:2,deny,status:403,t:none,t:urlDecodeUni,t:lowercase"`;

export default async function (root, ctx, param) {
  const { me } = ctx;
  const can = perms(me);
  const f = { status: "", severity: "", ai: "" };
  const listBox = h("div");

  async function load() {
    clear(listBox);
    const q = new URLSearchParams({ limit: "100" });
    if (f.status) q.set("status", f.status);
    if (f.severity) q.set("severity", f.severity);
    if (f.ai) q.set("is_ai_generated", f.ai);
    let page;
    try { page = await get("/rules?" + q); } catch (e) { listBox.append(errorNote(e)); return; }
    if (!page.items.length) { listBox.append(empty("No rules match. Try clearing the filters, or create a draft.")); return; }
    listBox.append(h("div", { class: "table-wrap" }, h("table", null,
      h("thead", null, h("tr", null, ["Name", "Status", "How serious", "Kind", "Written by", "Updated"].map((c) => h("th", { scope: "col" }, c)))),
      h("tbody", null, page.items.map((r) => {
        const open = () => { location.hash = "#/rules/" + r.id; };
        const link = h("a", { href: "#/rules/" + r.id }, r.name);
        const tr = h("tr", { class: "click" }, h("td", null, link), h("td", null, statusBadge(r.status)), h("td", null, sev(r.severity)),
          h("td", null, r.rule_type === "dns_block" ? "Block a web address" : "Web firewall rule"),
          h("td", null, r.is_ai_generated ? badge("AI", "b-info") : "a person"), h("td", null, fmtTime(r.updated_at)));
        tr.addEventListener("click", (e) => { if (e.target !== link) open(); });
        return tr;
      })))));
  }

  const sel = (label, key, opts) => {
    const s = h("select", { id: "f-" + key }, opts.map(([v, t]) => h("option", { value: v }, t)));
    s.addEventListener("change", () => { f[key] = s.value; load(); });
    return [h("label", { class: "inline", for: "f-" + key }, label), s];
  };
  const create = action("Create a draft rule", { kind: "primary", disabled: !can.write, why: NEED_WRITE, onClick: () => createForm(load) });
  root.append(head("Rules", "Rules are the instructions that tell your firewall what to block. A rule starts as a draft, is sent for review, and only a different human can approve it. Nothing runs until it is rolled out."),
    h("div", { class: "row card" }, sel("Status", "status", [["", "All"], ["draft", "Draft"], ["pending_approval", "Waiting for approval"], ["approved", "Approved"], ["rejected", "Rejected"], ["disabled", "Switched off"]]),
      sel("How serious", "severity", [["", "Any"], ["low", "Low"], ["medium", "Medium"], ["high", "High"], ["critical", "Critical"]]),
      sel("Written by", "ai", [["", "Anyone"], ["true", "AI"], ["false", "People"]]), h("span", { class: "spacer" }), create),
    listBox);
  await load();
  let closeDrawer = null;
  const show = async (id) => {
    if (closeDrawer) closeDrawer();
    closeDrawer = null;
    if (!id) return;
    closeDrawer = await drawer(id, me, can, load, () => { if (location.hash.startsWith("#/rules/")) location.hash = "#/rules"; });
  };
  const onHash = () => { const m = /^#\/rules\/([0-9a-f-]{36})$/.exec(location.hash); show(m ? m[1] : ""); };
  window.addEventListener("hashchange", onHash);
  if (param) show(param);
  return () => { window.removeEventListener("hashchange", onHash); if (closeDrawer) closeDrawer(); };
}

async function drawer(id, me, can, reload, onClose) {
  const body = h("div", null, h("p", { class: "muted" }, "Loading..."));
  let rule, versions;
  try { [rule, versions] = await Promise.all([get("/rules/" + enc(id)), get(`/rules/${enc(id)}/versions`)]); }
  catch (e) { clear(body); body.append(errorNote(e)); }
  const closeBtn = h("button", { type: "button" }, "Close");
  const close = modal(rule ? rule.name : "Rule", body, [closeBtn], { drawer: true });
  const wrap = body.closest(".overlay");
  const obs = new MutationObserver(() => { if (!document.body.contains(wrap)) { obs.disconnect(); onClose(); } });
  obs.observe(document.body, { childList: true });
  closeBtn.addEventListener("click", close);
  if (!rule) return close;
  const cur = rule.current;
  const doAction = async (path, okText, confirmCfg) => {
    if (confirmCfg && !(await confirmDialog(confirmCfg))) return;
    try { await post(`/rules/${enc(id)}/${path}`); toast(okText, "ok"); close(); reload(); } catch (e) { clear(msg); msg.append(errorNote(e)); }
  };
  const msg = h("div");
  const st = rule.status;
  clear(body);
  body.append(
    h("div", { class: "row" }, statusBadge(st), sev(rule.severity), rule.is_ai_generated ? badge(DEMO_AI, "b-info") : null),
    h("h3", null, "What it does, in plain words"), h("p", null, explain(rule, cur.content)),
    h("h3", null, "The rule itself"), h("pre", null, cur.content),
    h("h3", null, "History"),
    h("div", { class: "table-wrap" }, h("table", null, h("thead", null, h("tr", null, ["Version", "Written by", "Why", "When", "Decision"].map((c) => h("th", { scope: "col" }, c)))),
      h("tbody", null, versions.map((v) => h("tr", null, h("td", null, v.version), h("td", null, who(v.author_label, v.changed_by, me)), h("td", null, v.change_reason || "-"), h("td", null, fmtTime(v.created_at)),
        h("td", null, v.approved_at ? "Approved by " + who(null, v.approved_by, me) : v.rejected_at ? "Rejected: " + (v.review_comment || "") : "-")))))),
    msg,
    h("div", { class: "row" },
      st === "draft" ? action("Send for review", { kind: "primary", disabled: !can.write, why: NEED_WRITE, onClick: () => doAction("submit", "Sent for review.") }) : null,
      st === "pending_approval" ? h("a", { class: "btn primary", href: "#/review/" + id }, "Open the review screen") : null,
      st === "approved" ? action("Switch off", { kind: "danger", disabled: !can.admin, why: NEED_ADMIN, onClick: () => doAction("disable", "Rule switched off.", { title: "Switch this rule off?", text: "It stops being included in FUTURE rollouts. Rules already running on your sensors keep running until a new rollout replaces them.", yes: "Switch off", danger: true }) }) : null,
      !["archived"].includes(st) ? action("Archive", { disabled: !can.admin, why: NEED_ADMIN, onClick: () => doAction("archive", "Rule archived.", { title: "Archive this rule?", text: "Archived rules are hidden and can no longer be used. This cannot be undone from this screen.", yes: "Archive", danger: true }) }) : null));
  return close;
}

function createForm(reload) {
  const name = h("input", { id: "n-name", required: true, maxlength: "120" });
  const type = h("select", { id: "n-type" }, h("option", { value: "modsecurity" }, "Web firewall rule (blocks a request pattern)"), h("option", { value: "dns_block" }, "Block a web address (domain)"));
  const sevSel = h("select", { id: "n-sev" }, ["low", "medium", "high", "critical"].map((s) => h("option", { value: s, selected: s === "medium" || null }, s)));
  const cat = h("input", { id: "n-cat", placeholder: "for example sqli" });
  const desc = h("input", { id: "n-desc" });
  const content = h("textarea", { id: "n-content", required: true, spellcheck: "false" });
  const msg = h("div", { "aria-live": "polite" });
  const ex = h("button", { type: "button" }, "Use an example");
  ex.addEventListener("click", () => { content.value = type.value === "dns_block" ? "bad-site.example.org" : EXAMPLE; });
  const save = h("button", { type: "submit", class: "primary" }, "Save draft");
  const cancel = h("button", { type: "button" }, "Cancel");
  const form = h("form", null,
    h("label", { for: "n-name" }, "Name"), name, h("label", { for: "n-type" }, "Kind"), type,
    h("label", { for: "n-sev" }, "How serious is the attack?"), sevSel, h("label", { for: "n-cat" }, "Attack category (optional)"), cat,
    h("label", { for: "n-desc" }, "Short description (optional)"), desc,
    h("label", { for: "n-content" }, "Rule text"), content,
    h("p", { class: "small muted" }, "For firewall rules keep the exact text id:@@ID@@; the system picks the real id. One single SecRule line only."), ex, msg,
    h("div", { class: "modal-actions" }, cancel, save));
  const close = modal("Create a draft rule", form);
  cancel.addEventListener("click", close);
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    clear(msg);
    const body = { name: name.value.trim(), rule_type: type.value, severity: sevSel.value, content: content.value.trim(), description: desc.value.trim() || null, attack_category: cat.value.trim() || null, change_reason: "Created by hand in the demo" };
    try { const r = await api("POST", "/rules", body); toast("Draft saved. Open it to send for review.", "ok"); close(); reload(); location.hash = "#/rules/" + r.id; }
    catch (ex2) { msg.append(errorNote(ex2)); }
  });
}
