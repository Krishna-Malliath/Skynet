import { h, clear, toast, fmtTime, action, confirmDialog, tip } from "../dom.js";
import { get, post, errorNote, enc } from "../api.js";
import { head, empty, perms, NEED_ADMIN, statusBadge, statusText, sev } from "../common.js";

const ORDER = ["staged", "canary", "rolling", "active"];
const STEPS = [["Prepared", "nobody yet", "0%"], ["Small test group", "a few sensors", "5%"], ["Wider group", "a quarter of sensors", "25%"], ["Everyone", "all sensors", "100%"]];
const NEXT = {
  staged: ["Start the small test group?", "The signed rules start going to about 5% of your sensors (the test group). The rest keep their current rules. You can still roll back."],
  canary: ["Widen to about a quarter of sensors?", "Only do this if the test group applied the rules without problems."],
  rolling: ["Roll out to everyone?", "Every sensor will pick up these rules and the previous rule set is replaced. You can still roll back afterwards."],
};

export default async function (root, ctx) {
  const can = perms(ctx.me);
  const box = h("div");
  root.append(head("Rollout", "Approved rules do nothing until they are rolled out. Here a signed bundle goes to a small test group first, then wider, then everyone. If anything looks wrong you can roll back, or press the emergency stop."), box);
  let selected = null;

  async function load() {
    clear(box);
    let deps, ov, rules;
    try { [deps, ov, rules] = await Promise.all([get("/deployments?limit=25"), get("/dashboard/overview?window=24h"), get("/rules?status=approved&limit=200")]); }
    catch (e) { box.append(errorNote(e)); return; }
    const ks = ov.deployment.killswitch;
    box.append(killCard(ks));
    const pending = deps.find((d) => ["staged", "canary", "rolling"].includes(d.status));
    const cur = deps.find((d) => d.id === selected) || pending || deps.find((d) => d.status === "active" || d.status === "killswitch") || deps[0];
    if (cur) box.append(await focus(cur, ks));
    box.append(createCard(rules.items, !!pending, ks));
    box.append(h("section", { class: "card" }, h("h2", null, "All rollouts"),
      deps.length ? h("div", { class: "table-wrap" }, h("table", null, h("thead", null, h("tr", null, ["#", "Kind", "State", "Rules", "Created", ""].map((c) => h("th", { scope: "col" }, c)))),
        h("tbody", null, deps.map((d) => { const b = h("button", { type: "button" }, "Show"); b.addEventListener("click", () => { selected = d.id; load(); });
          return h("tr", null, h("td", null, d.seq), h("td", null, d.kind === "killswitch" ? "Emergency stop" : d.kind === "rollback" ? "Roll back" : "New rules"), h("td", null, statusBadge(d.status), " ", d.stage_percent + "%"), h("td", null, d.rule_count), h("td", null, fmtTime(d.created_at)), h("td", null, b)); })))) : empty("No rollouts yet. Approve some rules and prepare one below.")));
  }

  const run = async (path, okText, cfg, fail) => {
    if (cfg && !(await confirmDialog(cfg))) return;
    try { const r = await post(path); toast(okText, "ok"); if (r && r.id) selected = r.id; load(); } catch (e) { toast(fail(e), "bad"); box.prepend(errorNote(e)); }
  };

  function killCard(on) {
    const stop = h("button", { type: "button", class: "danger big-red", disabled: !can.admin || on || null, title: can.admin ? null : NEED_ADMIN }, "EMERGENCY STOP");
    stop.addEventListener("click", () => run("/deployments/killswitch", "Emergency stop is ON.", { title: "Engage the emergency stop?", text: "Every sensor will receive a signed EMPTY rule set and stop applying SKYNET rules at once. Your sites will be UNPROTECTED until you lift the stop and roll out rules again. Use only in a real emergency.", yes: "Engage emergency stop", danger: true, word: "STOP" }, () => "Could not engage the stop."));
    const rel = action("Lift the emergency stop", { disabled: !can.admin, why: NEED_ADMIN, onClick: () => run("/deployments/killswitch/release", "Emergency stop lifted. Roll out rules to resume protection.", { title: "Lift the emergency stop?", text: "This only allows new rollouts again. Sensors stay without rules until you roll out a new set. A different admin than the one who pressed the stop can lift it immediately.", yes: "Lift the stop" }, () => "Could not lift the stop.") });
    return h("section", { class: "killbox", "aria-label": "Emergency stop" }, h("h2", null, "Emergency stop"),
      h("p", null, on ? "The emergency stop is ON: sensors are running with no SKYNET rules." : "One button that tells every sensor to stop applying rules immediately. Use it if a rule is breaking your website."),
      h("div", { class: "row" }, on ? rel : stop, can.admin ? null : h("span", { class: "why" }, NEED_ADMIN)));
  }

  async function focus(d, ks) {
    const det = await get("/deployments/" + enc(d.id)).catch(() => null);
    const idx = ORDER.indexOf(d.status);
    const steps = h("ol", { class: "steps", "aria-label": "Rollout progress" }, STEPS.map(([name, , pct], i) =>
      h("li", { class: idx > i || d.status === "active" ? "done" : idx === i ? "current" : "", "aria-current": idx === i ? "step" : null },
        h("span", { class: "pct" }, pct), name, idx === i ? h("div", { class: "small" }, "you are here") : null)));
    const btns = [];
    const next = NEXT[d.status];
    if (next) btns.push(action("Promote to the next step", { kind: "primary", disabled: !can.admin || ks, why: ks ? "The emergency stop is on." : NEED_ADMIN, onClick: () => run(`/deployments/${enc(d.id)}/promote`, "Moved to the next step.", { title: next[0], text: next[1], yes: "Promote" }, () => "Could not promote.") }));
    if (["canary", "rolling"].includes(d.status)) btns.push(action("Demo: pretend the sensors applied this step", { disabled: !can.admin, why: NEED_ADMIN, onClick: async () => { try { const r = await post("/dev/simulate-acks/" + enc(d.id)); toast(`${r.acked} sensor(s) reported success (simulated).`, "ok"); load(); } catch (e) { box.prepend(errorNote(e)); } } }));
    if (d.status === "staged") btns.push(action("Cancel (abort)", { disabled: !can.admin, why: NEED_ADMIN, onClick: () => run(`/deployments/${enc(d.id)}/abort`, "Rollout cancelled.", { title: "Cancel this rollout?", text: "Nothing has been sent to sensors yet, so nothing changes for your sites.", yes: "Cancel rollout" }, () => "Could not cancel.") }));
    if (["canary", "rolling", "active"].includes(d.status) && d.kind === "rules") btns.push(action("Roll back", { kind: "danger", disabled: !can.admin || ks, why: ks ? "The emergency stop is on." : NEED_ADMIN, onClick: () => run(`/deployments/${enc(d.id)}/rollback`, "Rolled back to the last known good rules.", { title: "Roll back?", text: "Sensors go back to the previous good rule set. This is a new signed rollout, so it applies to everyone right away. The rules from this rollout stop being used.", yes: "Roll back", danger: true }, () => "Could not roll back.") }));
    return h("section", { class: "card", "aria-label": "Current rollout" }, h("h2", null, `Rollout #${d.seq}: `, statusBadge(d.status)),
      h("p", { class: "muted" }, `${d.rule_count} rules, created ${fmtTime(d.created_at)}. ${statusText(d.status)}.`), idx >= 0 ? steps : h("p", null, "This rollout is finished (" + statusText(d.status) + ")."),
      h("div", { class: "row" }, btns),
      det ? h("div", null, h("h3", null, tip("Sensor reports", "Each sensor tells the server whether it applied the new rules successfully.")),
        h("div", { class: "table-wrap" }, h("table", null, h("thead", null, h("tr", null, ["Reported", "Count"].map((c) => h("th", { scope: "col" }, c)))),
          h("tbody", null, h("tr", null, h("td", null, "Applied OK"), h("td", null, det.applied)), h("tr", null, h("td", null, "Failed"), h("td", null, det.failed))))),
        det.manifest && det.manifest.rules ? h("details", null, h("summary", null, "Rules in this rollout (" + det.manifest.rules.length + ")"), h("ul", null, det.manifest.rules.map((r) => h("li", null, h("code", null, r.rule_ref))))) : null) : null);
  }

  function createCard(rules, hasPending, ks) {
    const checks = rules.map((r) => { const c = h("input", { type: "checkbox", id: "r-" + r.id, value: r.id, checked: true }); return [c, r]; });
    const why = !can.admin ? NEED_ADMIN : ks ? "The emergency stop is on: lift it first." : hasPending ? "Another rollout is already in progress. Finish or cancel it first." : !rules.length ? "No approved rules yet." : "";
    const go = h("button", { type: "button", class: "primary", disabled: why ? true : null }, "Prepare a new rollout");
    const msg = h("div");
    go.addEventListener("click", async () => {
      const ids = checks.filter(([c]) => c.checked).map(([, r]) => r.id);
      if (!ids.length) { toast("Pick at least one rule.", "bad"); return; }
      clear(msg);
      try { const d = await post("/deployments", { rule_ids: ids }); selected = d.id; toast("Rollout prepared and signed. Nothing is live yet.", "ok"); load(); } catch (e) { msg.append(errorNote(e)); }
    });
    return h("section", { class: "card" }, h("h2", null, "Prepare a new rollout"),
      h("p", { class: "help" }, "Pick the full set of approved rules that should be live. Preparing signs them but sends nothing yet. Four-eyes: the person who prepares it must not have written or approved any of these rules."),
      rules.length ? h("ul", null, checks.map(([c, r]) => h("li", null, h("label", { class: "inline", for: c.id }, c, r.name, " ", sev(r.severity))))) : empty("No approved rules yet. Approve some first."),
      h("div", { class: "row" }, go, why ? h("span", { class: "why" }, why) : null), msg);
  }
  await load();
}
