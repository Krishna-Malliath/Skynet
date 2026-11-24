import { h, svg, tip, badge, fmtNum, ago } from "../dom.js";
import { get, errorNote } from "../api.js";
import { head, empty, sev } from "../common.js";

const COMPONENTS = {
  rate: ["Attack volume", "How much louder than normal the last hour is."],
  intel: ["Known-bad visitors getting through", "Addresses on public threat lists that reached you unblocked."],
  deployment: ["Protection gaps", "No rules are protecting you, or the signed rules have expired."],
  killswitch: ["Emergency stop", "Adds risk while the emergency stop is switched on."],
};

function chart(points) {
  const W = 720, H = 220, L = 38, B = 24, T = 8;
  const max = Math.max(1, ...points.map((p) => p.total));
  const x = (i) => L + (i * (W - L - 8)) / Math.max(1, points.length - 1);
  const y = (v) => T + (1 - v / max) * (H - T - B);
  const line = (k) => points.map((p, i) => `${x(i).toFixed(1)},${y(p[k]).toFixed(1)}`).join(" ");
  const label = (p) => new Date(p.start).toLocaleDateString(undefined, { month: "short", day: "numeric" });
  const kids = [0, 0.5, 1].map((f) => svg("g", null,
    svg("line", { class: "grid-line", x1: L, x2: W - 8, y1: y(max * f), y2: y(max * f) }),
    svg("text", { x: 2, y: y(max * f) + 4 }, String(Math.round(max * f)))));
  [0, Math.floor(points.length / 2), points.length - 1].forEach((i) => kids.push(svg("text", { x: x(i), y: H - 6, "text-anchor": i === 0 ? "start" : i === points.length - 1 ? "end" : "middle" }, label(points[i]))));
  kids.push(svg("polyline", { class: "line-total", points: line("total") }), svg("polyline", { class: "line-blocked", points: line("blocked") }));
  return svg("svg", { class: "chart", viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "Attacks per hour over the last 7 days: total and blocked" }, svg("title", null, "Attacks per hour, last 7 days"), kids);
}

const table = (cols, rows) => h("div", { class: "table-wrap" }, h("table", null,
  h("thead", null, h("tr", null, cols.map((c) => h("th", { scope: "col" }, c)))),
  h("tbody", null, rows.map((r) => h("tr", null, r.map((c) => h("td", null, c)))))));

export default async function (root, ctx) {
  const [ov, ts, score, att, tgt] = await Promise.all([
    get("/dashboard/overview?window=7d"), get("/dashboard/timeseries?window=7d"), get("/dashboard/threat-score"),
    get("/dashboard/top-attackers?limit=5"), get("/dashboard/top-targets?limit=5"),
  ]).catch((e) => { root.append(errorNote(e)); return []; });
  if (!ov) return;
  const d = ov.deployment;
  const level = { low: "b-ok", medium: "b-warn", high: "b-bad", critical: "b-bad" }[score.level] || "";
  root.append(head("Overview", "A health check of your websites: how many attacks arrived in the last 7 days, how many SKYNET stopped, and what is waiting for a human decision."));
  root.append(h("div", { class: "grid" },
    h("div", { class: "card" }, h("div", { class: "muted" }, "Attacks in 7 days"), h("div", { class: "stat" }, fmtNum(ov.total_events))),
    h("div", { class: "card" }, h("div", { class: "muted" }, "Stopped by SKYNET"), h("div", { class: "stat" }, ov.blocked_percentage + "%"), h("small", null, fmtNum(ov.blocked_events) + " blocked")),
    h("div", { class: "card" }, h("div", { class: "muted" }, "Sensors online"), h("div", { class: "stat" }, `${ov.sensors_online} / ${ov.sensors_online + ov.sensors_offline}`), h("a", { href: "#/sensors" }, "See sensors")),
    h("div", { class: "card" }, h("div", { class: "muted" }, "Waiting for human approval"), h("div", { class: "stat" }, ov.pending_approvals), h("a", { href: "#/review" }, ov.pending_approvals ? "Review them now" : "Open the review screen"))));
  const comps = Object.entries(score.components).map(([k, v]) => h("li", null, tip(COMPONENTS[k] ? COMPONENTS[k][0] : k, COMPONENTS[k] ? COMPONENTS[k][1] : ""), ": ", h("strong", null, "+" + v)));
  root.append(h("div", { class: "grid wide" },
    h("section", { class: "card", "aria-label": "Threat score" }, h("h2", null, tip("Threat score", "0 is calm, 100 is an emergency. It is the sum of the parts listed here.")),
      h("div", { class: "stat" }, score.score, " ", badge(score.level, level)),
      h("p", { class: "small muted" }, `Last hour: ${score.current_weighted_1h} weighted events, normal is about ${Math.round(score.baseline_weighted_per_hour)}.`),
      h("ul", null, comps), score.unprotected_intel_matches ? h("p", null, `${score.unprotected_intel_matches} known-bad addresses got past your rules.`) : null),
    h("section", { class: "card", "aria-label": "Deployment status" }, h("h2", null, "Protection status"),
      d.killswitch ? h("div", { class: "note bad" }, "Emergency stop is ON: no rules are being served.") : null,
      h("p", null, d.serving_status ? `${d.rule_count} rules are live (version ${d.active_seq}).` : "No rules are live yet."),
      d.pending_status ? h("p", null, `A rollout is in progress: ${d.pending_status}.`) : h("p", { class: "muted" }, "No rollout in progress."),
      d.expired ? h("div", { class: "note warn" }, "The signed rules have expired. Re-issue them.") : null,
      h("a", { href: "#/rollout" }, "Open rollout"))));
  root.append(h("section", { class: "card" }, h("h2", null, "Attacks per hour, last 7 days"),
    ts.points.length > 1 ? [chart(ts.points), h("div", { class: "legend" }, h("span", null, h("span", { class: "key total" }), "All attacks"), h("span", null, h("span", { class: "key blocked" }), "Blocked"))] : empty("No attacks recorded yet.")));
  root.append(h("div", { class: "grid wide" },
    h("section", { class: "card" }, h("h2", null, "Top attackers (24 h)"), att.items.length ? table(["Address", "Attacks", "Blocked", "Last seen"], att.items.map((a) => [h("code", null, a.source_ip), a.count, a.blocked, ago(a.last_seen)])) : empty("No attackers in the last 24 hours.")),
    h("section", { class: "card" }, h("h2", null, "Most targeted pages (24 h)"), tgt.items.length ? table(["Page", "Attacks"], tgt.items.map((t) => [h("code", null, t.path), t.count])) : empty("Nothing targeted in the last 24 hours."))));
  root.append(h("section", { class: "card" }, h("h2", null, "Attack types (7 days)"), table(["Type", "Count"], ov.top_attack_types.map((t) => [sev(t.type.replace("_", " ")), t.count]))));
}
