import { h, clear, ago, badge } from "../dom.js";
import { get, friendly } from "../api.js";
import { head, empty, sev } from "../common.js";

export default async function (root) {
  let paused = false;
  let timer = null;
  const body = h("tbody");
  const status = h("span", { class: "small muted", role: "status" });
  const pause = h("button", { type: "button", "aria-pressed": "false" }, "Pause");
  const wrap = h("div", { class: "table-wrap" }, h("table", null,
    h("thead", null, h("tr", null, ["When", "From", "Request", "Attack type", "How serious", "What SKYNET did"].map((c) => h("th", { scope: "col" }, c)))), body));
  const none = empty("No attacks yet. When a sensor reports one it appears here.");
  none.hidden = true;
  async function tick() {
    if (paused) return;
    try {
      const r = await get("/dashboard/live-feed?limit=40");
      const items = r.items.sort((a, b) => b.timestamp.localeCompare(a.timestamp));
      clear(body);
      for (const e of items) {
        body.append(h("tr", null, h("td", null, ago(e.timestamp)), h("td", null, h("code", null, e.source_ip)),
          h("td", { class: "break" }, e.http_method + " ", h("code", null, e.path)), h("td", null, e.attack_type.replace("_", " ")),
          h("td", null, sev(e.severity)), h("td", null, badge(e.action_taken, e.action_taken === "blocked" ? "b-ok" : e.action_taken === "allowed" ? "b-bad" : "b-warn"))));
      }
      none.hidden = items.length > 0;
      status.textContent = "Updated " + new Date().toLocaleTimeString() + ". Refreshes every 3 seconds.";
    } catch (e) {
      status.textContent = friendly(e)[0];
    }
  }
  pause.addEventListener("click", () => {
    paused = !paused;
    pause.textContent = paused ? "Resume" : "Pause";
    pause.setAttribute("aria-pressed", String(paused));
    status.textContent = paused ? "Paused. Nothing is refreshing." : "Resuming...";
    if (!paused) tick();
  });
  root.append(head("Live attacks", "The most recent attacks reported by your sensors, newest first. Demo note: the data is a fixed snapshot, so rows only change when a sensor reports something new."),
    h("div", { class: "row" }, pause, status), h("div", { class: "card" }, wrap, none));
  await tick();
  timer = setInterval(tick, 3000);
  return () => clearInterval(timer);
}
