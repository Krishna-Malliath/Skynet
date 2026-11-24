import { h, clear, modal, toast, ago, badge, confirmDialog } from "../dom.js";
import { get, post, api, errorNote, enc } from "../api.js";
import { head, empty, perms, NEED_ADMIN } from "../common.js";

const ONLINE_MS = 5 * 60e3;
const KINDS = [["website", "Website"], ["api", "API"], ["vps", "Server (VPS)"], ["mobile_agent", "Mobile agent"]];

// Shows a secret key exactly once. It lives only in this dialog's DOM and is removed on close.
function showKey(title, shown) {
  let key = shown; // dropped when the dialog closes
  const code = h("pre", { id: "the-key", tabindex: "0" }, key);
  const copy = h("button", { type: "button", class: "primary" }, "Copy key");
  copy.addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(key); toast("Key copied.", "ok"); }
    catch { const r = document.createRange(); r.selectNodeContents(code); const s = getSelection(); s.removeAllRanges(); s.addRange(r); toast("Select and copy it by hand (Ctrl+C).", ""); }
  });
  const done = h("button", { type: "button" }, "I saved it, close");
  const body = h("div", null, h("div", { class: "note warn", role: "alert" }, "This key is shown ONCE. SKYNET stores only a fingerprint, so it cannot show it again. Put it in your sensor's settings now."), code, h("div", { class: "row" }, copy));
  const close = modal(title, body, [done], {
    onClose: () => { // however it closes (button, Esc, click outside): wipe the key and the clipboard
      key = null; clear(code);
      try { navigator.clipboard.writeText("").catch(() => {}); } catch { /* clipboard unavailable */ }
    },
  });
  done.addEventListener("click", close);
}

export default async function (root, ctx) {
  const can = perms(ctx.me);
  const box = h("div");
  async function load() {
    clear(box);
    let list;
    try { list = await get("/assets"); } catch (e) { box.append(errorNote(e)); return; }
    if (!list.length) { box.append(empty("No sensors yet. Create one to start receiving attack reports.")); return; }
    box.append(h("div", { class: "table-wrap" }, h("table", null,
      h("thead", null, h("tr", null, ["Name", "Kind", "Address", "Status", "Last heard from", ""].map((c) => h("th", { scope: "col" }, c)))),
      h("tbody", null, list.map((a) => {
        const seen = a.last_seen_at ? (a.last_seen_at.endsWith("Z") ? a.last_seen_at : a.last_seen_at + "Z") : null;
        const online = a.is_active && seen && Date.now() - new Date(seen).getTime() < ONLINE_MS;
        const rot = h("button", { type: "button", disabled: !can.admin || null, title: can.admin ? null : NEED_ADMIN }, "Rotate key");
        rot.addEventListener("click", async () => {
          if (!(await confirmDialog({ title: "Rotate this sensor's key?", text: "A new key is made and the old one stops working at once. The sensor will be cut off until you paste in the new key.", yes: "Rotate key", danger: true }))) return;
          try { const r = await post(`/assets/${enc(a.id)}/rotate-key`); showKey("New key for " + a.name, r.sensor_key); load(); } catch (e) { box.prepend(errorNote(e)); }
        });
        return h("tr", null, h("td", null, a.name), h("td", null, (KINDS.find((k) => k[0] === a.asset_type) || [0, a.asset_type])[1]), h("td", null, a.hostname || "-"),
          h("td", null, badge(!a.is_active ? "Switched off" : online ? "Online" : "Offline", online ? "b-ok" : "b-bad")), h("td", null, ago(seen)), h("td", null, rot));
      })))));
  }
  const add = h("button", { type: "button", class: "primary", disabled: !can.admin || null, title: can.admin ? null : NEED_ADMIN }, "Add a sensor");
  add.addEventListener("click", () => {
    const name = h("input", { id: "s-name", required: true, maxlength: "100" });
    const kind = h("select", { id: "s-kind" }, KINDS.map(([v, t]) => h("option", { value: v }, t)));
    const host = h("input", { id: "s-host", placeholder: "shop.example.org" });
    const msg = h("div", { "aria-live": "polite" });
    const cancel = h("button", { type: "button" }, "Cancel");
    const save = h("button", { type: "submit", class: "primary" }, "Create sensor");
    const form = h("form", null, h("label", { for: "s-name" }, "Name"), name, h("label", { for: "s-kind" }, "What does it protect?"), kind, h("label", { for: "s-host" }, "Website address (optional)"), host, msg, h("div", { class: "modal-actions" }, cancel, save));
    const close = modal("Add a sensor", form);
    cancel.addEventListener("click", close);
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      clear(msg);
      try { const r = await api("POST", "/assets", { name: name.value.trim(), asset_type: kind.value, hostname: host.value.trim() || null }); close(); showKey("Sensor key for " + r.name, r.sensor_key); load(); }
      catch (ex) { msg.append(errorNote(ex)); }
    });
  });
  root.append(head("Sensors", "A sensor is a small program that sits next to one of your websites or servers. It reports attacks to SKYNET and applies the rules you roll out. 'Offline' means it has not checked in for 5 minutes."),
    h("div", { class: "row" }, add, can.admin ? null : h("span", { class: "why" }, NEED_ADMIN)), h("div", { class: "card" }, box));
  await load();
}
