// Tiny DOM helpers. Event and attacker-controlled text must only ever reach the page through
// these builders: strings become text nodes, never markup.
const SVGNS = "http://www.w3.org/2000/svg";

function build(el, props, kids) {
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k === "on") {
      for (const [ev, fn] of Object.entries(v)) el.addEventListener(ev, fn);
    } else if (k === "style" || /^on/i.test(k)) {
      continue; // no inline style or inline handlers, ever (the CSP forbids them too)
    } else {
      el.setAttribute(k, v === true ? "" : String(v));
    }
  }
  for (const kid of kids.flat(Infinity)) {
    if (kid == null || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}

export const h = (tag, props, ...kids) => build(document.createElement(tag), props, kids);
export const svg = (tag, props, ...kids) => build(document.createElementNS(SVGNS, tag), props, kids);

export function clear(el) {
  while (el.firstChild) el.removeChild(el.firstChild);
  return el;
}

export function toast(text, kind = "") {
  const box = document.getElementById("toasts");
  const t = h("div", { class: "toast " + kind }, text);
  box.append(t);
  setTimeout(() => t.remove(), kind === "bad" ? 9000 : 5000);
}

export const tip = (term, explanation) =>
  h("span", { class: "tip", tabindex: "0", title: explanation, "aria-label": term + ": " + explanation }, term);

export const badge = (text, kind = "") => h("span", { class: "badge " + kind }, text);

// A button that is disabled WITH a visible plain-English reason.
export function action(label, { onClick, kind = "", disabled = false, why = "" } = {}) {
  const b = h("button", { type: "button", class: kind, disabled: disabled || null, title: disabled ? why : null }, label);
  if (onClick) b.addEventListener("click", onClick);
  return disabled && why ? [b, h("span", { class: "why" }, why)] : b;
}

export const fmtTime = (iso) => (iso ? new Date(iso.endsWith("Z") || iso.includes("+") ? iso : iso + "Z").toLocaleString() : "never");
export const fmtNum = (n) => Number(n || 0).toLocaleString();

export function ago(iso) {
  if (!iso) return "never";
  const s = Math.max(0, (Date.now() - new Date(iso.endsWith("Z") || iso.includes("+") ? iso : iso + "Z").getTime()) / 1000);
  if (s < 90) return Math.round(s) + " s ago";
  if (s < 5400) return Math.round(s / 60) + " min ago";
  if (s < 129600) return Math.round(s / 3600) + " h ago";
  return Math.round(s / 86400) + " days ago";
}

// Modal: Esc closes, Tab is trapped inside, focus returns to where it was.
export function modal(title, body, actions = [], { drawer = false, onClose = null } = {}) {
  const prev = document.activeElement;
  const box = h("div", { class: drawer ? "drawer" : "modal", role: "dialog", "aria-modal": "true", "aria-label": title, tabindex: "-1" },
    h("h2", null, title), body, actions.length ? h("div", { class: "modal-actions" }, actions) : null);
  const wrap = h("div", { class: "overlay" + (drawer ? " drawer-wrap" : "") }, box);
  const close = () => {
    document.removeEventListener("keydown", onKey, true);
    wrap.remove();
    if (onClose) onClose();
    if (prev && prev.focus) prev.focus();
  };
  const onKey = (e) => {
    if (e.key === "Escape") { e.stopPropagation(); close(); return; }
    if (e.key !== "Tab") return;
    const f = [...box.querySelectorAll("button, a[href], input, select, textarea, [tabindex]:not([tabindex='-1'])")].filter((x) => !x.disabled);
    if (!f.length) { e.preventDefault(); return; }
    const first = f[0], last = f[f.length - 1];
    if (e.shiftKey && (document.activeElement === first || document.activeElement === box)) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
  };
  wrap.addEventListener("mousedown", (e) => { if (e.target === wrap) close(); });
  document.addEventListener("keydown", onKey, true);
  document.body.append(wrap);
  (box.querySelector("input, textarea, select, button") || box).focus();
  return close;
}

// Confirmation that explains the consequence; `word` makes the user type something to proceed.
export function confirmDialog({ title, text, yes, danger = false, word = "" }) {
  return new Promise((resolve) => {
    let done = false;
    const finish = (v) => { if (!done) { done = true; resolve(v); } };
    const input = word ? h("input", { type: "text", "aria-label": `Type ${word} to confirm`, autocomplete: "off" }) : null;
    const ok = h("button", { type: "button", class: danger ? "danger" : "primary", disabled: word ? true : null }, yes);
    const no = h("button", { type: "button" }, "Cancel");
    if (input) input.addEventListener("input", () => { ok.disabled = input.value.trim() !== word; });
    const body = h("div", null, h("p", null, text), word ? h("label", null, `Type ${word} to confirm`, input) : null);
    const close = modal(title, body, [no, ok]);
    const observer = new MutationObserver(() => { if (!document.body.contains(body)) { observer.disconnect(); finish(false); } });
    observer.observe(document.body, { childList: true });
    no.addEventListener("click", () => { finish(false); close(); });
    ok.addEventListener("click", () => { finish(true); close(); });
  });
}
