import { h, clear, toast, badge } from "./dom.js";
import { api, get, session, friendly } from "./api.js";
import { loading } from "./common.js";

const PAGES = [
  ["overview", "Overview"], ["live", "Live attacks"], ["rules", "Rules"], ["ai", "AI assistant"],
  ["review", "Review"], ["rollout", "Rollout"], ["sensors", "Sensors"], ["about", "About"],
];
const MODS = {
  overview: () => import("./pages/overview.js"), live: () => import("./pages/live.js"),
  rules: () => import("./pages/rules.js"), ai: () => import("./pages/ai.js"),
  review: () => import("./pages/review.js"), rollout: () => import("./pages/rollout.js"),
  sensors: () => import("./pages/sensors.js"), about: () => import("./pages/about.js"),
};
const root = document.getElementById("root");
let me = null;
let cleanup = null;
let renderToken = 0;

const flag = (k, v) => { try { if (v === undefined) return sessionStorage.getItem(k); sessionStorage.setItem(k, v); } catch { return null; } return null; };

function loginScreen(message) {
  clear(root);
  const email = h("input", { id: "email", type: "email", required: true, autocomplete: "username", list: "demo-emails" });
  const pw = h("input", { id: "pw", type: "password", required: true, autocomplete: "current-password" });
  const code = h("input", { id: "code", type: "text", inputmode: "numeric", autocomplete: "one-time-code" });
  const mfaRow = h("div", { hidden: true }, h("label", { for: "code" }, "Authenticator code (6 digits)"), code);
  const err = h("div", { "aria-live": "polite" }, message ? h("div", { class: "note warn" }, message) : null);
  let mfaToken = null;
  const form = h("form", { class: "card" },
    h("h1", null, "Sign in to the SKYNET demo"),
    h("p", { class: "help" }, "This is a practice copy with made-up data. Nothing here touches a real network."),
    err,
    h("label", { for: "email" }, "Email"), email,
    h("datalist", { id: "demo-emails" }, ["admin", "operator", "viewer", "deployer", "releaser", "promoter"].map((n) => h("option", { value: n + "@demo.test" }))),
    h("label", { for: "pw" }, "Password"), pw, mfaRow,
    h("p", { class: "small muted" }, "Demo logins: admin, operator, viewer, deployer, releaser, promoter (all @demo.test). The password was printed when the demo data was created and is saved in cloud-brain/.devdata/dev.env (DEV_PASSWORD)."),
    h("button", { type: "submit", class: "primary" }, "Sign in"));
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    clear(err);
    try {
      const r = mfaToken
        ? await api("POST", "/auth/login/mfa", { mfa_token: mfaToken, code: code.value.trim() }, { auth: false })
        : await api("POST", "/auth/login", { email: email.value.trim(), password: pw.value }, { auth: false });
      if (r.mfa_required) { // only when this account has two-step sign-in switched on
        mfaToken = r.mfa_token; mfaRow.hidden = false; code.focus();
        err.append(h("div", { class: "note info" }, "Enter the 6-digit code from your authenticator app."));
        return;
      }
      session.set(r.access_token);
      pw.value = "";
      await start();
    } catch (ex) {
      err.append(h("div", { class: "note bad", role: "alert" }, ex.status === 401 ? "Wrong email or password. Check the password in cloud-brain/.devdata/dev.env." : friendly(ex)[0]));
    }
  });
  root.append(h("main", { id: "main", class: "login" }, form));
  email.focus();
}

function guidePanel() {
  if (flag("skynet_guide_hidden") === "1") return null;
  const box = h("section", { class: "card guide", "aria-label": "Demo guide" },
    h("h2", null, "Demo guide: the whole story in 6 clicks"),
    h("ol", null,
      h("li", null, "Sign in as ", h("code", null, "admin@demo.test"), ". Open ", h("strong", null, "AI assistant"), ", switch the AI on, press the button. It drafts rules from recent attacks."),
      h("li", null, "Open ", h("strong", null, "Rules"), " and send each draft for review. Then sign out."),
      h("li", null, "Sign in as ", h("code", null, "deployer@demo.test"), " (a different admin, so the four-eyes rule is met). Open ", h("strong", null, "Review"), ", read the evidence and approve."),
      h("li", null, "Sign in as ", h("code", null, "releaser@demo.test"), " and, in ", h("strong", null, "Rollout"), ", prepare a new rollout of the approved rules."),
      h("li", null, "Sign in as ", h("code", null, "promoter@demo.test"), ". Promote it: small test group, wider group, everyone. Use the demo button to pretend sensors applied each step."),
      h("li", null, "Try ", h("strong", null, "Roll back"), " or the red emergency stop.")),
    h("p", { class: "small muted" }, "Passwords are not shown here: look in cloud-brain/.devdata/dev.env or the seed output. Why so many people? SKYNET never lets the same person write, approve and roll out a rule."));
  const close = h("button", { type: "button" }, "Hide this guide");
  close.addEventListener("click", () => { flag("skynet_guide_hidden", "1"); box.remove(); });
  box.append(close);
  return box;
}

function shell() {
  clear(root);
  const nav = h("nav", { class: "nav", id: "nav", "aria-label": "Main" }, PAGES.map(([id, label]) => h("a", { href: "#/" + id, "data-page": id }, label)));
  const menu = h("button", { type: "button", class: "menu-btn", "aria-expanded": "false", "aria-controls": "nav" }, "Menu");
  menu.addEventListener("click", () => { const o = nav.classList.toggle("open"); menu.setAttribute("aria-expanded", String(o)); });
  const out = h("button", { type: "button" }, "Sign out");
  out.addEventListener("click", async () => { try { await api("POST", "/auth/logout", {}); } catch { /* already signed out */ } session.clear(); me = null; loginScreen(); });
  const gbtn = h("button", { type: "button" }, "Demo guide");
  gbtn.addEventListener("click", () => { flag("skynet_guide_hidden", "0"); route(); });
  const main = h("main", { id: "main" });
  root.append(h("div", { class: "shell" },
    h("header", { class: "topbar" }, menu, h("span", { class: "brand" }, "SKYNET"), badge("DEMO", "b-warn"), h("span", { class: "spacer" }),
      h("span", { class: "small" }, me.email, " ", badge(me.role, "b-info")), gbtn, out), nav, main));
  return main;
}

async function route() {
  if (!me) return;
  const [, name = "overview", raw = ""] = location.hash.split("/");
  const param = /^[0-9a-f-]{36}$/.test(raw) ? raw : ""; // ids are UUIDs: anything else is ignored
  const id = MODS[name] ? name : "overview";
  const my = ++renderToken;
  if (cleanup) { try { cleanup(); } catch { /* ignore */ } cleanup = null; }
  let main = document.getElementById("main");
  if (!main || !document.getElementById("nav")) main = shell();
  document.querySelectorAll("#nav a").forEach((a) => (a.dataset.page === id ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current")));
  document.getElementById("nav").classList.remove("open");
  clear(main);
  main.append(loading());
  try {
    const mod = await MODS[id]();
    if (my !== renderToken) return;
    const page = h("div");
    const g = guidePanel();
    const stop = await mod.default(page, { me, route }, param);
    if (my !== renderToken) { if (stop) stop(); return; }
    cleanup = stop || null;
    clear(main);
    if (g) main.append(g);
    main.append(page);
    const t = document.getElementById("page-title");
    if (t) t.focus({ preventScroll: true });
  } catch (ex) {
    if (my !== renderToken) return;
    clear(main);
    main.append(h("div", { class: "note bad", role: "alert" }, ...friendly(ex)));
  }
}

async function start() {
  try {
    me = await get("/auth/me");
  } catch {
    loginScreen();
    return;
  }
  shell();
  if (!location.hash) location.hash = "#/overview";
  route();
}

session.onSignedOut(() => { me = null; loginScreen("Your session ended. Please sign in again."); });
window.addEventListener("hashchange", route);
window.addEventListener("unhandledrejection", () => toast("Something went wrong. Try again.", "bad"));
if (session.token) start(); else loginScreen();
