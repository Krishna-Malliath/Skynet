import { h } from "../dom.js";
import { head } from "../common.js";

export default async function (root) {
  root.append(head("About this demo", "What you can trust in this practice copy, and what is only for show."),
    h("div", { class: "grid wide" },
      h("section", { class: "card" }, h("h2", null, "What is real"),
        h("ul", null, h("li", null, "The server and every rule is the real SKYNET code: sign-in, roles, safety checks on rules, approvals, signed rollouts, roll back and the emergency stop."),
          h("li", null, "The four-eyes rule: nobody can approve or roll out their own work."),
          h("li", null, "Every action here is recorded in the server's audit log."))),
      h("section", { class: "card" }, h("h2", null, "What is demo only"),
        h("ul", null, h("li", null, "All attacks, addresses and websites are made up (reserved example addresses)."),
          h("li", null, "The AI is a fake stand-in with no real model and no internet. It reads the attacks and proposes a few fixed kinds of rule. The real safety checks still run on its answers."),
          h("li", null, "The sensors are pretend. The button 'pretend the sensors applied this step' stands in for real sensors reporting back."),
          h("li", null, "The live feed is a fixed snapshot. Sign-in tokens sit in this tab's session storage; a real product would not do that."))),
      h("section", { class: "card" }, h("h2", null, "Learn more"),
        h("ul", null, h("li", null, h("a", { href: "/docs" }, "The API reference (/docs)"), " lists every call this screen makes."),
          h("li", null, "Plain-English overview: docs/PROJECT_OVERVIEW.md in the project folder."), h("li", null, "How to run this demo: docs/RUN_LOCALLY.md.")),
        h("p", { class: "small muted" }, "Colours: edit only gateway/webapp/theme.css to re-skin the demo."))));
}
