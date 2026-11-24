"""DEV ONLY stand-in for the AI model: no network, no key, deterministic.

It implements the same LlmProvider protocol as the real one, so its answer goes through the SAME
strict parser, grounding and validator pipeline as a real model's. It reads the event data in the
prompt and proposes a rule only for a fixed needle that really appears in a cited event payload.
Never imported by gateway.app (a test enforces it); only gateway.devserver wires it.
"""

import json
import re

from gateway.ai.provider import LlmResult

MODEL = "demo-fake-llm"
# attack class -> (needle in the payload, rule name, severity, plain-English description)
PLAYBOOK: tuple[tuple[str, str, str, str, str], ...] = (
    ("sqli", "or 1=1 --", "SQL injection: always-true login trick", "high",
     "Blocks the classic always-true trick (or 1=1 --) used to bypass logins."),
    ("xss", "<script>alert(", "Script injection: inline script tag", "medium",
     "Blocks a script tag with an alert call placed in a form field or link."),
    ("xss", "onerror=alert(", "Script injection: broken image trick", "medium",
     "Blocks an image tag whose error handler runs attacker script."),
    ("path_traversal", "../../etc/", "Path traversal: reading system files", "high",
     "Blocks attempts to climb out of the web folder to read system files."),
)


def _rule(
    needle: str, name: str, sev: str, desc: str, cat: str, refs: list[str]
) -> dict[str, object]:
    arg = needle.lower()
    content = (f'SecRule ARGS "@contains {arg}" "id:@@ID@@,phase:2,deny,status:403,'
               't:none,t:urlDecodeUni,t:lowercase"')
    return {"name": name, "description": desc, "rule_type": "modsecurity",
            "attack_category": cat, "severity": sev, "content": content, "evidence": refs}


class DemoLlm:
    model = MODEL

    def complete(self, system: str, user: str, *, max_tokens: int) -> LlmResult:
        m = re.search(r"<data>\n(.*)\n</data>", user, re.S)
        events = json.loads(m.group(1)).get("events", []) if m else []
        rules = []
        for cat, needle, name, sev, desc in PLAYBOOK:
            refs = [e["ref"] for e in events
                    if e.get("attack_type") == cat and needle in str(e.get("payload", "")).lower()]
            if refs:
                rules.append(_rule(needle, name, sev, desc, cat, refs[:5]))
        text = json.dumps({"rules": rules})
        return LlmResult(text, len(system + user) // 4, len(text) // 4)
