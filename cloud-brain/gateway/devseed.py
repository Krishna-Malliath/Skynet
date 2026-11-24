"""DEV ONLY demo data: one org, users, sensors, ~2000 synthetic attack events, intel, rules and a
signed, serving deployment. Idempotent: a second call finds the demo org and does nothing.

Only addresses from the documentation ranges (RFC 5737) and *.example domains are used.
Rules and the deployment go through the real API so the data passes the real checks.
"""

import random
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from gateway.models import (
    Asset,
    AttackEvent,
    IndicatorSource,
    Organization,
    RuleDeployment,
    ThreatIndicator,
    User,
)
from gateway.security import hash_password, hash_sensor_key, new_sensor_key

ORG_SLUG = "demo"
ADMIN, OPERATOR, VIEWER, DEPLOYER, RELEASER, PROMOTER = (
    f"{n}@demo.test" for n in ("admin", "operator", "viewer", "deployer", "releaser", "promoter")
)  # four-eyes needs 4 admins: starts the AI run, approves, stages the rollout, promotes it
EVENT_COUNT = 2000
NETS = ("192.0.2", "198.51.100", "203.0.113")  # documentation ranges only

SQLI = (
    r"""SecRule ARGS "@rx union\s+select" "id:@@ID@@,phase:2,block,status:403,capture,t:none,"""
    r"""t:urlDecodeUni,t:lowercase,msg:'SKYNET: SQLi',severity:'CRITICAL'" """
).strip()
RULES: list[dict[str, Any]] = [
    {"name": "SQLi union select", "rule_type": "modsecurity", "severity": "critical",
     "attack_category": "sqli", "content": SQLI, "description": "demo"},
    {"name": "SQLi drop table", "rule_type": "modsecurity", "severity": "high",
     "attack_category": "sqli", "content": SQLI.replace("union", "drop").replace("select", "table"),
     "description": "demo"},
    {"name": "Block demo C2 domain", "rule_type": "dns_block", "severity": "medium",
     "attack_category": "c2", "content": "c2.evil-host.example.org", "description": "demo"},
    {"name": "SQLi sleep (draft)", "rule_type": "modsecurity", "severity": "medium",
     "attack_category": "sqli", "content": SQLI.replace("union", "sleep").replace("select", "five"),
     "description": "demo draft"},
    {"name": "SQLi benchmark (draft)", "rule_type": "modsecurity", "severity": "low",
     "attack_category": "sqli",
     "content": SQLI.replace("union", "bench").replace("select", "mark"),
     "description": "demo draft"},
]  # first 3 get submitted + approved, the last 2 stay drafts

# type -> (url templates, payloads, severities by weight)
ATTACKS: dict[str, tuple[list[str], list[str], list[str]]] = {
    "sqli": (["/products?id=1", "/search?q=a", "/api/users/42"],
             ["' OR 1=1 --", "1 UNION SELECT user,pass FROM users", "'; DROP TABLE users;--"],
             ["high", "critical", "critical", "medium"]),
    "xss": (["/comment", "/search?q=x", "/profile"],
            ["<script>alert(1)</script>", "<img src=x onerror=alert(1)>", "javascript:alert(1)"],
            ["medium", "medium", "high", "low"]),
    "path_traversal": (["/download?file=a", "/static/x", "/api/files"],
                       ["../../etc/passwd", "..%2f..%2fwindows%2fwin.ini", "....//....//etc/hosts"],
                       ["high", "medium", "high"]),
    "brute_force": (["/login", "/admin/login", "/wp-login.php"],
                    ["user=admin&pass=123456", "user=root&pass=password", "user=admin&pass=admin"],
                    ["low", "medium", "low", "medium", "high"]),
}
AGENTS = ["Mozilla/5.0 (X11; Linux x86_64)", "curl/8.0", "sqlmap/1.7", "python-requests/2.31",
          "Nikto/2.5"]
ACTIONS = ["blocked"] * 16 + ["challenged"] * 1 + ["logged"] * 1 + ["allowed"] * 2


def _events(rng: random.Random, org: uuid.UUID, assets: list[Asset], now: datetime) -> list[Any]:
    ips = [f"{rng.choice(NETS)}.{rng.randint(1, 60)}" for _ in range(30)]
    ips = list(dict.fromkeys(ips))
    weights = [1 / (i + 1) for i in range(len(ips))]  # a few loud attackers, a long tail
    rows = []
    for _ in range(EVENT_COUNT):
        # 75% spread over 7 days, 25% in the last 6 hours so the live views look busy
        age = rng.uniform(0, 6 * 3600) if rng.random() < 0.25 else rng.uniform(0, 7 * 86400 - 600)
        kind = rng.choice(list(ATTACKS))
        urls, payloads, sevs = ATTACKS[kind]
        sev = rng.choice(sevs)
        asset = rng.choice(assets)
        rows.append(AttackEvent(
            asset_id=asset.id, org_id=org, event_id=uuid.UUID(int=rng.getrandbits(128)),
            timestamp=now - timedelta(seconds=age),
            source_ip=rng.choices(ips, weights)[0],
            http_method="POST" if kind == "brute_force" else rng.choice(["GET", "POST"]),
            destination_url=f"https://{asset.hostname}{rng.choice(urls)}",
            user_agent=rng.choice(AGENTS), attack_type=kind, severity=sev,
            rule_triggered=f"SKYNET-{100001 + rng.randint(0, 2)}",
            action_taken=rng.choice(ACTIONS), payload_snippet=rng.choice(payloads),
            threat_score={"low": 20, "medium": 45, "high": 70, "critical": 90}[sev],
        ))
    return rows


def _ok(r: Any, want: int, what: str) -> Any:
    if r.status_code != want:  # status only: bodies could echo input
        raise RuntimeError(f"seed step failed: {what} -> HTTP {r.status_code}")
    return r


def _login(c: TestClient, email: str, pw: str) -> dict[str, str]:
    r = _ok(c.post("/auth/login", json={"email": email, "password": pw}), 200, "login")
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _rules_and_deployment(app: FastAPI, pw: str) -> None:
    c = TestClient(app, base_url="http://127.0.0.1", client=("192.0.2.1", 50000))
    op, admin, dep = (_login(c, e, pw) for e in (OPERATOR, ADMIN, DEPLOYER))
    ids = []
    for i, spec in enumerate(RULES):
        body = _ok(c.post("/rules", json=spec, headers=op), 201, "create rule").json()
        ids.append(body["id"])
        if i < 3:  # submit (operator) then approve (admin): four-eyes, different people
            _ok(c.post(f"/rules/{body['id']}/submit", headers=op), 200, "submit rule")
            cur = c.get(f"/rules/{body['id']}", headers=admin).json()["current"]
            _ok(c.post(f"/rules/{body['id']}/approve", headers=admin, json={
                "version": cur["version"], "content_sha256": cur["content_sha256"]}),
                200, "approve rule")
    r = c.post("/deployments", json={"rule_ids": ids[:3]}, headers=dep)
    _ok(r, 201, "create deployment")
    # The demo starts with these 3 rules already protecting the sites (a serving deployment), so a
    # new rollout has something to roll back to. Flipped directly: the signed bundle is untouched.
    with app.state.session_factory() as db:
        db.execute(update(RuleDeployment).where(RuleDeployment.id == uuid.UUID(r.json()["id"]))
                   .values(status="active", stage_percent=100))
        db.commit()


def seed(app: FastAPI) -> dict[str, Any] | None:
    """Create the demo data. Returns the one-time secrets (also printed), or None if present."""
    pw: str = app.state.dev_secrets["DEV_PASSWORD"]
    rng = random.Random(2026)  # noqa: S311 - demo data, not security
    now = datetime.now(UTC)
    with app.state.session_factory() as db:
        if db.scalar(select(Organization.id).where(Organization.slug == ORG_SLUG)):
            print("Demo data already present (nothing changed). Log in with the password "
                  "stored in .devdata/dev.env (DEV_PASSWORD).")
            return None
        org = Organization(name="Demo Org", slug=ORG_SLUG)
        db.add(org)
        db.flush()
        h = hash_password(pw)
        db.add_all([User(org_id=org.id, email=e, password_hash=h, role=r) for e, r in (
            (ADMIN, "admin"), (OPERATOR, "operator"), (VIEWER, "viewer"), (DEPLOYER, "admin"),
            (RELEASER, "admin"), (PROMOTER, "admin"))])
        keys: dict[str, str] = {}
        assets = []
        for name, kind, host in (("Demo Web Shop", "website", "shop.example.org"),
                                 ("Demo API", "api", "api.example.org"),
                                 ("Demo VPS", "vps", "vps.example.org")):
            key = new_sensor_key()
            keys[name] = key
            assets.append(Asset(  # old + seen recently: counts as a trusted rollout node
                org_id=org.id, name=name, asset_type=kind, hostname=host,
                sensor_key_hash=hash_sensor_key(key), created_at=now - timedelta(days=3),
                last_seen_at=now - timedelta(seconds=30), agent_version="0.0.1-demo"))
        db.add_all(assets)
        db.flush()
        events = _events(rng, org.id, assets, now)
        db.add_all(events)
        day = now - timedelta(hours=24)
        recent = (e.source_ip for e in events if e.action_taken == "allowed" and e.timestamp >= day)
        for ip in list(dict.fromkeys(recent))[:3]:  # bad IPs that got through: lifts the score
            ind = ThreatIndicator(indicator_type="ip", indicator_value=ip, category="scanner",
                                  severity="high", confidence=0.9, tags=["demo"])
            db.add(ind)
            db.flush()
            db.add(IndicatorSource(indicator_id=ind.id, source="demo-feed"))
        for dom in ("c2.evil-host.example.org", "phish.example.net"):
            ind = ThreatIndicator(indicator_type="domain", indicator_value=dom,
                                  category="malware", severity="medium", confidence=0.6,
                                  tags=["demo"])
            db.add(ind)
            db.flush()
            db.add(IndicatorSource(indicator_id=ind.id, source="demo-feed"))
        db.commit()
    _rules_and_deployment(app, pw)
    print(f"Demo data created. Logins: {ADMIN}, {OPERATOR}, {VIEWER}, {DEPLOYER},\n"
          f"  {RELEASER}, {PROMOTER}\n"
          f"DEV-ONLY password for all of them (shown this once): {pw}\n"
          "Sensor keys (shown this once):")
    for name, key in keys.items():
        print(f"  {name}: {key}")
    return {"password": pw, "sensor_keys": keys}
