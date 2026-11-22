"""Turns UNTRUSTED model output into DRAFT rules, or drops it.

The model's answer is attacker-influenced text. The only way anything is stored is
rules.api.create_draft: the same strict validator as a human create, status 'draft', authored by
the non-human marker 'ai:rule-writer'. Nothing here (or anywhere in gateway.ai) can submit,
approve, deploy, disable or archive a rule: those routes are not imported. A candidate that fails
any check is dropped and COUNTED by a fixed reason label; it is never repaired, rewritten or
retried with looser rules.
"""

import ipaddress
import json
import re
import time
import uuid
from collections import Counter
from dataclasses import dataclass
from typing import Annotated, Any, Literal
from urllib.parse import unquote_plus

from fastapi import HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import select

from gateway.ai.prompt import PROMPT_VERSION, Prompt
from gateway.auth import Principal, TenantScope
from gateway.intel.normalize import PROTECTED_BUILTIN, PROTECTED_HOSTS
from gateway.models import FirewallRule, FirewallRuleVersion
from gateway.rules.api import PROVISIONAL_REF, AiOrigin, RuleCreate, _extra, _with_id, create_draft
from gateway.rules.validate import (
    _AST_ERRORS,
    _OPERATOR,
    ID_PLACEHOLDER,
    _lits,
    _split_actions,
    _sre,
    _tokens,
    validate_rule,
)
from gateway.settings import Settings

_ID = re.compile(r"id:(?:@@ID@@|[0-9]+)")
# the only variables an AI rule may read: request DATA, never a whole header or a bare path
_AI_VARS = frozenset({"ARGS", "ARGS_NAMES", "REQUEST_BODY", "QUERY_STRING", "REQUEST_URI"})
_IGNORED_ACTIONS = frozenset(
    {"id", "msg", "logdata", "tag", "severity", "rev", "ver", "capture", "log", "t:none"}
)


class InvalidOutput(Exception):
    """The model answer is not exactly the JSON we asked for (the whole answer is refused)."""


class Cand(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(max_length=400)
    rule_type: Literal["modsecurity", "dns_block"]
    attack_category: str = Field(max_length=50)
    severity: Literal["low", "medium", "high", "critical"]
    content: str = Field(min_length=1, max_length=4096)
    evidence: list[Annotated[str, Field(max_length=40)]] = Field(max_length=20)


class Out(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    rules: list[Cand] = Field(max_length=50)


def _no_const(_: str) -> Any:
    raise ValueError("NaN/Infinity")


def parse_output(text: str) -> list[Cand]:
    """Strict: a bare JSON object, exactly the schema, no extra keys. Raises InvalidOutput."""
    t = text.strip()
    if not t.startswith("{"):
        raise InvalidOutput  # prose, markdown fences, arrays, anything else
    try:
        return Out.model_validate(json.loads(t, parse_constant=_no_const)).rules
    except (ValueError, RecursionError, ValidationError):
        raise InvalidOutput from None


@dataclass
class Outcome:
    candidates: int
    accepted: list[uuid.UUID]
    rejected: dict[str, int]


def _norm(content: str, rule_type: str) -> str:
    """Dedup key: ignores the id, message/tags, action ORDER, variable order and t:none."""
    if rule_type != "modsecurity":
        return content.strip().lower()
    toks = _tokens(content, len("SecRule "))
    acts = _split_actions(toks[2][0]) if toks and len(toks) == 3 else None
    if toks is None or acts is None:
        return _ID.sub("id:X", content.strip())
    keep = sorted(
        a.lower() for a in acts
        if a.lower() not in _IGNORED_ACTIONS and a.partition(":")[0].lower() not in _IGNORED_ACTIONS
    )  # fmt: skip
    op = toks[1][0].lower() if "t:lowercase" in keep else toks[1][0]
    variables = "|".join(sorted(v.lower() for v in toks[0][0].split("|")))
    return variables + " " + op + " " + ",".join(keep)


def _runs(seq: Any, out: list[str]) -> None:
    """Contiguous literal runs of a parsed regex (`union\\s+select` -> union, select)."""
    cur = ""
    for op, av in seq:
        name = str(op)
        if name == "LITERAL":
            cur += chr(av)
            continue
        if cur:
            out.append(cur)
            cur = ""
        if name == "SUBPATTERN":
            _runs(av[3], out)
        elif name == "BRANCH":
            for b in av[1]:
                _runs(b, out)
    if cur:
        out.append(cur)


def _literals(op: str, arg: str, s: Settings) -> list[str] | None:
    """The literal strings a match needs, or None if it is too broad / unparseable."""
    if op == "rx":
        try:
            tree = _sre.parse(arg)
            if len(_lits(tree)) < s.ai_min_literal_chars:  # the validator's own AST counter
                return None
            runs: list[str] = []
            _runs(tree, runs)
        except _AST_ERRORS:
            return None
        if sum(len(r) for r in runs) < s.ai_min_literal_chars:
            return None  # `[a-z]+`, `a|b|c`, `\w+\d+`: nothing concrete to ground
        return [r for r in runs if len(r) >= 3]
    words = arg.split(" ") if op == "pm" else [arg]
    return words if all(len(w) >= s.ai_min_literal_chars for w in words) else None


STR_CAP = 256  # longest string a model-supplied pattern is ever run against
MAX_WHOLE = 200  # real paths / user agents / hosts checked per candidate
MAX_LINES = 100  # cited payload lines checked per candidate


class TooCostly(Exception):
    """A candidate used up its matching budget: dropped (fail closed), reason `too_costly`."""


class _Budget:
    """Python's `re` cannot be interrupted, so the work is bounded BEFORE it runs: every string
    is capped at STR_CAP, the characters matched per candidate are limited and a per-run
    monotonic deadline is checked between matches."""

    def __init__(self, chars: int, deadline: float) -> None:
        self.chars, self.deadline = chars, deadline

    def charge(self, n: int) -> None:
        self.chars -= n
        if self.chars < 0 or time.monotonic() > self.deadline:
            raise TooCostly


def _matches(op: str, arg: str, t: str, b: _Budget) -> bool:
    """Would this operator fire on the plain string `t`? Case-insensitive; fails CLOSED."""
    t, low = t[:STR_CAP].lower(), arg.lower()
    b.charge(len(t) + 1)
    if op == "rx":
        try:
            return re.search(arg, t, re.I) is not None
        except (re.error, RecursionError, OverflowError):
            return True
    if op == "contains":
        return low in t
    if op == "streq":
        return low == t
    if op == "beginsWith":
        return t.startswith(low)
    if op == "endsWith":
        return t.endswith(low)
    if op == "pm":
        return any(w in t for w in low.split(" "))
    return False


def _protected(op: str, arg: str, s: Settings, b: _Budget) -> bool:
    """Evaluate the operator against every protected path (and path/x) and domain: a regex,
    hex escape, class or alternation cannot hide a protected target from this."""
    probes: list[str] = []
    for p in s.ai_protected_paths:
        probes += [p, p + "/x"]
    for d in (*s.protected_domains, *PROTECTED_BUILTIN, *PROTECTED_HOSTS):
        probes += [d, "www." + d, d + "/x"]
    return any(_matches(op, arg, t, b) for t in probes)


def _weak(c: Cand, s: Settings, prompt: Prompt, b: _Budget) -> str | None:
    """Protected targets, specificity floor and grounding in the evidence the model was given."""
    if c.rule_type == "dns_block":
        return None if c.content in prompt.domains else "unsupported_by_evidence"
    toks = _tokens(c.content, len("SecRule "))
    if not c.content.startswith("SecRule ") or toks is None or len(toks) != 3:
        return "unparseable"
    m = _OPERATOR.match(toks[1][0])
    if not m:
        return "unparseable"
    op, arg = m.group(1), m.group(2) or ""
    names = {v.split(":", 1)[0] for v in toks[0][0].split("|")}
    if op != "ipMatch" and not names <= _AI_VARS:
        return "variable_not_allowed"  # no REQUEST_HEADERS (user agents), no whole-path matching
    if op != "ipMatch" and _protected(op, arg, s, b):
        return "protected"
    if op in ("detectSQLi", "detectXSS"):
        return "too_broad"  # matches a whole attack class, not a concrete string
    if op == "ipMatch":
        try:
            nets = [ipaddress.ip_network(x) for x in arg.split(",")]
        except ValueError:
            return "unparseable"
        if any(n.prefixlen != n.max_prefixlen for n in nets):
            return "too_broad"  # a range, not an attacker address
        if any(str(n.network_address) not in prompt.ips for n in nets):
            return "unsupported_by_evidence"
        return None
    lits = _literals(op, arg, s)
    if lits is None:
        return "too_broad"
    # grounding: every literal must occur in the PAYLOAD (after t:lowercase / URL decoding) of a
    # CITED event, and none may be a whole real path / user agent / host (that blocks real users)
    corpus = "\n".join(prompt.payload.get(e, "") for e in c.evidence)
    for lit in lits:
        low = lit.lower()
        if low in prompt.whole or unquote_plus(low) in prompt.whole:
            return "matches_legit_traffic"
        if low not in corpus and unquote_plus(low) not in corpus:
            return "ungrounded"
    # the rule itself must FIRE on the cited payloads and must NOT fire on real traffic. Strings
    # are short (capped payload / path / UA / host) and the validator bounds the regex structure.
    cited = [prompt.payload[e] for e in c.evidence if e in prompt.payload]
    lines = [ln for t in cited for ln in t.split("\n")][:MAX_LINES]
    if not any(_matches(op, arg, ln, b) for ln in lines):
        return "ungrounded"
    if any(_matches(op, arg, w, b) for w in sorted(prompt.whole)[:MAX_WHOLE]):
        return "matches_legit_traffic"
    return None


def _first_code(exc: HTTPException) -> str:
    d: Any = exc.detail
    try:
        return "v:" + str(d["errors"][0]["code"])[:40]  # a validator code: a fixed label
    except (TypeError, KeyError, IndexError):
        return "invalid"


def process(
    scope: TenantScope,
    request: Request,
    p: Principal,
    s: Settings,
    prompt: Prompt,
    run_id: uuid.UUID,
    model_id: str,
    text: str,
    max_candidates: int,
) -> Outcome:
    cands = parse_output(text)
    deadline = time.monotonic() + s.ai_match_deadline_seconds  # all matching of this run
    rej: Counter[str] = Counter()
    seen = {
        _norm(content, rtype)
        for content, rtype in scope.db.execute(
            select(FirewallRuleVersion.rule_content, FirewallRule.rule_type)
            .join(
                FirewallRule,
                (FirewallRule.id == FirewallRuleVersion.rule_id)
                & (FirewallRule.current_version == FirewallRuleVersion.version),
            )
            .where(FirewallRule.org_id == scope.org_id, FirewallRule.status != "archived")
            .limit(5000)
        )
    }
    accepted: list[uuid.UUID] = []
    for n, c in enumerate(cands):
        if n >= max_candidates:
            rej["over_limit"] += 1
            continue
        why = _reject(c, s, prompt, request, seen, deadline)
        if why is None:
            ev = _origin(c, prompt, run_id, model_id)
            try:
                body = RuleCreate(
                    name=c.name, description=c.description, rule_type=c.rule_type,
                    attack_category=c.attack_category or None, severity=c.severity,
                    content=c.content, change_reason=f"AI draft, run {run_id}",
                    source_cve=next((e for e in c.evidence if prompt.refs[e][0] == "c"), None),
                    source_ioc_id=next(
                        (prompt.first_indicator[e] for e in c.evidence
                         if e in prompt.first_indicator),
                        None,
                    ),
                )  # fmt: skip
            except ValidationError:
                why = "invalid_fields"
            else:
                try:
                    accepted.append(create_draft(scope, request, p, body, ev))
                    seen.add(_norm(c.content, c.rule_type))
                except HTTPException as exc:  # the stored-path validator has the last word
                    if exc.status_code == 409:
                        rej["rule_limit"] += len(cands) - n
                        break
                    why = _first_code(exc)
        if why:
            rej[why] += 1
    return Outcome(len(cands), accepted, dict(rej))


def _reject(
    c: Cand, s: Settings, prompt: Prompt, request: Request, seen: set[str],
    deadline: float | None = None,
) -> str | None:
    budget = _Budget(
        s.ai_match_budget_chars,
        time.monotonic() + s.ai_match_deadline_seconds if deadline is None else deadline,
    )
    try:
        return _reject_inner(c, s, prompt, request, seen, budget)
    except TooCostly:
        return "too_costly"


def _reject_inner(
    c: Cand, s: Settings, prompt: Prompt, request: Request, seen: set[str], budget: _Budget
) -> str | None:
    if not c.evidence:
        return "no_evidence"
    if any(e not in prompt.refs for e in c.evidence):
        return "unknown_evidence"  # an invented ref: never stored
    if len(c.content.encode()) > s.ai_max_rule_bytes:
        return "too_large"
    if c.rule_type == "modsecurity" and ID_PLACEHOLDER not in c.content:
        return "no_id_placeholder"  # the server allocates ids; the model never picks one
    pre = _with_id(c.rule_type, c.content, PROVISIONAL_REF)
    errs = validate_rule(c.rule_type, pre, PROVISIONAL_REF, _extra(request))
    if errs:
        return "v:" + errs[0].code
    why = _weak(c, s, prompt, budget)
    if why:
        return why
    if _norm(c.content, c.rule_type) in seen:
        return "duplicate"
    return None


def _origin(c: Cand, prompt: Prompt, run_id: uuid.UUID, model_id: str) -> AiOrigin:
    kinds = {k: [prompt.refs[e][1] for e in dict.fromkeys(c.evidence) if prompt.refs[e][0] == k]
             for k in "eic"}  # fmt: skip
    return AiOrigin(
        run_id, kinds["e"], kinds["i"], kinds["c"], model_id, prompt.prompt_hash, PROMPT_VERSION
    )

