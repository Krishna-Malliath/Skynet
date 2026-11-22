"""VENDORED COPY of cloud-brain gateway/rules/validate.py (keep in sync; tests/test_crosscheck.py
fails on drift). Strict ALLOWLIST validation of firewall rule content (pure; no I/O).

Rule text is UNTRUSTED data and is treated as executable configuration: anything not explicitly
allowed is rejected. Supported types: `modsecurity` (exactly ONE single-line SecRule, no chain)
and `dns_block` (one exact-match public domain). Errors are structured and never echo the rule.

@rx patterns are restricted to a STRUCTURAL SAFE SUBSET of the parsed `re` AST (see "regex
checks" below), not screened by heuristics or timing. Python `re` is not PCRE, so the subset is
deliberately tiny. Further defenses are the human approval gate (four-eyes, pinned to the content
hash) and the staged canary rollout that comes with deployment (a later unit).

`block` depends on the WAF's SecDefaultAction; a rule using it must pin `status:403` itself.
"""

import hashlib
import importlib
import ipaddress
import re
import string
import sys
from dataclasses import dataclass, field
from typing import Any

# ---- vendored from gateway/intel/normalize.py (only what the rule validator uses: domains).
# tests/test_crosscheck.py pins these values against the cloud copy so they cannot drift.
_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_BAD_SUFFIX = (".localhost", ".local", ".internal", ".lan", ".home.arpa", ".invalid", ".test")
_NUMLABEL = re.compile(r"^(?:[0-9]+|0x[0-9a-f]*)$")
NON_PUBLIC_EXTRA = tuple(
    ipaddress.ip_network(n)
    for n in ("192.88.99.0/24", "fec0::/10", "100::/64", "2001:2::/48", "2001:db8::/32")
)
PROTECTED_IPS = frozenset(
    {
        "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9",
        "2001:4860:4860::8888", "2001:4860:4860::8844", "2606:4700:4700::1111",
        "2606:4700:4700::1001", "2620:fe::fe",
    }
)  # fmt: skip
PROTECTED_SUFFIXES = frozenset(
    {
        "co.uk", "org.uk", "com.au", "github.io", "cloudfront.net",
        "herokuapp.com", "co.jp", "com.br", "co.in", "co.za", "gov.uk", "ac.uk", "me.uk",
        "com.cn", "com.mx", "com.tr", "com.sg", "co.nz", "blogspot.com", "azurewebsites.net",
        "appspot.com", "gov.au", "com.hk", "co.kr", "ne.jp",
    }
)  # fmt: skip
PROTECTED_HOSTS = frozenset(
    {
        "amazonaws.com", "s3.amazonaws.com", "api.aws", "github.com", "api.github.com",
        "raw.githubusercontent.com", "githubusercontent.com",
    }
)  # fmt: skip
_S3_REGION = re.compile(r"^s3[.-][a-z0-9-]+\.amazonaws\.com$")
DNS_BLOCK_NEVER = frozenset({"amazonaws.com", "github.com", "githubusercontent.com", "api.aws"})
PROTECTED_BUILTIN = frozenset(
    {
        "google.com", "microsoft.com", "apple.com", "cloudflare.com", "pool.ntp.org",
        "windowsupdate.com", "googleapis.com", "gstatic.com", "windows.com", "office.com",
        "live.com",
    }
)  # fmt: skip
FEED_HOSTS = frozenset(
    {"www.cisa.gov", "services.nvd.nist.gov", "urlhaus.abuse.ch", "api.abuseipdb.com"}
)


def norm_domain(v: str) -> str:
    d = v.strip().lower().rstrip(".")
    labels = d.split(".")
    if len(d) > 253 or len(labels) < 2 or not all(_LABEL.fullmatch(x) for x in labels):
        raise ValueError("bad domain")
    if (
        _NUMLABEL.fullmatch(labels[-1])  # numeric/hex TLD
        or all(_NUMLABEL.fullmatch(x) for x in labels)  # 0x7f.0x1 and friends
        or d.endswith(_BAD_SUFFIX)
        or d == "localhost"
    ):
        raise ValueError("bad domain")
    return d


def _under(host: str, names: frozenset[str]) -> bool:
    return any(host == n or host.endswith("." + n) for n in names)


def is_protected(kind: str, value: str, extra: frozenset[str] = frozenset()) -> bool:
    """Domain indicators only (the one use in validate_rule); `kind` is kept for parity."""
    host = value
    if host in PROTECTED_IPS or host in PROTECTED_SUFFIXES:
        return True
    if host in PROTECTED_HOSTS or _S3_REGION.fullmatch(host):
        return True
    return _under(host, FEED_HOSTS) or _under(host, PROTECTED_BUILTIN) or _under(host, extra)



MAX_CONTENT = 4096  # bytes (content is ASCII only)
MAX_PATTERN = 512
REF_BASE = 100_000  # SKYNET-100001 is the first rule of an org
ID_BASE = 1_000_000  # ModSecurity id range reserved for SKYNET rules: 1,000,000-1,999,999
ID_MAX = 1_999_999
ID_PLACEHOLDER = "id:@@ID@@"  # clients may write this; the server substitutes the real id
REF_RE = re.compile(r"^SKYNET-[0-9]{6,7}$")

VARIABLES = frozenset(
    {
        "ARGS", "ARGS_NAMES", "ARGS_GET", "ARGS_POST", "REQUEST_URI", "REQUEST_FILENAME",
        "REQUEST_HEADERS", "REQUEST_COOKIES", "REQUEST_BODY", "REMOTE_ADDR",
        "QUERY_STRING", "FILES",
    }
)  # fmt: skip
SELECTABLE = frozenset({"ARGS", "ARGS_GET", "ARGS_POST", "REQUEST_HEADERS", "REQUEST_COOKIES"})
OPS_ARG = frozenset({"rx", "contains", "streq", "beginsWith", "endsWith", "ipMatch", "pm"})
OPS_NOARG = frozenset({"detectSQLi", "detectXSS"})
TRANSFORMS = frozenset(
    {
        "none", "lowercase", "urlDecode", "urlDecodeUni", "htmlEntityDecode", "removeNulls",
        "compressWhitespace", "normalizePath", "normalisePath", "trim", "utf8toUnicode",
        "jsDecode", "cssDecode", "removeComments", "replaceComments",
    }
)  # fmt: skip
DISRUPTIVE = frozenset({"deny", "block", "pass"})
FLAGS = frozenset({"log", "capture"})
PHASES = frozenset({"1", "2", "3", "4"})
MIN_VALUE = 4  # shortest @streq/@contains/@beginsWith/@endsWith/@pm token (ARGS, BODY, ...)
MIN_VALUE_STRICT = 8  # ... when any variable is REQUEST_HEADERS / REQUEST_URI / REQUEST_COOKIES
STRICT_LEN_VARS = frozenset({"REQUEST_HEADERS", "REQUEST_URI", "REQUEST_COOKIES"})
SELECTOR_REQUIRED = frozenset({"REQUEST_HEADERS", "REQUEST_COOKIES"})  # for every operator
MAX_PM_WORDS = 50
# web-common noise: as (or inside an @pm list) a match string it would hit most traffic
NOISE_TOKENS = frozenset(
    {"http", "https", "www", ".com", ".net", ".org", "/api", "/static", "test", "index"}
)
STATUSES = frozenset({"400", "403", "404", "406", "429", "451"})
SEVERITIES = frozenset(
    {"EMERGENCY", "ALERT", "CRITICAL", "ERROR", "WARNING", "NOTICE", "INFO", "DEBUG"}
    | {str(i) for i in range(8)}
)
DANGEROUS = frozenset(
    {
        "allow", "ctl", "exec", "proxy", "redirect", "setenv", "skipAfter", "skip", "chain",
        "initcol", "setsid", "setuid", "setrsc", "expirevar", "deprecatevar", "drop", "pause",
        "nolog", "sanitiseArg", "sanitiseMatched", "sanitiseRequestHeader", "append", "prepend",
    }
)  # fmt: skip
_SETVAR = re.compile(
    r"^tx\.(?:inbound_)?anomaly_score(?:_pl[1-4])?="
    r"\+(?:%\{tx\.(?:critical|error|warning|notice)_anomaly_score\}|[1-5])$"  # at most +5
)
_LOGDATA_OK = ("%{MATCHED_VAR}", "%{MATCHED_VAR_NAME}")  # the only macros, logdata only
_SELECTOR = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_OPERATOR = re.compile(r"^@([A-Za-z]+)(?: (.*))?$", re.DOTALL)
_IP_TOKEN = re.compile(r"[0-9a-fA-F:.]+(?:/[0-9]{1,3})?")
_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,29}$")
_NON_PUBLIC = tuple(
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
        "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15",
        "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4", "::/128", "::1/128",
        "::ffff:0:0/96", "::ffff:0:0:0/96", "64:ff9b::/96", "2001:db8::/32", "fc00::/7",
        "fe80::/10", "ff00::/8",
        "64:ff9b:1::/48", "2002::/16", "::/96", "2001::/32",  # embed IPv4
    )
)  # fmt: skip
_NON_PUBLIC += NON_PUBLIC_EXTRA  # 192.88.99.0/24, fec0::/10, 100::/64, 2001:2::/48, ...


@dataclass(frozen=True)
class RuleError:
    code: str
    message: str
    position: int | None = None


def content_sha256(content: str) -> str:
    return hashlib.sha256(content.encode()).hexdigest()


def modsec_id(rule_ref: str) -> int:
    """SKYNET-100001 -> 1000001. ValueError for a malformed ref."""
    if not REF_RE.fullmatch(rule_ref):
        raise ValueError("bad rule_ref")
    return ID_BASE + int(rule_ref[7:]) - REF_BASE


def _rng(net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> tuple[int, int, int]:
    return net.version, int(net.network_address), int(net.broadcast_address)


def _overlap(a: tuple[int, int, int], b: tuple[int, int, int]) -> bool:
    return a[0] == b[0] and a[1] <= b[2] and b[1] <= a[2]


_NON_PUBLIC_R = tuple(_rng(n) for n in _NON_PUBLIC)
_PROTECTED_R = tuple(_rng(ipaddress.ip_network(ip)) for ip in PROTECTED_IPS)


# ---------------------------------------------------------------- regex checks
#
# Two layers, both allowlists; anything not listed is rejected (fail closed).
#
# 1. RAW TEXT (before parsing; Python `re` is not PCRE, so the text must mean the same in both):
#    printable ASCII from a fixed character set; escapes limited to \. \- \/ \_ \d \w \s \b
#    \xHH (printable) and escaped metacharacters; `(` only as `(?:` or a plain group; no `[:` `[.`
#    `[=`, no `[` inside a class, no `${`; `{m}` `{m,}` `{m,n}` quantifiers only; `^` only first
#    and `$` only last (no \A \Z \z). Everything else (lookaround, flags, named groups, comments,
#    backreferences, \u \U \N \p \Q \K \G \R \X, octal, ...) is rejected here.
# 2. PARSED `re` AST: single-character atoms, at most ONE alternation (of plain literal strings
#    with pairwise distinct first characters), at most 4 groups, repeats only on one character.
#
# Caps: at most ONE unbounded repeat (*, +, {m,}) and at most THREE bounded ones (?, {m,n}); the
# product of the bounded option counts (hi - lo + 1; `?` counts 2) is <= 256 (each count <= 64).
# With no nested repeats, no repeat on a group and at most one alternation, exponential and cubic
# backtracking cannot occur. HONEST BOUND, n = subject length: the worst allowed pattern costs
# about 256 * (n + 1) * len(pattern) steps per start position, so a pattern WITHOUT an unbounded
# repeat is O(n) and one with it is O(n^2) when unanchored (a `\s+select` against a long
# whitespace run), O(n) when it starts with `^`. Anchoring is NOT required: that would forbid
# nearly every useful signature (`union\s+select`). THE DEPLOY UNIT MUST configure
# SecPcreMatchLimit and SecPcreMatchLimitRecursion and a request body size limit
# (SecRequestBodyLimit / LimitRequestBody) on the WAF node: they, not this validator, cap the
# real cost of an O(n^2) pattern on a large input.
# The compile + one short match at the end is a sanity probe only.

_PY_OK = tuple(sys.version_info)[:2] >= (3, 11)  # re._parser internals are only trusted from 3.11
_sre: Any = None
_MAXREPEAT = 0
try:
    _sre = importlib.import_module("re._parser")
    _MAXREPEAT = int(importlib.import_module("re._constants").MAXREPEAT)
except (ImportError, AttributeError, TypeError, ValueError):
    _sre = None
AVAILABLE = _PY_OK and _sre is not None and _MAXREPEAT > 0  # False: every regex is refused
_SINGLE = frozenset({"LITERAL", "NOT_LITERAL", "ANY", "IN"})  # one character per match
_REPEATS = frozenset({"MAX_REPEAT", "MIN_REPEAT"})
_ANCHORS = frozenset({"AT_BEGINNING", "AT_END", "AT_BOUNDARY"})
_SET_OPS = frozenset({"NEGATE", "LITERAL", "RANGE", "CATEGORY"})
_CATEGORIES = frozenset({"CATEGORY_DIGIT", "CATEGORY_WORD", "CATEGORY_SPACE"})
MAX_BOUND = 64  # largest {m,n} count
MAX_PRODUCT = 256  # product of the upper bounds of all variable bounded repeats
MAX_BOUNDED = 3
MAX_UNBOUNDED = 1
MAX_BRANCHES = 16  # alternatives in the single allowed alternation
MAX_GROUPS = 4  # groups of every kind
MIN_WIDTH = 4  # shortest possible match, in characters
MIN_LITERALS = 4  # literal characters every match must contain (>= 8 on STRICT_LEN_VARS)
_RX_CHARS = frozenset(string.ascii_letters + string.digits + " _-/:;,<>=!@#%&~`^$.*+?{}[]()|\\")
_ESC_PLAIN = frozenset(".-/_()[]{}|*+?^$")  # escaped metacharacters; NOT `\\` (Apache may fold it)
_ESC_CLASS = frozenset("dws")
_QUANT = re.compile(r"\{[0-9]{1,3}(?:,[0-9]{0,3})?\}")
_HEX2 = re.compile(r"[0-9a-fA-F]{2}")
_COMPILE_ERRORS = (re.error, RecursionError, OverflowError, ValueError, IndexError)
_AST_ERRORS = (IndexError, ValueError, TypeError, AttributeError, KeyError, RecursionError)


@dataclass
class _Rx:
    errs: dict[str, str] = field(default_factory=dict)
    bounded: int = 0
    unbounded: int = 0
    branches: int = 0
    product: int = 1

    def bad(self, code: str, message: str) -> None:
        self.errs.setdefault(code, message)


def _raw_errors(p: str) -> dict[str, str]:
    """Layer 1: the raw pattern text (see the block comment above)."""
    st = _Rx()
    for seq in ("[:", "[.", "[="):
        if seq in p:
            st.bad("unsupported_construct", "POSIX classes and collating elements are not allowed")
    if "${" in p:
        st.bad("macro_not_allowed", "'${' is not allowed")
    n, i, groups, cls = len(p), 0, 0, False
    while i < n:
        c = p[i]
        e = p[i + 1 : i + 2]
        if c not in _RX_CHARS:
            st.bad("bad_characters", "character not allowed in a pattern")
        elif c == "\\":
            if e == "x":
                m = _HEX2.fullmatch(p, i + 2, i + 4)
                if m is None or not 0x20 <= int(m.group(), 16) <= 0x7E or m.group().lower() == "5c":
                    st.bad("bad_escape", "\\x needs two hex digits of a printable character")
                i += 4
                continue
            if not (e in _ESC_PLAIN or e in _ESC_CLASS or (e == "b" and not cls)):
                st.bad("bad_escape", "escape sequence not allowed")
            i += 2
            continue
        elif cls:
            if c == "[":
                st.bad("unsupported_construct", "'[' inside a character class")
            elif c == "]":
                cls = False
        elif c == "[":
            cls = True
            if p[i + 1 + (e == "^") : i + 2 + (e == "^")] == "]":
                st.bad("unsupported_construct", "']' first in a character class")
        elif c == "(":
            groups += 1
            nxt = p[i + 1 : i + 3]
            if nxt[:1] == "*" or (nxt[:1] == "?" and nxt != "?:"):
                st.bad("unsupported_construct", "only plain and (?: groups are allowed")
        elif c == "{":
            m = _QUANT.match(p, i)
            if m is None:
                st.bad("bad_quantifier", "only {m}, {m,} and {m,n} quantifiers are allowed")
            else:
                i = m.end()
                continue
        elif (c == "^" and i != 0) or (c == "$" and i != n - 1):
            st.bad("anchor_misplaced", "^ only at the start and $ only at the end")
        i += 1
    if groups > MAX_GROUPS:
        st.bad("too_many_groups", f"more than {MAX_GROUPS} groups")
    return st.errs


def _walk(seq: Any, st: _Rx) -> None:
    """Layer 2: the parsed AST."""
    for op, av in seq:
        name = str(op)
        if name in ("LITERAL", "NOT_LITERAL", "ANY"):
            continue
        if name == "IN":
            for sop, sav in av:
                if str(sop) not in _SET_OPS or (
                    str(sop) == "CATEGORY" and str(sav) not in _CATEGORIES
                ):
                    st.bad("unsupported_construct", "character class item not allowed")
        elif name == "AT":
            if str(av) not in _ANCHORS:
                st.bad("unsupported_construct", "anchor not allowed")
        elif name == "SUBPATTERN":
            if av[1] or av[2]:
                st.bad("inline_flags", "inline flags are not allowed")
            _walk(av[3], st)
        elif name == "BRANCH":
            st.branches += 1
            alts = av[1]
            firsts = [b[0][1] for b in alts if len(b) and str(b[0][0]) == "LITERAL"]
            if (
                len(alts) > MAX_BRANCHES
                or any(not len(b) or any(str(o) != "LITERAL" for o, _ in b) for b in alts)
                or len(set(firsts)) != len(alts)
            ):
                st.bad(
                    "bad_alternation",
                    "alternatives must be plain strings with distinct first characters "
                    "(use @pm for word lists)",
                )
        elif name in _REPEATS:
            lo, hi, sub = av
            unb = hi >= _MAXREPEAT
            inner = str(sub[0][0]) if len(sub) == 1 else ""
            if inner in _REPEATS:
                st.bad("nested_repeat", "nested repeats are not allowed")
            elif inner not in _SINGLE:
                st.bad("repeat_on_group", "a repeat may only apply to a single character")
            if unb:
                st.unbounded += 1
            else:
                st.bounded += 1
                st.product *= hi - lo + 1  # the number of ways the repeat can match
            if lo > MAX_BOUND or (not unb and hi > MAX_BOUND):
                st.bad("repeat_too_large", f"repeat count above {MAX_BOUND}")
        elif name == "GROUPREF":
            st.bad("backreference", "backreferences are not allowed")
        else:  # lookaround, atomic/possessive, conditional, recursion, ...
            st.bad("unsupported_construct", "regex construct not allowed")


def _lits(seq: Any) -> str:
    """Literal characters EVERY match must contain (alternation: the weakest branch)."""
    out = ""
    for op, av in seq:
        name = str(op)
        if name == "LITERAL":
            out += chr(av)
        elif name == "SUBPATTERN":
            out += _lits(av[3])
        elif name == "BRANCH":
            out += min((_lits(b) for b in av[1]), key=len)
        elif name in _REPEATS and len(av[2]) == 1 and str(av[2][0][0]) == "LITERAL":
            out += chr(av[2][0][1]) * int(av[0])
    return out


def _pure_literal(tree: Any) -> str | None:
    """The text a pattern matches when it is nothing but literals (+ ^ / $), else None."""
    text = ""
    for op, av in tree:
        if str(op) == "LITERAL":
            text += chr(av)
        elif str(op) != "AT":
            return None
    return text


def _weak_literal(w: str, low: int, high: int) -> str | None:
    """Why a plain match string is too weak (None = fine). Shared by @rx literals and @pm etc."""
    if not low <= len(w) <= high:
        return f"match strings must be {low}-{high} chars"
    if w.lower() in NOISE_TOKENS:
        return "match string is too common"
    if sum(c.isalnum() for c in w) < 3 or len(set(w)) == 1:
        return "match string is too weak (needs 3 letters/digits, not one repeated character)"
    return None


def _structure(pattern: str, pos: int | None, strict: bool) -> list[RuleError]:
    try:
        tree = _sre.parse(pattern)
    except _COMPILE_ERRORS:
        return [RuleError("bad_regex", "pattern does not compile", pos)]
    st = _Rx()
    if tree.state.flags & ~int(re.UNICODE):
        st.bad("inline_flags", "inline flags are not allowed (use t:lowercase)")
    if tree.state.groupdict:
        st.bad("named_group", "named groups are not allowed")
    _walk(tree, st)
    if st.branches > 1:
        st.bad("bad_alternation", "at most one alternation per pattern")
    if st.bounded > MAX_BOUNDED:
        st.bad("too_many_repeats", f"more than {MAX_BOUNDED} bounded repeats")
    if st.unbounded > MAX_UNBOUNDED:
        st.bad("too_many_unbounded", f"more than {MAX_UNBOUNDED} unbounded repeat")
    if st.product > MAX_PRODUCT:
        st.bad("repeat_product", f"repeat bounds multiply to more than {MAX_PRODUCT}")
    if st.errs:
        return [RuleError(c, m, pos) for c, m in st.errs.items()]
    lits = _lits(tree)
    alnum = sum(c.isalnum() for c in lits)
    if (
        tree.getwidth()[0] < MIN_WIDTH
        or len(lits) < (8 if strict else MIN_LITERALS)
        or not (alnum >= 4 or (len(set(lits)) >= 3 and alnum >= 2))
    ):
        return [RuleError("over_broad", "pattern can match too few characters", pos)]
    text = _pure_literal(tree)
    weak = _weak_literal(text, 8 if strict else MIN_VALUE, MAX_PATTERN) if text else None
    if weak:
        return [RuleError("over_broad", weak, pos)]
    try:  # sanity probe only: the structure above is what keeps matching cheap
        rx = re.compile(pattern)
        if rx.search("") is not None:
            return [RuleError("over_broad", "pattern matches the empty string", pos)]
        rx.search("skynet probe 1234")
    except _COMPILE_ERRORS:
        return [RuleError("bad_regex", "pattern does not compile", pos)]
    return []


def check_regex(pattern: str, pos: int | None = None, strict: bool = False) -> list[RuleError]:
    """Allowlist check for an @rx pattern (see the block comment above). Never raises.
    `strict`: the rule reads REQUEST_HEADERS / REQUEST_URI / REQUEST_COOKIES (>= 8 literals)."""
    if not AVAILABLE:
        return [RuleError("validator_unavailable", "regex validator unavailable", pos)]
    if not pattern:
        return [RuleError("empty_pattern", "empty pattern matches everything", pos)]
    if len(pattern) > MAX_PATTERN:
        return [RuleError("pattern_too_long", f"pattern over {MAX_PATTERN} chars", pos)]
    raw = _raw_errors(pattern)
    if raw:
        return [RuleError(c, m, pos) for c, m in raw.items()]
    try:
        return _structure(pattern, pos, strict)
    except _AST_ERRORS:
        return [RuleError("unsupported_construct", "regex construct not allowed", pos)]


# ---------------------------------------------------------------- SecRule


def _tokens(s: str, i: int) -> list[tuple[str, int]] | None:
    """Split the arguments after `SecRule `: bare or "double quoted". NO escapes: a quoted token
    ends at the next `"`, may not end in a backslash, and a bare token may not contain `"`."""
    out: list[tuple[str, int]] = []
    n = len(s)
    while True:
        while i < n and s[i] == " ":
            i += 1
        if i >= n:
            return out
        start = i
        if s[i] == '"':
            j = s.find('"', i + 1)
            if j < 0 or s[i + 1 : j].endswith("\\") or (j + 1 < n and s[j + 1] != " "):
                return None  # unterminated, escaped quote, or junk glued to the closing quote
            out.append((s[i + 1 : j], start))
            i = j + 1
        else:
            while i < n and s[i] != " ":
                if s[i] == '"':
                    return None
                i += 1
            out.append((s[start:i], start))


def _variables(v: str, pos: int) -> tuple[list[str], list[RuleError]]:
    errs: list[RuleError] = []
    names: list[str] = []
    parts = v.split("|")
    if len(parts) > 8:
        errs.append(RuleError("too_many_variables", "at most 8 variables", pos))
    for part in parts[:8]:
        name, sep, sel = part.partition(":")
        names.append(name)
        if name not in VARIABLES:
            errs.append(RuleError("variable_not_allowed", "variable not in the allowlist", pos))
        elif sep and (name not in SELECTABLE or not _SELECTOR.fullmatch(sel)):
            errs.append(RuleError("bad_selector", "selector not allowed here", pos))
        elif not sep and name in SELECTOR_REQUIRED:
            errs.append(RuleError("selector_required", f"{name} needs a :selector", pos))
    return names, errs


def _ip_errors(arg: str, pos: int) -> list[RuleError]:
    items = arg.split(",")
    if len(items) > 50:
        return [RuleError("too_many_ips", "at most 50 addresses", pos)]
    errs: list[RuleError] = []
    seen: list[tuple[int, int, int]] = []
    for it in items:
        try:
            if not _IP_TOKEN.fullmatch(it):  # no hostmask / dotted mask, whitespace or zone id
                raise ValueError("token")
            net = ipaddress.ip_network(it, strict=True)
        except ValueError:
            errs.append(RuleError("bad_ip", "not an IP or CIDR", pos))
            continue
        r = _rng(net)
        if any(_overlap(r, o) for o in seen):
            errs.append(RuleError("duplicate_ip", "duplicate or overlapping address", pos))
        seen.append(r)
        if net.prefixlen < (24 if net.version == 4 else 48):
            errs.append(RuleError("ip_too_broad", "network too large (min /24, IPv6 /48)", pos))
        if isinstance(net, ipaddress.IPv6Network) and net.network_address.ipv4_mapped:
            errs.append(RuleError("non_public_ip", "IPv4-mapped IPv6 is not allowed", pos))
        if any(_overlap(r, b) for b in _NON_PUBLIC_R):
            errs.append(RuleError("non_public_ip", "private/loopback/reserved range", pos))
        if any(_overlap(r, b) for b in _PROTECTED_R):
            errs.append(RuleError("protected_destination", "covers a protected address", pos))
    return errs


def _operator(tok: str, pos: int, names: list[str]) -> list[RuleError]:
    m = _OPERATOR.match(tok)
    if not m:
        return [RuleError("bad_operator", "operator must be an explicit @name", pos)]
    op, arg = m.group(1), m.group(2)
    if "REMOTE_ADDR" in names and op != "ipMatch":
        return [RuleError("bad_operator", "REMOTE_ADDR only allows @ipMatch", pos)]
    if op in OPS_NOARG:
        return [] if arg is None else [RuleError("bad_operator", f"@{op} takes no argument", pos)]
    if op not in OPS_ARG:
        return [RuleError("operator_not_allowed", "operator not in the allowlist", pos)]
    if not arg:
        return [RuleError("empty_pattern", "operator argument is empty", pos)]
    if arg != arg.strip(" 	"):  # also catches a double space after the operator
        return [RuleError("operator_whitespace", "argument has leading/trailing space", pos)]
    if "%{" in arg or "${" in arg:
        return [RuleError("macro_not_allowed", "macros are not allowed in operators", pos)]
    if "'" in arg or '"' in arg:
        return [RuleError("quote_not_allowed", "quotes are not allowed in operators", pos)]
    strict = bool(STRICT_LEN_VARS & set(names))
    if op == "rx":
        return check_regex(arg, pos, strict)
    if "\\" in arg:
        return [RuleError("bad_operator", "backslash only allowed in @rx", pos)]
    if op == "ipMatch":
        errs = _ip_errors(arg, pos)
        if names != ["REMOTE_ADDR"]:
            errs.append(RuleError("bad_operator", "@ipMatch only on REMOTE_ADDR", pos))
        return errs
    if len(arg) > MAX_PATTERN:
        return [RuleError("pattern_too_long", f"argument over {MAX_PATTERN} chars", pos)]
    words = arg.split(" ") if op == "pm" else [arg]
    low = MIN_VALUE_STRICT if strict else MIN_VALUE
    if len(words) > MAX_PM_WORDS:
        return [RuleError("over_broad", f"at most {MAX_PM_WORDS} words", pos)]
    for w in words:
        why = _weak_literal(w, low, 64)
        if why:
            return [RuleError("over_broad", why, pos)]
    return []


def _text_value(name: str, v: str, pos: int) -> list[RuleError]:
    if not v or len(v) > 200 or "\\" in v:
        return [RuleError("bad_action_value", f"bad {name} value", pos)]
    if "%{" in v:
        rest = v
        if name == "logdata":
            for macro in _LOGDATA_OK:
                rest = rest.replace(macro, "")
        if "%{" in rest:
            return [RuleError("macro_not_allowed", f"macro not allowed in {name}", pos)]
    return []


def _split_actions(s: str) -> list[str] | None:
    parts: list[str] = []
    cur: list[str] = []
    quoted = False
    for ch in s:
        if ch == "'":
            quoted = not quoted
        if ch == "," and not quoted:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    if quoted:
        return None
    parts.append("".join(cur))
    return [p.strip(" ") for p in parts]


def _actions(s: str, pos: int, want_id: int) -> list[RuleError]:
    parts = _split_actions(s)
    if parts is None:
        return [RuleError("syntax", "unbalanced quote in actions", pos)]
    errs: list[RuleError] = []
    seen: dict[str, int] = {}
    status = ""
    for part in parts:
        name, sep, val = part.partition(":")
        if not _NAME.fullmatch(name):
            errs.append(RuleError("action_not_allowed", "malformed action", pos))
            continue
        if val.startswith("'") and val.endswith("'") and len(val) >= 2:
            val = val[1:-1]
        elif "'" in val:
            errs.append(RuleError("syntax", "bad quoting in an action value", pos))
            continue
        if "'" in val or '"' in val:  # an embedded quote could smuggle further actions
            errs.append(RuleError("quote_not_allowed", "quotes are not allowed in values", pos))
            continue
        seen[name] = seen.get(name, 0) + 1
        if name in DISRUPTIVE or name in FLAGS:
            if sep:
                errs.append(RuleError("bad_action_value", f"{name} takes no value", pos))
        elif name == "id":
            if not val.isdigit() or len(val) > 9 or not ID_BASE <= int(val) <= ID_MAX:
                errs.append(RuleError("id_out_of_range", "id outside 1000000-1999999", pos))
            elif int(val) != want_id:
                errs.append(RuleError("id_mismatch", "id does not match the rule reference", pos))
        elif name == "phase":
            if val not in PHASES:
                errs.append(RuleError("bad_phase", "phase must be 1-4", pos))
        elif name == "status":
            status = val
            if val not in STATUSES:
                errs.append(RuleError("bad_status", "status not allowed", pos))
        elif name == "severity":
            if val.upper() not in SEVERITIES:
                errs.append(RuleError("bad_severity", "unknown severity", pos))
        elif name in ("msg", "logdata", "tag"):
            errs += _text_value(name, val, pos)
        elif name == "t":
            if val not in TRANSFORMS:
                errs.append(RuleError("transform_not_allowed", "transformation not allowed", pos))
        elif name == "setvar":
            if not _SETVAR.fullmatch(val):
                errs.append(RuleError("setvar_not_allowed", "only tx anomaly scoring", pos))
        elif name in DANGEROUS:
            errs.append(RuleError("action_dangerous", f"action '{name}' is forbidden", pos))
        else:
            errs.append(RuleError("action_not_allowed", f"action '{name}' not allowed", pos))
    limits = {"t": 8, "tag": 10, "setvar": 2, "msg": 1, "logdata": 1}
    for name, count in seen.items():
        if count > limits.get(name, 1):
            errs.append(RuleError("duplicate_action", f"too many '{name}' actions", pos))
    for need in ("id", "phase"):
        if need not in seen:
            errs.append(RuleError("missing_action", f"'{need}' is required", pos))
    if seen.get("setvar") and seen.get("pass"):  # scoring that never blocks is never wanted here
        errs.append(RuleError("setvar_not_allowed", "setvar cannot be combined with pass", pos))
    if sum(seen.get(d, 0) for d in DISRUPTIVE) != 1:
        errs.append(RuleError("missing_action", "exactly one of deny/block/pass", pos))
    if seen.get("block") and status != "403":  # `block` otherwise follows SecDefaultAction
        errs.append(RuleError("missing_action", "block requires an explicit status:403", pos))
    return errs


def _modsecurity(content: str, rule_ref: str) -> list[RuleError]:
    if "${" in content:  # Apache env expansion: banned in EVERY field
        return [RuleError("macro_not_allowed", "'${' is not allowed", content.find("${"))]
    if content != content.strip(" ") or content.endswith("\\"):
        return [RuleError("syntax", "leading/trailing spaces or trailing backslash", None)]
    if not content.startswith("SecRule "):
        return [RuleError("directive_not_allowed", "only a single SecRule is allowed", 0)]
    toks = _tokens(content, len("SecRule "))
    if toks is None or len(toks) < 3:
        return [RuleError("syntax", "expected SecRule VARIABLES OPERATOR ACTIONS", None)]
    if len(toks) > 3:
        code = (
            "multiple_directives"
            if toks[3][0].startswith(("SecRule", "SecAction", "Include", "SecMarker"))
            else "syntax"
        )
        return [RuleError(code, "exactly one SecRule directive is allowed", toks[3][1])]
    names, errs = _variables(toks[0][0], toks[0][1])
    errs += _operator(toks[1][0], toks[1][1], names)
    errs += _actions(toks[2][0], toks[2][1], modsec_id(rule_ref))
    return errs


def id_errors(content: str, rule_ref: str) -> list[RuleError]:
    """Cheap check (no regex parsing) that the one `id` action equals the id for `rule_ref`."""
    toks = _tokens(content, len("SecRule "))
    parts = _split_actions(toks[2][0]) if toks and len(toks) == 3 else None
    if parts is None or [p for p in parts if p.partition(":")[0] == "id"] != [
        f"id:{modsec_id(rule_ref)}"
    ]:
        return [RuleError("id_mismatch", "id does not match the rule reference", None)]
    return []


# ---------------------------------------------------------------- entry point


def validate_rule(
    rule_type: str, content: str, rule_ref: str, extra_protected: frozenset[str] = frozenset()
) -> list[RuleError]:
    """All problems with `content` (empty list = valid). Never raises for bad content."""
    if rule_type not in ("modsecurity", "dns_block"):
        return [RuleError("bad_rule_type", "unsupported rule type", None)]
    if not content.strip():
        return [RuleError("empty", "rule content is empty", None)]
    if len(content.encode()) > MAX_CONTENT:
        return [RuleError("too_large", f"content over {MAX_CONTENT} bytes", None)]
    if "\n" in content or "\r" in content:
        return [RuleError("multiline", "content must be a single line", None)]
    for i, ch in enumerate(content):  # printable ASCII only: no controls, bidi, zero-width, NFKC
        if not 0x20 <= ord(ch) <= 0x7E:
            return [RuleError("invalid_characters", "printable ASCII only", i)]
    if rule_type == "dns_block":
        try:
            d = norm_domain(content)
        except ValueError:
            return [RuleError("invalid_domain", "not a public multi-label domain", None)]
        if d != content:
            return [RuleError("not_canonical", "domain must be lowercase, no dot or spaces", None)]
        if is_protected("domain", d, extra_protected) or any(
            d == n or d.endswith("." + n) for n in DNS_BLOCK_NEVER
        ):
            return [RuleError("protected_destination", "domain is protected", None)]
        return []
    try:
        modsec_id(rule_ref)
    except ValueError:
        return [RuleError("bad_rule_ref", "malformed rule reference", None)]
    if not AVAILABLE:
        return [RuleError("validator_unavailable", "rule validator unavailable", None)]
    return _modsecurity(content, rule_ref)
