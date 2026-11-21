"""Table tests for the pure rule validator (synthetic rules only)."""

import hashlib
from typing import Any

import pytest

from gateway.intel.normalize import norm_ip
from gateway.rules import validate
from gateway.rules.validate import content_sha256, modsec_id, validate_rule

REF = "SKYNET-100001"  # -> ModSecurity id 1000001
ACT = (
    "id:1000001,phase:2,block,status:403,capture,t:none,t:urlDecodeUni,t:lowercase,"
    "msg:'SKYNET: SQLi',severity:'CRITICAL'"
)
RX = r"@rx union\s+select"
IP_ACT = "id:1000001,phase:1,deny,status:403,log"


def sr(op: str = RX, actions: str = ACT, variables: str = "ARGS") -> str:
    return f'SecRule {variables} "{op}" "{actions}"'


def codes(
    content: str, rule_type: str = "modsecurity", extra: frozenset[str] = frozenset()
) -> set[str]:
    return {e.code for e in validate_rule(rule_type, content, REF, extra)}


def test_helpers() -> None:
    assert modsec_id("SKYNET-100001") == 1_000_001
    assert modsec_id("SKYNET-199999") == 1_099_999
    with pytest.raises(ValueError):
        modsec_id("SKYNET-1")
    assert content_sha256("abc") == hashlib.sha256(b"abc").hexdigest()


VALID = [
    sr(),
    sr(r"@rx <script[^>]*>"),
    sr(r"@rx ^/wp-login\.php$"),
    sr(r"@rx union[ ]select"),
    sr(r"@rx \x27or\s+1=1"),
    sr(r"@rx \.\./\.\./etc"),
    sr(r"@rx <script[^>]*>[^<]{0,64}</script>"),
    sr(r"@rx \bselect\b.{0,50}\bfrom\b"),
    sr(r"@rx (?:union|select)\s+all"),
    sr("@detectSQLi", variables="ARGS|ARGS_NAMES|REQUEST_COOKIES:sess"),
    sr("@detectXSS", variables="REQUEST_HEADERS:User-Agent|QUERY_STRING"),
    sr("@contains ../etc/passwd", variables="REQUEST_URI"),
    sr("@beginsWith /admin", variables="REQUEST_FILENAME"),
    sr("@endsWith .php", variables="REQUEST_FILENAME"),
    sr("@streq /wp-login.php", variables="REQUEST_URI"),
    sr("@pm union select drop", variables="ARGS"),
    sr("@ipMatch 45.33.32.156,185.199.108.0/24", IP_ACT, "REMOTE_ADDR"),
    sr("@ipMatch 2a00:1450:4001::/48", IP_ACT, "REMOTE_ADDR"),
    sr(
        actions="id:1000001,phase:2,deny,status:403,log,"
        "logdata:'Matched Data: %{MATCHED_VAR} in %{MATCHED_VAR_NAME}'"
    ),
    sr(
        actions="id:1000001,phase:2,deny,status:403,tag:'attack-sqli',tag:'SKYNET/AI_GENERATED',"
        "setvar:'tx.anomaly_score_pl1=+%{tx.critical_anomaly_score}'"
    ),
    sr(actions="id:1000001,phase:4,block,status:403,setvar:'tx.anomaly_score=+5'"),
]


@pytest.mark.parametrize("content", VALID)
def test_valid_modsecurity(content: str) -> None:
    assert validate_rule("modsecurity", content, REF) == []


ESCAPED_QUOTE = (
    'SecRule ARGS "@rx abcdef" "id:1000001,phase:2,deny,msg:\'a\\" ,ctl:ruleEngine=Off,x:\'"'
)
BAD = [
    # structure
    ("", "empty"),
    ("   ", "empty"),
    (sr() + "\n" + sr(), "multiline"),
    (sr() + " " + sr(), "multiple_directives"),
    (sr() + ' SecAction "id:1000002,phase:1,pass"', "multiple_directives"),
    ('SecAction "id:1000001,phase:1,pass"', "directive_not_allowed"),
    ("Include /etc/passwd", "directive_not_allowed"),
    ("SecRuleRemoveById 942100", "directive_not_allowed"),
    ("SecRuleUpdateActionById 1 deny", "directive_not_allowed"),
    ("SecRuleEngine Off", "directive_not_allowed"),
    ("SecMarker END", "directive_not_allowed"),
    ("SecDefaultAction phase:2,pass", "directive_not_allowed"),
    ("secrule ARGS x y", "directive_not_allowed"),
    (" " + sr(), "syntax"),
    ('SecRule ARGS "@rx foo"', "syntax"),
    ('SecRule ARGS "@rx foo" "id:1000001,phase:2,block', "syntax"),
    # operators
    (sr("@inspectFile /bin/sh"), "operator_not_allowed"),
    (sr("@exec /bin/sh"), "operator_not_allowed"),
    (sr("@rsub s/a/b/"), "operator_not_allowed"),
    (sr("@verifyCC 1"), "operator_not_allowed"),
    (sr("@nonsense x"), "operator_not_allowed"),
    (sr("union select"), "bad_operator"),
    (sr("!@rx foo.bar"), "bad_operator"),
    (sr("@detectSQLi x"), "bad_operator"),
    (sr("@rx foo%{tx.x}"), "macro_not_allowed"),
    (sr("@contains ab"), "over_broad"),
    (sr("@pm a bc"), "over_broad"),
    # variables
    (sr(variables="ENV"), "variable_not_allowed"),
    (sr(variables="TX:foo"), "variable_not_allowed"),
    (sr(variables="&ARGS"), "variable_not_allowed"),
    (sr(variables="REQUEST_URI:x"), "bad_selector"),
    (sr(variables="|".join(["ARGS"] * 9)), "too_many_variables"),
    # ids / phase / structure of actions
    (sr(actions=ACT.replace("id:1000001", "id:1")), "id_out_of_range"),
    (sr(actions=ACT.replace("id:1000001", "id:942100")), "id_out_of_range"),
    (sr(actions=ACT.replace("id:1000001", "id:2000000")), "id_out_of_range"),
    (sr(actions=ACT.replace("id:1000001", "id:1000002")), "id_mismatch"),
    (sr(actions=ACT.replace("id:1000001", "id:@@ID@@")), "id_out_of_range"),
    (sr(actions=ACT.replace("id:1000001,", "")), "missing_action"),
    (sr(actions=ACT.replace("phase:2,", "")), "missing_action"),
    (sr(actions=ACT.replace("phase:2", "phase:6")), "bad_phase"),
    (sr(actions=ACT.replace("block", "deny,block")), "missing_action"),
    (sr(actions=ACT.replace("block,", "")), "missing_action"),
    (sr(actions=ACT + ",id:1000001"), "duplicate_action"),
    (sr(actions=ACT + ",status:418"), "bad_status"),
    (sr(actions=ACT + ",severity:'LOUD'"), "bad_severity"),
    (sr(actions=ACT + ",t:sha1"), "transform_not_allowed"),
    (sr(actions=ACT + ",msg:'x %{tx.a}'"), "macro_not_allowed"),
    (sr(actions=ACT + ",logdata:'%{ARGS.x}'"), "macro_not_allowed"),
    (sr(actions=ACT + ",setvar:'tx.foo=1'"), "setvar_not_allowed"),
    (sr(actions=ACT + ",setvar:'ip.x=+1'"), "setvar_not_allowed"),
    (sr(actions=ACT + ",bogus"), "action_not_allowed"),
    (sr(actions=ACT + ",ALLOW"), "action_not_allowed"),
    # dangerous actions
    (sr(actions=ACT + ",allow"), "action_dangerous"),
    (sr(actions=ACT + ",ctl:ruleEngine=Off"), "action_dangerous"),
    (sr(actions=ACT + ",exec:/bin/sh"), "action_dangerous"),
    (sr(actions=ACT + ",proxy:http://evil.example.net/"), "action_dangerous"),
    (sr(actions=ACT + ",redirect:http://evil.example.net/"), "action_dangerous"),
    (sr(actions=ACT + ",setenv:a=b"), "action_dangerous"),
    (sr(actions=ACT + ",skipAfter:END"), "action_dangerous"),
    (sr(actions=ACT + ",chain"), "action_dangerous"),
    (sr(actions=ACT + ",initcol:ip=%{remote_addr}"), "action_dangerous"),
    (sr(actions=ACT + ",drop"), "action_dangerous"),
    # regex: not in the structural safe subset
    (sr("@rx " + "a?" * 30 + "a" * 30), "too_many_repeats"),
    (sr("@rx a?b?c?d?wxyz"), "too_many_repeats"),
    (sr("@rx a*b*cdef"), "too_many_unbounded"),
    (sr("@rx (a+)+bcde"), "repeat_on_group"),
    (sr("@rx (a*)*bcde"), "repeat_on_group"),
    (sr("@rx (a|a)*bcde"), "repeat_on_group"),
    (sr("@rx (?:ab)+cdef"), "repeat_on_group"),
    (sr("@rx (abcd)?efgh"), "repeat_on_group"),
    (sr("@rx (?:(?:a{255}){255}){255}"), "repeat_too_large"),
    (sr("@rx (?:a+){2,5}bcde"), "nested_repeat"),
    (sr("@rx (?:(?:a{2}){2}){2}bcde"), "nested_repeat"),
    (sr("@rx (?=abcd)efgh"), "unsupported_construct"),
    (sr("@rx (?!abcd)efgh"), "unsupported_construct"),
    (sr("@rx (?<=abcd)efgh"), "unsupported_construct"),
    (sr("@rx (?<!abcd)efgh"), "unsupported_construct"),
    (sr("@rx (?>abcd)efgh"), "unsupported_construct"),
    (sr("@rx (?#abcd)efgh"), "unsupported_construct"),
    (sr("@rx (a)?(?(1)bcde|fghi)"), "unsupported_construct"),
    (sr(r"@rx (abcd)\1"), "bad_escape"),
    (sr("@rx (?R)"), "unsupported_construct"),
    (sr("@rx (?P<x>abcd)efgh"), "unsupported_construct"),
    (sr("@rx (?i)abcdefgh"), "unsupported_construct"),
    (sr("@rx (?s)abcdefgh"), "unsupported_construct"),
    (sr("@rx (?i:abcd)efgh"), "unsupported_construct"),
    (sr("@rx abcd(?i)"), "unsupported_construct"),
    (sr("@rx a{1000}bcde"), "bad_quantifier"),
    (sr("@rx a{65}bcde"), "repeat_too_large"),
    (sr("@rx a{100,}bcde"), "repeat_too_large"),
    (sr("@rx a.*b.*c.*d"), "too_many_unbounded"),
    (sr("@rx a+b+cdefg+"), "too_many_unbounded"),
    (sr("@rx a{0,64}bc{0,64}defg"), "repeat_product"),
    (sr("@rx (?:" + "|".join(c * 4 for c in "abcdefghijklmnopq") + ")wxyz"), "bad_alternation"),
    (sr("@rx ((((((abcd))))))"), "too_many_groups"),
    (sr("@rx (a)(b)(c)(d)(e)wxyz"), "too_many_groups"),
    (sr("@rx (abcd"), "bad_regex"),
    (sr("@rx [abcd"), "bad_regex"),
    (sr("@rx a" + "b" * 600), "pattern_too_long"),
    # regex: over-broad (too narrow a literal core or too short a match)
    (sr("@rx .*"), "over_broad"),
    (sr("@rx ^"), "over_broad"),
    (sr("@rx $"), "over_broad"),
    (sr("@rx ."), "over_broad"),
    (sr("@rx .+"), "over_broad"),
    (sr("@rx e"), "over_broad"),
    (sr("@rx abc"), "over_broad"),
    (sr("@rx [a-z0-9]"), "over_broad"),
    (sr("@rx [a-z]+"), "over_broad"),
    (sr("@rx a|b|c|d"), "over_broad"),
    (sr("@rx a|"), "bad_alternation"),
    (sr(r"@rx [\s\S]"), "bad_escape"),
    (sr("@rx (?:)"), "over_broad"),
    (sr("@rx ^(?:GET|POST)$"), "over_broad"),
    (sr(r"@rx \d+"), "over_broad"),
    (sr(r"@rx \d+\s*"), "too_many_unbounded"),
    (sr("@rx"), "empty_pattern"),
    # short match strings
    (sr("@streq GET", variables="REQUEST_URI"), "over_broad"),
    (sr("@contains abc"), "over_broad"),
    (sr("@beginsWith /ab"), "over_broad"),
    (sr("@endsWith .js"), "over_broad"),
    (sr("@pm abcd ef"), "over_broad"),
    # variables vs operators
    (sr("@streq GET", variables="REQUEST_METHOD"), "variable_not_allowed"),
    (sr("@rx ^(?:GET|POST)$", variables="REQUEST_METHOD"), "variable_not_allowed"),
    (sr("@detectSQLi", variables="REQUEST_METHOD"), "variable_not_allowed"),
    (sr("@rx abcdefgh", variables="REMOTE_ADDR"), "bad_operator"),
    (sr("@streq 1.2.3.4", variables="REMOTE_ADDR"), "bad_operator"),
    (sr("@contains 1.2.3", variables="REMOTE_ADDR"), "bad_operator"),
    # embedded quotes / macros / escapes / whitespace
    (sr(actions="id:1000001,phase:2,deny,msg:'a'',ctl:ruleEngine=Off,x:'"), "quote_not_allowed"),
    (sr(actions="id:1000001,phase:2,deny,tag:'a\"b'"), "syntax"),
    (sr(actions="id:1000001,phase:2,deny,logdata:'%{MATCHED_VAR}%{tx.x}'"), "macro_not_allowed"),
    (sr(actions="id:1000001,phase:2,deny,msg:'%{MATCHED_VAR}'"), "macro_not_allowed"),
    (sr("@rx foo'bar"), "quote_not_allowed"),
    (sr("@contains ab'cd"), "quote_not_allowed"),
    (ESCAPED_QUOTE, "syntax"),
    (sr() + "\\", "syntax"),
    (sr("@rx abcdef\\"), "syntax"),
    (sr("@contains ab\\cd"), "bad_operator"),
    (sr("@rx  abcdef"), "operator_whitespace"),
    (sr("@rx abcdef "), "operator_whitespace"),
    (sr("@contains  abcd"), "operator_whitespace"),
    # phase / block
    (sr(actions=ACT.replace("phase:2", "phase:5")), "bad_phase"),
    (sr(actions=ACT.replace("phase:2", "phase:0")), "bad_phase"),
    (sr(actions=ACT.replace("status:403,", "")), "missing_action"),
    (sr(actions=ACT.replace("status:403", "status:404")), "missing_action"),
    # ipMatch
    (sr("@ipMatch 10.0.0.1", IP_ACT, "REMOTE_ADDR"), "non_public_ip"),
    (sr("@ipMatch 127.0.0.1", IP_ACT, "REMOTE_ADDR"), "non_public_ip"),
    (sr("@ipMatch 192.168.1.0/24", IP_ACT, "REMOTE_ADDR"), "non_public_ip"),
    (sr("@ipMatch 169.254.1.1", IP_ACT, "REMOTE_ADDR"), "non_public_ip"),
    (sr("@ipMatch ::1", IP_ACT, "REMOTE_ADDR"), "non_public_ip"),
    (sr("@ipMatch fe80::/10", IP_ACT, "REMOTE_ADDR"), "non_public_ip"),
    (sr("@ipMatch 0.0.0.0/0", IP_ACT, "REMOTE_ADDR"), "ip_too_broad"),
    (sr("@ipMatch 0.0.0.0/0", IP_ACT, "REMOTE_ADDR"), "non_public_ip"),
    (sr("@ipMatch 45.0.0.0/8", IP_ACT, "REMOTE_ADDR"), "ip_too_broad"),
    (sr("@ipMatch 45.33.32.0/23", IP_ACT, "REMOTE_ADDR"), "ip_too_broad"),
    (sr("@ipMatch 2a00:1450::/32", IP_ACT, "REMOTE_ADDR"), "ip_too_broad"),
    (sr("@ipMatch ::ffff:45.33.32.156", IP_ACT, "REMOTE_ADDR"), "non_public_ip"),
    (sr("@ipMatch ::ffff:2d21:209c/128", IP_ACT, "REMOTE_ADDR"), "non_public_ip"),
    (sr("@ipMatch 2002:2d21:209c::/48", IP_ACT, "REMOTE_ADDR"), "non_public_ip"),
    (sr("@ipMatch 2001:4860:4860::8888", IP_ACT, "REMOTE_ADDR"), "protected_destination"),
    (sr("@ipMatch 2606:4700:4700::/48", IP_ACT, "REMOTE_ADDR"), "protected_destination"),
    (sr("@ipMatch 2620:fe::/48", IP_ACT, "REMOTE_ADDR"), "protected_destination"),
    (sr("@ipMatch 8.8.8.0/24", IP_ACT, "REMOTE_ADDR"), "protected_destination"),
    (sr("@ipMatch 8.8.8.8", IP_ACT, "REMOTE_ADDR"), "protected_destination"),
    (sr("@ipMatch 1.0.0.0/16", IP_ACT, "REMOTE_ADDR"), "protected_destination"),
    (sr("@ipMatch 999.1.1.1", IP_ACT, "REMOTE_ADDR"), "bad_ip"),
    (sr("@ipMatch 45.33.32.156/24", IP_ACT, "REMOTE_ADDR"), "bad_ip"),
    (sr("@ipMatch 45.33.32.156 8.8.4.4", IP_ACT, "REMOTE_ADDR"), "bad_ip"),
    (sr("@ipMatch 45.33.32.156", IP_ACT, "ARGS"), "bad_operator"),
    # characters / size
    (sr().replace("union", "uni\x00on"), "invalid_characters"),
    (sr().replace("union", "uni\ton"), "invalid_characters"),
    (sr().replace("union", "uni‮on"), "invalid_characters"),
    (sr().replace("union", "uni​on"), "invalid_characters"),
    (sr().replace("union", "uniéon"), "invalid_characters"),
    (sr().replace("union", "uniｕon"), "invalid_characters"),  # fullwidth: NFKC look-alike
    (sr(actions=ACT + ",msg:'" + "x" * 5000 + "'"), "too_large"),
]


WORDS_50 = " ".join(f"w{i:03d}" for i in range(50))
SETVAR_PASS = "id:1000001,phase:2,pass,setvar:'tx.anomaly_score_pl1=+99'"
DENY_SETVAR = "id:1000001,phase:2,deny,status:403,setvar:'tx.anomaly_score_pl1=+"
BAD += [
    # D1: at most ONE alternation of plain strings with distinct first characters
    (sr("@rx " + r"(?:\wa|.a)" * 25), "too_many_groups"),
    (sr(r"@rx (?:\wa|.a)bcde"), "bad_alternation"),
    (sr("@rx (?:abcd|efgh)(?:ijkl|mnop)"), "bad_alternation"),
    (sr("@rx (?:abcd|abef|xyzw)"), "bad_alternation"),
    (sr("@rx (?:abcd|)efgh"), "bad_alternation"),
    (sr("@rx " + "|".join(c + "xyz" for c in "abcdefghijklmnopq")), "bad_alternation"),
    (sr("@rx (?:abcd|efgh)+ijkl"), "repeat_on_group"),
    (sr("@rx (?:abcd|(?:efgh|ijkl))mnop"), "bad_alternation"),
    # D2: one unbounded repeat, three bounded ones, product <= 256
    (sr("@rx .*a.*b"), "too_many_unbounded"),
    (sr("@rx [a-z]+x[a-z]+y"), "too_many_unbounded"),
    (sr(r"@rx \s+abc\s+def"), "too_many_unbounded"),
    (sr("@rx a?b?c?d?wxyz"), "too_many_repeats"),
    (sr("@rx a{0,20}bc{0,20}defg"), "repeat_product"),
    # D3: Python-vs-PCRE ambiguity
    (sr("@rx [[:alpha:]]{4}"), "unsupported_construct"),
    (sr("@rx [[.a.]]bcde"), "unsupported_construct"),
    (sr("@rx [[=a=]]bcde"), "unsupported_construct"),
    (sr("@rx [a[b]]cdef"), "unsupported_construct"),
    (sr("@rx []abcd]efgh"), "unsupported_construct"),
    (sr("@rx (*FAIL)abcd"), "unsupported_construct"),
    (sr(r"@rx \Aabcdef"), "bad_escape"),
    (sr(r"@rx abcdef\Z"), "bad_escape"),
    (sr(r"@rx abcdef\z"), "bad_escape"),
    (sr(r"@rx \Qabcd\E"), "bad_escape"),
    (sr(r"@rx \p{L}abcd"), "bad_escape"),
    (sr(r"@rx abcd\X"), "bad_escape"),
    (sr(r"@rx abcd\h"), "bad_escape"),
    (sr(r"@rx abcd\K"), "bad_escape"),
    (sr("@rx ab^cdef"), "anchor_misplaced"),
    (sr("@rx abcd$ef"), "anchor_misplaced"),
    (sr("@rx a{,5}bcde"), "bad_quantifier"),
    (sr("@rx abcd{x}"), "bad_quantifier"),
    (sr("@rx abcd*+"), "unsupported_construct"),  # possessive
    (sr("@rx abcd|"), "bad_alternation"),
    # D4: only the escape allowlist
    (sr(r"@rx \u0041abcd"), "bad_escape"),
    (sr(r"@rx \U00000041abcd"), "bad_escape"),
    (sr(r"@rx \N{DIGIT}abcd"), "bad_escape"),
    (sr(r"@rx \0abcd"), "bad_escape"),
    (sr(r"@rx \101abcd"), "bad_escape"),
    (sr(r"@rx abcd\x4"), "bad_escape"),
    (sr(r"@rx abcd\xZZ"), "bad_escape"),
    (sr(r"@rx abcd\x0a"), "bad_escape"),  # not printable
    (sr(r"@rx abcd\D"), "bad_escape"),
    (sr(r"@rx [\b]abcd"), "bad_escape"),
    # D7: no ${ anywhere
    (sr("@rx ${HOME}abcd"), "macro_not_allowed"),
    (sr("@contains ${HOME}"), "macro_not_allowed"),
    (sr(actions=ACT + ",msg:'a ${HOME}'"), "macro_not_allowed"),
    (sr(actions=ACT + ",tag:'${HOME}'"), "macro_not_allowed"),
    (sr(actions="id:1000001,phase:2,deny,logdata:'${HOME}'"), "macro_not_allowed"),
    # D8: ipMatch tokens
    (sr("@ipMatch 1.2.3.0/0.0.0.255", IP_ACT, "REMOTE_ADDR"), "bad_ip"),
    (sr("@ipMatch 45.33.32.0/255.255.255.0", IP_ACT, "REMOTE_ADDR"), "bad_ip"),
    (sr("@ipMatch 45.33.32.156, 45.33.32.157", IP_ACT, "REMOTE_ADDR"), "bad_ip"),
    (sr("@ipMatch fe80::1%eth0", IP_ACT, "REMOTE_ADDR"), "bad_ip"),
    # D9: setvar
    (sr(actions=SETVAR_PASS), "setvar_not_allowed"),
    (sr(actions="id:1000001,phase:2,pass,setvar:'tx.anomaly_score=+5'"), "setvar_not_allowed"),
    (sr(actions=DENY_SETVAR + "99'"), "setvar_not_allowed"),
    (sr(actions=DENY_SETVAR + "6'"), "setvar_not_allowed"),
    (sr(actions=DENY_SETVAR + "10'"), "setvar_not_allowed"),
    # D5-ish raw characters
    (sr("@rx abcd\\d\x7f"), "invalid_characters"),
    # H1: tiers, selectors, noise
    (sr("@contains http", variables="REQUEST_HEADERS:User-Agent"), "over_broad"),
    (sr("@contains abcdefg", variables="REQUEST_HEADERS:User-Agent"), "over_broad"),
    (sr("@streq /login", variables="REQUEST_URI"), "over_broad"),
    (sr("@beginsWith /admin", variables="REQUEST_COOKIES:sid"), "over_broad"),
    (sr("@contains abc", variables="QUERY_STRING"), "over_broad"),
    (sr("@pm abcd efghijk", variables="ARGS|REQUEST_URI"), "over_broad"),  # strictest wins
    (sr("@contains http"), "over_broad"),
    (sr("@contains https"), "over_broad"),
    (sr("@contains .com"), "over_broad"),
    (sr("@contains /api"), "over_broad"),
    (sr("@contains /static", variables="REQUEST_URI"), "over_broad"),
    (sr("@pm select test drop"), "over_broad"),
    (sr("@streq www"), "over_broad"),
    (sr("@pm " + WORDS_50 + " w050"), "over_broad"),
    (sr("@detectSQLi", variables="REQUEST_HEADERS"), "selector_required"),
    (sr("@detectXSS", variables="REQUEST_COOKIES"), "selector_required"),
    (sr("@detectSQLi", variables="ARGS|REQUEST_HEADERS"), "selector_required"),
    (sr("@rx union\\s+select", variables="REQUEST_HEADERS"), "selector_required"),
    (sr("@contains abcdefgh", variables="REQUEST_COOKIES"), "selector_required"),
]


@pytest.mark.parametrize(("content", "code"), BAD)
def test_rejected_modsecurity(content: str, code: str) -> None:
    assert code in codes(content)


def test_still_valid_simple_rules_after_the_hardening() -> None:
    ok = [
        sr(r"@rx ^/wp-login\.php$"),
        sr(r"@rx union[ ]select"),
        sr(r"@rx \x27or\s+1=1"),
        sr(r"@rx (?:union|select)\s+all"),
        sr("@contains abcd"),
        sr("@contains abcdefgh", variables="REQUEST_HEADERS:User-Agent"),
        sr("@detectSQLi", variables="REQUEST_HEADERS:User-Agent"),
        sr("@pm " + WORDS_50),
        sr("@streq /wp-login.php", variables="REQUEST_URI"),
        sr(actions=DENY_SETVAR + "5'"),
        sr("@ipMatch 45.33.32.156,185.199.108.0/24", IP_ACT, "REMOTE_ADDR"),
    ]
    for content in ok:
        assert validate_rule("modsecurity", content, REF) == [], content


def test_walk_failure_is_a_structured_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_a: Any, **_k: Any) -> None:
        raise IndexError("boom")

    monkeypatch.setattr(validate, "_walk", boom)
    errs = validate.check_regex(r"union\s+select")
    assert [e.code for e in errs] == ["unsupported_construct"]


def test_validator_unavailable_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(validate, "AVAILABLE", False)
    assert [e.code for e in validate.check_regex("abcdefgh")] == ["validator_unavailable"]
    assert codes(sr()) == {"validator_unavailable"}
    assert codes(sr("@detectSQLi")) == {"validator_unavailable"}  # the whole rule is refused
    assert codes("evil.example.net", "dns_block") == set()  # no regex involved


def test_python_is_new_enough_and_parser_present() -> None:
    assert validate.AVAILABLE is True


def test_errors_are_structured_and_do_not_echo_the_rule() -> None:
    errs = validate_rule("modsecurity", sr(actions=ACT + ",exec:/bin/sh-secret-token"), REF)
    assert errs and all(isinstance(e.code, str) and isinstance(e.message, str) for e in errs)
    assert "secret-token" not in " ".join(e.message for e in errs)
    errs = validate_rule("modsecurity", sr().replace("union", "uni\x00on"), REF)
    assert errs[0].position is not None


def test_regex_has_no_time_budget_and_probe_is_only_a_sanity_check() -> None:
    assert not hasattr(validate, "REGEX_BUDGET_SECONDS")
    assert codes(sr()) == set()


def test_reviewer_redos_cases_are_rejected_structurally() -> None:
    for pat in ("a?" * 30 + "a" * 30, "(a+)+", "(a|a)*", "(?:(?:a{255}){255}){255}"):
        errs = validate.check_regex(pat)
        assert errs and all(e.code != "regex_too_slow" for e in errs), pat


def test_bad_rule_type_and_ref() -> None:
    assert codes(sr(), "nginx") == {"bad_rule_type"}
    assert {e.code for e in validate_rule("modsecurity", sr(), "nope")} == {"bad_rule_ref"}


def test_id_depends_on_rule_ref() -> None:
    assert validate_rule("modsecurity", sr(), "SKYNET-100002")[0].code == "id_mismatch"
    ok = sr(actions=ACT.replace("id:1000001", "id:1000002"))
    assert validate_rule("modsecurity", ok, "SKYNET-100002") == []


@pytest.mark.parametrize(
    "domain", ["bad.example.net", "c2.evil-host.example.org", "a1.b2.example.io", "evil.co.jp"]
)
def test_valid_dns_block(domain: str) -> None:
    assert codes(domain, "dns_block") == set()


@pytest.mark.parametrize(
    ("domain", "code"),
    [
        ("localhost", "invalid_domain"),
        ("com", "invalid_domain"),
        ("10.0.0.1", "invalid_domain"),
        ("8.8.8.8", "invalid_domain"),
        ("::1", "invalid_domain"),
        ("evil.test", "invalid_domain"),
        ("a b.example.net", "invalid_domain"),
        ("*.example.net", "invalid_domain"),
        ("http://x.example.net", "invalid_domain"),
        ("Evil.Example.net", "not_canonical"),
        ("evil.example.net.", "not_canonical"),
        ("co.uk", "protected_destination"),
        ("co.jp", "protected_destination"),
        ("com.br", "protected_destination"),
        ("gov.uk", "protected_destination"),
        ("co.nz", "protected_destination"),
        ("github.io", "protected_destination"),
        ("amazonaws.com", "protected_destination"),
        ("mybucket.s3.amazonaws.com", "protected_destination"),  # no dns_block under a cloud host
        ("evil.github.com", "protected_destination"),
        ("x.githubusercontent.com", "protected_destination"),
        ("www.cisa.gov", "protected_destination"),
        ("sub.www.cisa.gov", "protected_destination"),
        ("evil.example.net\n", "multiline"),
        ("evil.examplé.net", "invalid_characters"),
        ("", "empty"),
    ],
)
def test_rejected_dns_block(domain: str, code: str) -> None:
    assert code in codes(domain, "dns_block")


@pytest.mark.parametrize(
    "domain",
    [
        "google.com", "www.google.com", "microsoft.com", "update.microsoft.com", "apple.com",
        "cloudflare.com", "amazonaws.com", "s3.amazonaws.com", "github.com", "pool.ntp.org",
        "time.windows.com", "fonts.googleapis.com", "ssl.gstatic.com", "login.live.com",
        "0.pool.ntp.org", "windowsupdate.com", "download.windowsupdate.com",
    ],
)
def test_builtin_protected_domains_apply_without_any_setting(domain: str) -> None:
    assert codes(domain, "dns_block") == {"protected_destination"}
    assert codes("notgoogle.com", "dns_block") == set()


@pytest.mark.parametrize(
    "net", ["192.88.99.0/24", "fec0::/48", "100::/64", "2001:2::/48", "2001:db8:1::/48"]
)
def test_new_non_public_ranges_are_refused_in_ip_rules(net: str) -> None:
    assert "non_public_ip" in codes(sr(f"@ipMatch {net}", IP_ACT, "REMOTE_ADDR"))


@pytest.mark.parametrize("ip", ["192.88.99.1", "fec0::1", "100::1", "2001:2::1", "2001:db8::1"])
def test_new_non_public_ranges_are_refused_as_indicators(ip: str) -> None:
    with pytest.raises(ValueError):
        norm_ip(ip)


def test_dns_block_honors_operator_protected_domains() -> None:
    assert codes("corp.example.net", "dns_block") == set()
    assert codes("corp.example.net", "dns_block", frozenset({"example.net"})) == {
        "protected_destination"
    }


@pytest.mark.parametrize(
    "content",
    [
        sr("@rx http"), sr("@rx test"), sr(r"@rx \.com"), sr("@rx ^https$"), sr("@rx aaaa"),
        sr("@rx http", variables="REQUEST_HEADERS:Referer"),
        sr("@rx test", variables="REQUEST_HEADERS:Referer"),
        sr(r"@rx \.com", variables="REQUEST_HEADERS:Referer"),
        sr(r"@rx uni\s+sel", variables="REQUEST_URI"),  # 6 literals: 8 are needed here
        sr(r"@rx \-\-\-\-"), sr(r"@rx \.\.\.\."), sr("@rx ////"), sr(r"@rx \.\./\.\./"),
        sr("@contains ----"), sr("@contains ...."), sr("@contains ////"), sr("@contains aaaa"),
        sr("@beginsWith ////"), sr("@endsWith ...."), sr("@streq ----"), sr("@pm abcd ----"),
    ],
)
def test_weak_literals_are_over_broad(content: str) -> None:
    assert "over_broad" in codes(content)


def test_strict_variables_need_eight_literals_in_rx() -> None:
    ok = sr(r"@rx union\s+select", variables="REQUEST_HEADERS:User-Agent")
    assert codes(ok) == set()


def test_bounded_repeat_product_counts_options() -> None:
    assert "repeat_product" in codes(sr("@rx .{0,15}.{0,15}x?abcd"))
    assert codes(sr("@rx .{0,15}abcd.{0,15}")) == set()  # 16 x 16 = 256: still allowed


@pytest.mark.parametrize(
    ("content", "code"),
    [
        (sr(r"@rx abcd\efgh"), "bad_escape"),
        (sr(r"@rx abcd\efgh"), "bad_escape"),
        (sr("@ipMatch 45.33.32.156,45.33.32.156", IP_ACT, "REMOTE_ADDR"), "duplicate_ip"),
        (sr("@ipMatch 45.33.32.0/24,45.33.32.156", IP_ACT, "REMOTE_ADDR"), "duplicate_ip"),
        (sr("@ipMatch ::ffff:0:0:1", IP_ACT, "REMOTE_ADDR"), "non_public_ip"),
    ],
)
def test_round4_hardening(content: str, code: str) -> None:
    assert code in codes(content)
