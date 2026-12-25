"""The policy engine: decides allow / deny / needs-approval for one tool call.

The engine is pure: no I/O, no clock, no network. That keeps it easy to test exhaustively.
The order of checks is fixed and documented, because the first failing check is the reason
the caller sees:

1. the tool exists upstream
2. the allow/deny lists (deny wins)
3. the principal is allowed to use the tool's tier
4. the arguments match the tool's JSON schema (and any stricter schema from the config)
5. argument rules (each rule says deny or approve on violation)
6. the action configured for the tier (allow / approve / deny)
"""

from __future__ import annotations

import fnmatch
import json
import re
import unicodedata
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from enum import StrEnum
from typing import Any

import jsonschema

from mcp_guard.config import GuardConfig, RuleConfig, Tier, TierAction

EMAIL_ADDR = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
NAMED_PATTERNS = {
    "email": EMAIL_ADDR.pattern,
    "phone": r"\+?\d[\d\s().-]{7,}\d",
}


class Action(StrEnum):
    ALLOW = "allow"
    APPROVE = "approve"
    DENY = "deny"


@dataclass(frozen=True)
class Decision:
    action: Action
    tier: Tier | None
    reasons: tuple[str, ...] = ()
    rule_ids: tuple[str, ...] = ()
    stage: str = "tier"


@dataclass
class ToolInfo:
    name: str
    upstream: str
    upstream_name: str
    input_schema: dict[str, Any] = field(default_factory=dict)
    annotations: dict[str, Any] = field(default_factory=dict)


def matches_any(name: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatchcase(name, p) for p in patterns)


def _all_strings(obj: Any) -> list[str]:
    if isinstance(obj, str):
        return [obj]
    if isinstance(obj, dict):
        return [s for v in obj.values() for s in _all_strings(v)]
    if isinstance(obj, list):
        return [s for v in obj for s in _all_strings(v)]
    return []


def get_path(args: dict[str, Any], path: str) -> tuple[bool, Any]:
    """Look up a dotted path. ``*`` means every string value in the arguments, joined."""
    if path == "*":
        return True, "\n".join(_all_strings(args))
    cur: Any = args
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return False, None
    return True, cur


def normalize_text(s: str) -> str:
    """NFKC-normalise and drop invisible format characters (Unicode category Cf).

    Rules are checked against this form as well as the raw text, so look-alike characters
    (fullwidth ``＠``, ``．``) and zero-width characters cannot hide an address or a pattern
    from a rule while a lenient downstream system would still read it.
    """
    s = unicodedata.normalize("NFKC", s)
    return "".join(ch for ch in s if unicodedata.category(ch) != "Cf")


def _as_text(v: Any) -> str:
    return v if isinstance(v, str) else json.dumps(v, ensure_ascii=False, default=str)


# Characters that end the domain part of an address. Anything else after '@' belongs to the
# domain, so "a@acmeshop.example\u0430.evil.com" is one (invalid) domain, not an allowed one.
_DOMAIN_END = set(" \t\r\n,;<>()\"'[]{}:/\\@|")
_DOMAIN_SYNTAX = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+")


def recipient_domains(text: str) -> list[str]:
    """Every domain that follows an '@' in the normalised text (possibly empty or invalid)."""
    n = normalize_text(text)
    out = []
    for i, ch in enumerate(n):
        if ch != "@":
            continue
        j = i + 1
        while j < len(n) and n[j] not in _DOMAIN_END:
            j += 1
        out.append(n[i + 1 : j].lower().rstrip("."))
    return out


def _domain_ok(domain: str, allowed: list[str] | None, denied: list[str] | None) -> bool:
    d = domain.lower().rstrip(".")

    def under(base: str) -> bool:
        b = base.lower().lstrip("@").rstrip(".")
        return d == b or d.endswith("." + b)

    if denied and any(under(b) for b in denied):
        return False
    return not (allowed is not None and not any(under(b) for b in allowed))


def as_number(value: Any) -> int | float | Decimal | None:
    """Exact numeric value of an argument, or None if it is not a number.

    Integers stay integers (no float overflow or rounding for huge values), numeric strings
    are parsed as Decimal, NaN and booleans are not numbers. Comparisons between int, float
    and Decimal are exact in Python.
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return None if value != value else value
    if isinstance(value, str):
        try:
            d = Decimal(value.strip())
        except (InvalidOperation, ValueError):
            return None
        return None if d.is_nan() else d
    return None


def _short(v: Any, n: int = 40) -> str:
    s = repr(v)
    return s if len(s) <= n else s[: n - 3] + "..."


def _same_value(a: Any, b: Any) -> bool:
    """Equality without bool/int confusion (True == 1 in Python, but not here)."""
    num = (int, float)
    if isinstance(a, num) and isinstance(b, num) and not isinstance(a, bool) and not isinstance(b, bool):
        return a == b
    return type(a) is type(b) and a == b


def check_rule(rule: RuleConfig, args: dict[str, Any]) -> str | None:
    """Return a violation message, or None if the rule passes (or does not apply)."""
    present, value = get_path(args, rule.field)
    label = rule.message or f"rule {rule.id}"
    if rule.type == "email_domain":
        if not present:
            return None
        values = value if isinstance(value, list) else [value]
        if not values:
            return f"{label}: '{rule.field}' is empty"
        for v in values:
            domains = recipient_domains(_as_text(v))
            if not domains:
                return f"{label}: '{rule.field}' is not an email address"
            for dom in domains:
                if not _DOMAIN_SYNTAX.fullmatch(dom):
                    return f"{label}: '{rule.field}' has an address with an invalid domain {_short(dom)}"
                if not _domain_ok(dom, rule.allow_domains, rule.deny_domains):
                    return f"{label}: recipient domain '{dom}' is not allowed"
        return None
    if rule.type in ("max_value", "min_value"):
        if not present:
            return None
        num = as_number(value)
        if num is None:
            return f"{label}: '{rule.field}' is not a number"
        if rule.type == "max_value" and rule.max is not None and num > rule.max:
            return f"{label}: {rule.field}={_short(value)} is above the limit {rule.max:g}"
        if rule.type == "min_value" and rule.min is not None and num < rule.min:
            return f"{label}: {rule.field}={_short(value)} is below the minimum {rule.min:g}"
        return None
    if rule.type == "regex":
        if not present:
            return f"{label}: '{rule.field}' is required" if rule.must_match else None
        pat = NAMED_PATTERNS.get(rule.pattern or "", rule.pattern or "")
        raw = _as_text(value)
        if rule.must_match:
            # The raw value must match; look-alike characters do not count as a match.
            if re.search(pat, raw) is None:
                return f"{label}: '{rule.field}' does not match the required pattern"
            return None
        if re.search(pat, raw) is not None or re.search(pat, normalize_text(raw)) is not None:
            return f"{label}: '{rule.field}' contains a blocked pattern"
        return None
    if rule.type == "max_matches":
        if not present:
            return None
        pat = NAMED_PATTERNS.get(rule.pattern or "", rule.pattern or "")
        raw = _as_text(value)
        n = max(len(re.findall(pat, raw)), len(re.findall(pat, normalize_text(raw))))
        limit = int(rule.max if rule.max is not None else 0)
        if n > limit:
            return f"{label}: '{rule.field}' has {n} matches of a sensitive pattern (limit {limit})"
        return None
    if rule.type == "one_of":
        if not present:
            return None
        if not any(_same_value(value, v) for v in (rule.values or [])):
            return f"{label}: '{rule.field}' must be one of {rule.values}"
        return None
    return f"{label}: unknown rule type"  # unreachable with a validated config


class PolicyEngine:
    def __init__(self, cfg: GuardConfig):
        self.cfg = cfg
        self._validators: dict[str, list[jsonschema.protocols.Validator]] = {}

    # -- visibility ---------------------------------------------------------------
    def is_listed(self, name: str) -> bool:
        t = self.cfg.tools
        return matches_any(name, t.allow) and not matches_any(name, t.deny)

    def tier_of(self, tool: ToolInfo) -> Tier:
        t = self.cfg.tools
        if tool.name in t.tiers:
            return t.tiers[tool.name]
        for pat, tier in t.tiers.items():
            if any(c in pat for c in "*?[") and fnmatch.fnmatchcase(tool.name, pat):
                return tier
        if t.trust_annotations:
            a = tool.annotations
            if a.get("readOnlyHint") is True:
                return Tier.READ
            if a.get("destructiveHint") is False:
                return Tier.WRITE
        return t.default_tier

    def _schema_errors(self, tool: ToolInfo, args: dict[str, Any]) -> list[str]:
        if tool.name not in self._validators:
            vs = []
            for schema in (tool.input_schema, self.cfg.extra_schemas.get(tool.name)):
                if schema:
                    cls = jsonschema.validators.validator_for(schema, default=jsonschema.Draft202012Validator)
                    vs.append(cls(schema))
            self._validators[tool.name] = vs
        errs = []
        for v in self._validators[tool.name]:
            for e in v.iter_errors(args):
                loc = "/".join(str(p) for p in e.absolute_path) or "(root)"
                errs.append(f"{loc}: {e.message}")
        return errs

    # -- decision -----------------------------------------------------------------
    def decide(
        self,
        tool: ToolInfo | None,
        name: str,
        args: dict[str, Any],
        principal_tiers: list[Tier] | None = None,
    ) -> Decision:
        if tool is None:
            return Decision(Action.DENY, None, (f"unknown tool '{name}'",), stage="exists")
        if not self.is_listed(name):
            return Decision(Action.DENY, None, (f"tool '{name}' is not allowed by policy",), stage="list")
        tier = self.tier_of(tool)
        allowed_tiers = self.cfg.principal_tiers if principal_tiers is None else principal_tiers
        if tier not in allowed_tiers:
            return Decision(
                Action.DENY, tier, (f"caller is not allowed to use {tier.value} tools",), stage="scope"
            )
        if not isinstance(args, dict):
            return Decision(Action.DENY, tier, ("arguments must be an object",), stage="schema")
        if self.cfg.validate_schemas:
            errs = self._schema_errors(tool, args)
            if errs:
                return Decision(
                    Action.DENY, tier, tuple(f"invalid arguments: {e}" for e in errs[:5]), stage="schema"
                )
        deny_r: list[str] = []
        deny_ids: list[str] = []
        appr_r: list[str] = []
        appr_ids: list[str] = []
        for rule in self.cfg.rules:
            if not matches_any(name, rule.tool):
                continue
            msg = check_rule(rule, args)
            if msg is None:
                continue
            if rule.action == "deny":
                deny_r.append(msg)
                deny_ids.append(rule.id)
            else:
                appr_r.append(msg)
                appr_ids.append(rule.id)
        if deny_r:
            return Decision(Action.DENY, tier, tuple(deny_r), tuple(deny_ids), stage="rule")
        tier_action = self.cfg.tier_actions[tier]
        if tier_action == TierAction.DENY:
            return Decision(Action.DENY, tier, (f"{tier.value} tools are disabled",), stage="tier")
        if appr_r:
            return Decision(Action.APPROVE, tier, tuple(appr_r), tuple(appr_ids), stage="rule")
        if tier_action == TierAction.APPROVE:
            return Decision(Action.APPROVE, tier, (f"{tier.value} tools need human approval",), stage="tier")
        return Decision(Action.ALLOW, tier, (), stage="tier")
