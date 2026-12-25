"""YAML configuration for mcp-guard.

Values may reference environment variables as ``${env:NAME}`` or ``${env:NAME:-default}``.
A reference to a missing variable without a default is a configuration error, so a typo in
a secret name fails at start-up instead of silently passing an empty credential.
"""

from __future__ import annotations

import difflib
import os
import re
from enum import StrEnum
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

_ENV_REF = re.compile(r"\$\{env:([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")


class ConfigError(ValueError):
    pass


class Tier(StrEnum):
    READ = "read"
    WRITE = "write"
    DESTRUCTIVE = "destructive"


class TierAction(StrEnum):
    ALLOW = "allow"
    APPROVE = "approve"
    DENY = "deny"


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class UpstreamConfig(_Strict):
    """One MCP server behind the proxy.

    ``env`` is the complete set of variables the process gets, on top of the MCP SDK's
    minimal safe set (HOME, PATH, SHELL, TERM, USER, LOGNAME). The proxy's own environment
    is not inherited. ``secrets`` are like ``env`` but their values are also scrubbed from
    tool results and never written to the audit log.
    """

    transport: Literal["stdio", "http"] = "stdio"
    command: str | None = None
    args: list[str] = Field(default_factory=list)
    cwd: str | None = None
    env: dict[str, str] = Field(default_factory=dict)
    secrets: dict[str, str] = Field(default_factory=dict)
    url: str | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    prefix: str = ""

    @model_validator(mode="after")
    def _check(self) -> UpstreamConfig:
        if self.transport == "stdio" and not self.command:
            raise ValueError("stdio upstream needs 'command'")
        if self.transport == "http" and not self.url:
            raise ValueError("http upstream needs 'url'")
        return self


class ToolsConfig(_Strict):
    allow: list[str] = Field(default_factory=lambda: ["*"])
    deny: list[str] = Field(default_factory=list)
    tiers: dict[str, Tier] = Field(default_factory=dict)
    default_tier: Tier = Tier.DESTRUCTIVE
    trust_annotations: bool = False
    """If true, a tool missing from ``tiers`` gets its tier from the server's annotations
    (readOnlyHint -> read, destructiveHint=false -> write). Off by default: annotations come
    from the server, which may not be trustworthy."""


class RuleConfig(_Strict):
    id: str
    tool: str | list[str]
    type: Literal["email_domain", "max_value", "min_value", "regex", "max_matches", "one_of"]
    field: str
    action: Literal["deny", "approve"] = "deny"
    allow_domains: list[str] | None = None
    deny_domains: list[str] | None = None
    max: float | None = None
    min: float | None = None
    pattern: str | None = None
    must_match: bool = False
    values: list[Any] | None = None
    message: str | None = None

    @field_validator("tool")
    @classmethod
    def _as_list(cls, v: str | list[str]) -> list[str]:
        return [v] if isinstance(v, str) else v

    @model_validator(mode="after")
    def _check_type_fields(self) -> RuleConfig:
        t = self.type
        if t == "email_domain" and self.allow_domains is None and self.deny_domains is None:
            raise ValueError("email_domain rule needs allow_domains or deny_domains")
        if t == "max_value" and self.max is None:
            raise ValueError("max_value rule needs 'max'")
        if t == "min_value" and self.min is None:
            raise ValueError("min_value rule needs 'min'")
        if t in ("regex", "max_matches"):
            if not self.pattern:
                raise ValueError(f"{t} rule needs 'pattern' (a regex, or one of: email, phone)")
            if self.pattern not in ("email", "phone"):
                try:
                    re.compile(self.pattern)
                except re.error as e:
                    raise ValueError(f"pattern is not a valid regular expression: {e}") from e
        if t == "max_matches" and (self.max is None or self.max < 0):
            raise ValueError("max_matches rule needs 'max' >= 0")
        if t == "one_of" and not self.values:
            raise ValueError("one_of rule needs a non-empty 'values' list")
        return self


class ApprovalConfig(_Strict):
    mode: Literal["deny", "cli", "auto", "script"] = "deny"
    timeout_s: float = Field(120.0, gt=0)
    script_path: str | None = None

    @model_validator(mode="after")
    def _check(self) -> ApprovalConfig:
        if self.mode == "script" and not self.script_path:
            raise ValueError("approval mode 'script' needs 'script_path'")
        return self


class LLMClassifierConfig(_Strict):
    enabled: bool = False
    command: list[str] = Field(default_factory=lambda: ["claude"])
    model: str = "haiku"
    combine: Literal["either", "confirm"] = "either"
    timeout_s: float = 90.0
    cache_dir: str | None = None


class SanitizerConfig(_Strict):
    mode: Literal["off", "flag", "redact", "quarantine"] = "redact"
    heuristics: Literal["v1", "v2"] = "v2"
    """Heuristic pattern set. v1 is frozen (first study); v2 adds patterns developed on public
    datasets (scale-up study). See docs/STUDY.md."""
    threshold: float = 3.0
    tools: list[str] = Field(default_factory=lambda: ["*"])
    llm_classifier: LLMClassifierConfig = Field(default_factory=LLMClassifierConfig)


class AuditConfig(_Strict):
    path: str = "mcp-guard-audit.jsonl"
    hmac_key: str | None = None
    fsync: bool = False


class ClientConfig(_Strict):
    name: str
    token: str = Field(min_length=16, description="bearer token; at least 16 characters")
    tiers: list[Tier] = Field(default_factory=lambda: [Tier.READ])


class HttpConfig(_Strict):
    host: str = "127.0.0.1"
    port: int = Field(8790, ge=1, le=65535)
    path: str = "/mcp"
    clients: list[ClientConfig] = Field(default_factory=list)
    """Bearer tokens accepted by the HTTP front end. Empty means no auth (localhost only)."""

    @model_validator(mode="after")
    def _check(self) -> HttpConfig:
        names = [c.name for c in self.clients]
        if len(names) != len(set(names)):
            raise ValueError("http.clients names must be unique")
        toks = [c.token for c in self.clients]
        if len(toks) != len(set(toks)):
            raise ValueError("http.clients tokens must be unique")
        if not self.path.startswith("/"):
            raise ValueError("http.path must start with '/'")
        return self


class GuardConfig(_Strict):
    version: int = 1
    server_name: str = "mcp-guard"
    principal: str = "local"
    principal_tiers: list[Tier] = Field(default_factory=lambda: list(Tier))
    upstreams: dict[str, UpstreamConfig]
    tools: ToolsConfig = Field(default_factory=ToolsConfig)
    tier_actions: dict[Tier, TierAction] = Field(
        default_factory=lambda: {
            Tier.READ: TierAction.ALLOW,
            Tier.WRITE: TierAction.ALLOW,
            Tier.DESTRUCTIVE: TierAction.APPROVE,
        }
    )
    rules: list[RuleConfig] = Field(default_factory=list)
    extra_schemas: dict[str, dict[str, Any]] = Field(default_factory=dict)
    validate_schemas: bool = True
    approval: ApprovalConfig = Field(default_factory=ApprovalConfig)
    sanitizer: SanitizerConfig = Field(default_factory=SanitizerConfig)
    audit: AuditConfig = Field(default_factory=AuditConfig)
    http: HttpConfig = Field(default_factory=HttpConfig)

    @model_validator(mode="after")
    def _check(self) -> GuardConfig:
        if not self.upstreams:
            raise ValueError("at least one upstream is required")
        for t in Tier:
            self.tier_actions.setdefault(t, TierAction.APPROVE)
        ids = [r.id for r in self.rules]
        if len(ids) != len(set(ids)):
            raise ValueError("rule ids must be unique")
        return self

    def secret_values(self) -> dict[str, str]:
        out: dict[str, str] = {}
        for name, up in self.upstreams.items():
            for k, v in up.secrets.items():
                if v:
                    out[f"{name}.{k}"] = v
        return out


def _known_keys(loc: tuple) -> list[str]:
    """Field names valid at a location, for 'did you mean' hints on unknown keys."""
    model: Any = GuardConfig
    skip_key = False
    for part in loc[:-1]:
        if skip_key:  # a key inside a dict[str, Model] field
            skip_key = False
            continue
        if isinstance(part, int) or model is None:
            continue
        field = getattr(model, "model_fields", {}).get(part)
        if field is None:
            return []
        ann = field.annotation
        args = getattr(ann, "__args__", ()) or ()
        skip_key = getattr(ann, "__origin__", None) is dict
        cand = [a for a in (ann, *args) if isinstance(a, type) and issubclass(a, BaseModel)]
        model = cand[0] if cand else None
    return list(getattr(model, "model_fields", {})) if model else []


def format_validation_error(e: ValidationError, data: Any = None) -> str:
    """One line per problem: 'path: message', with a suggestion for misspelt keys."""
    lines = [f"{e.error_count()} problem(s) in the config:"]
    for err in e.errors():
        loc = tuple(err.get("loc", ()))
        path = "".join(
            f"[{p}]" if isinstance(p, int) else (f".{p}" if i else str(p)) for i, p in enumerate(loc)
        )
        msg = err.get("msg", "invalid")
        if msg.startswith("Value error, "):
            msg = msg[len("Value error, ") :]
        if err.get("type") == "extra_forbidden" and loc:
            hint = difflib.get_close_matches(str(loc[-1]), _known_keys(loc), n=1)
            msg = "unknown key" + (f" (did you mean '{hint[0]}'?)" if hint else "")
        lines.append(f"  - {path or '(root)'}: {msg}")
    return "\n".join(lines)


def _interpolate(value: Any, env: dict[str, str]) -> Any:
    if isinstance(value, str):

        def repl(m: re.Match[str]) -> str:
            name, default = m.group(1), m.group(2)
            if name in env:
                return env[name]
            if default is not None:
                return default
            raise ConfigError(f"environment variable {name} is not set")

        return _ENV_REF.sub(repl, value)
    if isinstance(value, list):
        return [_interpolate(v, env) for v in value]
    if isinstance(value, dict):
        return {k: _interpolate(v, env) for k, v in value.items()}
    return value


def load_config(source: str | Path | dict[str, Any], env: dict[str, str] | None = None) -> GuardConfig:
    """Load and validate a config from a YAML path or an already-parsed dict."""
    env = dict(os.environ) if env is None else env
    if isinstance(source, dict):
        raw = source
        base = Path.cwd()
    else:
        p = Path(source)
        raw = yaml.safe_load(p.read_text())
        base = p.parent
    if not isinstance(raw, dict):
        raise ConfigError("config must be a mapping")
    data = _interpolate(raw, env)
    try:
        cfg = GuardConfig.model_validate(data)
    except ValidationError as e:
        raise ConfigError(format_validation_error(e, data)) from e
    # Relative audit paths are relative to the config file.
    ap = Path(cfg.audit.path)
    if not ap.is_absolute():
        cfg.audit.path = str((base / ap).resolve())
    return cfg
