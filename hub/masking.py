"""Apply the same preset rules to imported and outgoing fields."""

import hashlib
import hmac
import json
import os
from contextlib import contextmanager
from contextvars import ContextVar
from functools import lru_cache
from typing import Literal

import regex
from pydantic import BaseModel, Field
from sqlalchemy import select

from hub.db import mask_config

RULESET = "1"
RULES = {
    "PRIVATE_KEY": r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
    "TOKEN_URL": r"""(?i)https?://[^\s<>"']*[?&](?:access_token|token|key|signature)=[^\s<>"']+""",
    "JWT": r"\beyJ[\w-]+\.[\w-]+\.[\w-]+\b",
    "API_KEY": r"(?i)\b(?:api[_ -]?key|password|secret|token)\s*[:=]\s*['\"]?[\w./+\-=]{8,}",
    "EMAIL": r"(?i)[\w.%+\-]+@[\w.\-]+\.[a-z]{2,}",
    "SNILS": r"\b\d{3}-\d{3}-\d{3} \d{2}\b",
    "PHONE": r"(?<!\w)(?:\+7|8)[ -]?\(?\d{3}\)?[ -]?\d{3}[ -]?\d{2}[ -]?\d{2}\b",
    "PASSPORT": r"\b\d{2} \d{2} \d{6}\b",
    "CARD": r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)",
    "INN": r"\b(?:\d{12}|\d{10})\b",
    "IP": r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
}


class MaskRule(BaseModel):
    id: str = Field(pattern=r"^[A-Z][A-Z0-9_]{0,47}$")
    pattern: str = Field(min_length=1, max_length=1000)
    flags: str = Field(default="", pattern=r"^[ims]{0,3}$")
    priority: int = Field(default=100, ge=0, le=10000)
    exclusions: list[str] = Field(default_factory=list, max_length=20)
    action: Literal["replace", "remove", "tail", "hmac"] = "replace"
    scope: Literal["both", "index", "delivery"] = "both"
    enabled: bool = True
    tail: int = Field(default=4, ge=1, le=12)


DEFAULTS = {
    name: MaskRule(id=name, pattern=pattern, priority=(i + 1) * 10)
    for i, (name, pattern) in enumerate(RULES.items())
}
ACTIVE = ContextVar("active_mask_rules", default=None)


def rules_from(overrides):
    rules = DEFAULTS | {name: MaskRule.model_validate(rule) for name, rule in overrides.items()}
    return sorted(rules.values(), key=lambda rule: (rule.priority, rule.id))


def read_config(conn, *, lock=False):
    statement = select(mask_config).where(mask_config.c.id == 1)
    if lock:
        statement = statement.with_for_update()
    row = conn.execute(statement).mappings().one_or_none()
    return (row["revision"], row["overrides"]) if row else (0, {})


def index_version(rules):
    active = [rule.model_dump() for rule in rules if rule.enabled and rule.scope in {"both", "index"}]
    defaults = [rule.model_dump() for rule in DEFAULTS.values()]
    if active == defaults:
        return RULESET
    return hashlib.sha256(json.dumps(active, sort_keys=True).encode()).hexdigest()


@lru_cache(maxsize=256)
def compile_pattern(pattern, flags):
    values = {"i": regex.I, "m": regex.M, "s": regex.S}
    mask_flags = 0
    for flag in flags:
        mask_flags |= values[flag]
    return regex.compile(pattern, mask_flags)


def validate_rule(rule):
    pattern = compile_pattern(rule.pattern, rule.flags)
    if pattern.search("", timeout=0.05):
        raise ValueError("empty_match")
    if any(len(value) > 200 or not value for value in rule.exclusions):
        raise ValueError("invalid_exclusion")
    if rule.enabled and rule.action == "hmac" and not os.getenv("MASK_HMAC_KEY"):
        raise ValueError("hmac_key_required")


def replacement(rule, value):
    if rule.action == "remove":
        return ""
    if rule.action == "tail":
        hidden = max(1, len(value) - rule.tail)
        return "*" * hidden + value[hidden:]
    if rule.action == "hmac":
        secret = os.environ["MASK_HMAC_KEY"].encode()
        digest = hmac.new(secret, value.encode(), hashlib.sha256).hexdigest()[:24]
        return f"[{rule.id}:{digest}]"
    return f"[{rule.id}]"


@contextmanager
def use_rules(rules, scope):
    token = ACTIVE.set((rules, scope))
    try:
        yield
    finally:
        ACTIVE.reset(token)


def mask(text, events=None, location="text"):
    active = ACTIVE.get()
    rules, scope = active if active is not None else (DEFAULTS.values(), "delivery")
    for rule in rules:
        if not rule.enabled or rule.scope not in ("both", scope):
            continue
        pattern = compile_pattern(rule.pattern, rule.flags)
        count = 0

        def apply(match):
            nonlocal count
            value = match.group()
            if not value or value in rule.exclusions:
                return value
            count += 1
            return replacement(rule, value)

        text = pattern.sub(apply, text, timeout=0.05)
        if count and events is not None:
            events.append({"rule_id": rule.id, "location": location, "action": rule.action, "count": count})
    return text
