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


class MaskPreview:
    """Track positions through the same substitutions used by mask()."""

    def __init__(self, text):
        self.origins = [(i, i + 1, False) for i in range(len(text))]
        self.matched = bytearray(len(text))
        self.task_ids = [match.span() for match in regex.finditer(r"\b[A-Z][A-Z0-9]+-\d+\b", text)]
        self.warnings = []

    @staticmethod
    def ranges(flags):
        ranges = []
        start = None
        for i, marked in enumerate(flags):
            if marked and start is None:
                start = i
            elif not marked and start is not None:
                ranges.append([start, i])
                start = None
        if start is not None:
            ranges.append([start, i + 1])
        return ranges

    def apply(self, rule, changes):
        # Skip escaped characters and character classes when looking for wildcards.
        tokens = regex.findall(r"\\.|\[(?:\\.|[^\]\\])*\]|\.[*+]\??", rule.pattern)
        if any(token in (".*", ".+") for token in tokens):
            self.warnings.append({"rule_id": rule.id, "code": "greedy_wildcard"})
        if not changes:
            return

        updated = []
        cursor = 0
        task_hit = wide_match = False
        for start, end, size in changes:
            updated.extend(self.origins[cursor:start])
            origins = self.origins[start:end]
            first = min(item[0] for item in origins)
            last = max(item[1] for item in origins)
            self.matched[first:last] = b"\x01" * (last - first)
            updated.extend([(first, last, True)] * size)
            cursor = end
            task_hit |= any(first < task_end and last > task_start for task_start, task_end in self.task_ids)
            wide_match |= end - start >= 12 and 2 * (end - start) >= len(self.origins)
        updated.extend(self.origins[cursor:])
        self.origins = updated
        if task_hit:
            self.warnings.append({"rule_id": rule.id, "code": "task_id_match"})
        if wide_match:
            self.warnings.append({"rule_id": rule.id, "code": "wide_match"})

    def result(self):
        return {
            "before_ranges": self.ranges(self.matched),
            "after_ranges": self.ranges(item[2] for item in self.origins),
            "warnings": self.warnings,
        }


def mask(text, events=None, location="text", *, preview=None):
    active = ACTIVE.get()
    rules, scope = active if active is not None else (DEFAULTS.values(), "delivery")
    for rule in rules:
        if not rule.enabled or rule.scope not in ("both", scope):
            continue
        pattern = compile_pattern(rule.pattern, rule.flags)
        count = 0
        changes = [] if preview is not None else None

        def apply(match):
            nonlocal count
            value = match.group()
            if not value or value in rule.exclusions:
                return value
            count += 1
            result = replacement(rule, value)
            if changes is not None:
                changes.append((*match.span(), len(result)))
            return result

        text = pattern.sub(apply, text, timeout=0.05)
        if preview is not None:
            preview.apply(rule, changes)
        if count and events is not None:
            events.append({"rule_id": rule.id, "location": location, "action": rule.action, "count": count})
    return text
