"""Apply the same preset rules to imported and outgoing fields."""

import regex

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
PATTERNS = {name: regex.compile(pattern) for name, pattern in RULES.items()}


def mask(text, events=None, location="text"):
    for name, pattern in PATTERNS.items():
        text, matches = pattern.subn(f"[{name}]", text, timeout=0.05)
        if matches and events is not None:
            events.append({"rule_id": name, "location": location, "action": "replace", "count": matches})
    return text
