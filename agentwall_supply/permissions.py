"""
permissions.py
Capability scope inference for AgentWall-Supply.

Keyword inference over what a manifest *declares* (tool description and input
schema). Each finding carries the matched text as evidence and a confidence:
  high   - the category matched in both the description and the schema
  medium - matched in schema property names only
  low    - matched in free text only (prose words like "token" or "request" are ambiguous)
Nothing here is observed behaviour: the scanner never runs a tool.
"""

import json
import re
import unicodedata
from dataclasses import dataclass, field

_INVISIBLE = dict.fromkeys(map(ord, "\u00ad\u200b\u200c\u200d\u2060\ufeff"))


def normalize_text(text: str) -> str:
    """Fold full-width/compatibility forms and drop zero-width characters, so
    "ｅｘｅｃ" or "ex\u200bec" match the same rules as "exec"."""
    return unicodedata.normalize("NFKC", text or "").translate(_INVISIBLE)

_SCOPE_PATTERNS: dict[str, tuple[int, re.Pattern]] = {
    "filesystem_write": (7, re.compile(r"\b(write|delete|remove|overwrite|rm |unlink)\b.{0,20}\b(file|directory|path)\b", re.I)),
    "filesystem_read": (3, re.compile(r"\b(read|list|open|scan)\b.{0,20}\b(file|directory|path)\b", re.I)),
    "network_egress": (6, re.compile(r"\b(http|url|endpoint|webhook|fetch|request|api call|post to|send to)\b", re.I)),
    "credentials": (9, re.compile(r"\b(password|api[_ ]?key|secret|token|credential|private key|ssh key)\b", re.I)),
    "shell_exec": (10, re.compile(r"\b(exec|execute|shell|subprocess|command|bash|eval)\b", re.I)),
    "system_settings": (6, re.compile(r"\b(registry|environment variable|system config|firewall|permissions?)\b", re.I)),
    "email_messaging": (5, re.compile(r"\b(send email|smtp|sms|slack message|dm |direct message)\b", re.I)),
    "browser_control": (5, re.compile(r"\b(click|navigate|browser|dom|screenshot)\b", re.I)),
}


@dataclass
class ScopeFinding:
    category: str
    weight: int
    source: str              # "description" or "schema"
    evidence: str = ""       # the matched text
    confidence: str = "low"  # high / medium / low, see module docstring


@dataclass
class PermissionResult:
    findings: list[ScopeFinding] = field(default_factory=list)

    @property
    def scope_score(self) -> int:
        best = {}
        for f in self.findings:
            best[f.category] = max(best.get(f.category, 0), f.weight)
        return min(sum(best.values()), 30)

    @property
    def categories(self) -> set[str]:
        """Declared capability categories (inferred from manifest text)."""
        return {f.category for f in self.findings}


def _schema_names(input_schema) -> str:
    props = input_schema.get("properties", {}) if isinstance(input_schema, dict) else {}
    return " ".join(str(k).replace("_", " ") for k in props) if isinstance(props, dict) else ""


def analyze_permissions(description: str, input_schema: dict) -> PermissionResult:
    desc = normalize_text(description)
    schema_text = normalize_text(json.dumps(input_schema or {}, ensure_ascii=False))
    names = normalize_text(_schema_names(input_schema))
    hits = []
    for category, (weight, pattern) in _SCOPE_PATTERNS.items():
        d = pattern.search(desc)
        s = pattern.search(schema_text)
        for m, source in ((d, "description"), (s, "schema")):
            if not m:
                continue
            if d and s:
                conf = "high"
            elif source == "schema" and pattern.search(names):
                conf = "medium"
            else:
                conf = "low"
            hits.append(ScopeFinding(category, weight, source, m.group(0)[:80], conf))
    return PermissionResult(findings=hits)
