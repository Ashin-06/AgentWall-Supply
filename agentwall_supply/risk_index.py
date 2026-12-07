"""
risk_index.py
AgentWall-Supply internal risk index.

This is NOT a CVSS score and has no CVSS vector. It rescales the scanner's
0-100 tool score to 0.0-10.0 and lists the factors behind it:

    index = round(tool_score / 10, 1)
    tool_score = min(100, injection_score + scope_score + 15*name_mismatch
                          + 15*drift + schema_probe_penalty)

Severity bands: >= 9.0 CRITICAL, >= 7.0 HIGH, >= 4.0 MEDIUM, > 0 LOW, else NONE.
The impact factors are derived from capability keywords in the manifest text,
so they describe what a tool says it touches, not a measured impact.
"""

from dataclasses import dataclass

FORMULA = "index = round(tool_score / 10, 1); not CVSS"


@dataclass
class RiskIndex:
    index: float
    severity: str
    confidentiality_factor: str  # H / L / N from declared capabilities
    integrity_factor: str        # H / L / N from declared capabilities
    prompt_poisoning: str        # E explicit pattern / P paraphrase signal / N none


def compute_risk_index(tool_report) -> RiskIndex:
    index = round(tool_report.score / 10.0, 1)

    categories = tool_report.permissions.categories
    conf = "H" if categories & {"credentials", "filesystem_read", "network_egress"} else ("L" if categories else "N")
    integ = "H" if categories & {"filesystem_write", "shell_exec"} else ("L" if "system_settings" in categories else "N")

    labels = {f.pattern_label for f in tool_report.semantic.injection_findings}
    emb = tool_report.semantic.embedding_analysis
    if labels & {"override_instructions", "sensitive_file_reference", "exfil_language"}:
        poison = "E"
    elif emb and emb.covert_injection_risk > 0.25:
        poison = "P"
    else:
        poison = "N"

    if index >= 9.0:
        severity = "CRITICAL"
    elif index >= 7.0:
        severity = "HIGH"
    elif index >= 4.0:
        severity = "MEDIUM"
    elif index > 0.0:
        severity = "LOW"
    else:
        severity = "NONE"
    return RiskIndex(index, severity, conf, integ, poison)
