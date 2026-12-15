"""
tbom.py
Tool Bill of Materials (Tool-BOM) generator and verifier for AgentWall-Supply.

The Tool-BOM is AgentWall-Supply's own JSON format. Verification checks, in order:
duplicate tool names (rejected: a name must identify one tool), the server
fingerprint, every tool fingerprint, and, when a key is given, the HMAC-SHA256
signature and the signed issuer. `noFindingsInScannedChecks` only says that this
scanner's static checks found nothing; it is not a statement that a tool is safe.
"""

import json
import hashlib
import hmac
import uuid
from datetime import datetime, timezone
from typing import Any

TBOM_SPEC_VERSION = "1.1.0"


def sign_tbom(tbom_data: dict[str, Any], secret_key: str, issuer: str | None = None) -> dict[str, Any]:
    """
    Computes an HMAC-SHA256 signature for a Tool-BOM. `issuer`, if given, is
    stored in `signatureIssuer` and covered by the signature.
    """
    tbom_copy = json.loads(json.dumps(tbom_data))
    tbom_copy.pop("signature", None)
    if issuer is not None:
        tbom_copy["signatureIssuer"] = issuer
    payload_str = json.dumps(tbom_copy, sort_keys=True)
    sig = hmac.new(secret_key.encode("utf-8"), payload_str.encode("utf-8"), hashlib.sha256).hexdigest()
    tbom_copy["signature"] = f"hmac-sha256:{sig}"
    return tbom_copy


def verify_tbom_signature(tbom_data: dict[str, Any], secret_key: str) -> bool:
    """
    Verifies an HMAC-SHA256 signature on a Tool-BOM manifest.
    """
    sig = tbom_data.get("signature")
    if not isinstance(sig, str) or not sig.startswith("hmac-sha256:"):
        return False
    expected_sig = sig[len("hmac-sha256:"):]
    recomputed = sign_tbom(tbom_data, secret_key, tbom_data.get("signatureIssuer"))
    actual_sig = recomputed["signature"].replace("hmac-sha256:", "")
    return hmac.compare_digest(expected_sig, actual_sig)



def generate_tbom(manifest, server_report) -> dict[str, Any]:
    now = datetime.now(timezone.utc).isoformat()
    tbom_id = f"urn:uuid:{uuid.uuid4()}"

    tools_bom = []
    for tr in server_report.tool_reports:
        tool_entry = {
            "name": tr.tool.name,
            "description": tr.tool.description,
            "fingerprint": f"sha256:{tr.tool.fingerprint()}",
            "inferredCapabilities": sorted(tr.permissions.categories),
            "riskAssessment": {
                "score": tr.score,
                "tier": tr.tier,
                "injectionFindingsCount": len(tr.semantic.injection_findings),
                "mismatchFlag": tr.semantic.mismatch_flag,
                "driftFlag": tr.drift_flag,
            },
            "inputSchema": tr.tool.input_schema,
            "attestation": {
                "noFindingsInScannedChecks": tr.score == 0,
                "policyCompliance": "PASSED" if tr.score < 45 else "FAILED",
            }
        }
        tools_bom.append(tool_entry)

    tbom_manifest = {
        "bomFormat": "Tool-BOM",
        "specVersion": TBOM_SPEC_VERSION,
        "serialNumber": tbom_id,
        "timestamp": now,
        "metadata": {
            "component": {
                "name": manifest.server_name,
                "type": "mcp-server",
                "fingerprint": f"sha256:{manifest.fingerprint()}",
                "toolCount": len(manifest.tools),
            },
            "tooling": {
                "vendor": "AgentWall",
                "name": "AgentWall-Supply",
                "version": "2.0.0",
            }
        },
        "securitySummary": {
            "serverRiskScore": server_report.score,
            "serverRiskTier": server_report.tier,
            "driftDetected": server_report.drift.has_drift,
            "complianceStatus": "APPROVED" if server_report.score < 45 else "QUARANTINED",
        },
        "tools": tools_bom,
    }

    return tbom_manifest


def _dupes(names) -> list[str]:
    seen, dup = set(), set()
    for n in names:
        (dup if n in seen else seen).add(n)
    return sorted(dup)


def verify_tbom(tbom_data: dict[str, Any], current_manifest, secret_key: str | None = None,
                expected_issuer: str | None = None) -> dict[str, Any]:
    """Compare a Tool-BOM with the current manifest; with `secret_key`, also require a valid
    signature (and, with `expected_issuer`, that the signed issuer matches)."""
    raw_tools = tbom_data.get("tools", []) if isinstance(tbom_data, dict) else []
    raw_tools = [t for t in raw_tools if isinstance(t, dict)] if isinstance(raw_tools, list) else []
    duplicates = sorted(set(_dupes(t.get("name") for t in raw_tools))
                        | set(_dupes(t.name for t in current_manifest.tools)))

    tbom_tools = {t.get("name"): t for t in raw_tools}
    curr_tools = {t.name: t for t in current_manifest.tools}
    missing_in_current = sorted(set(tbom_tools) - set(curr_tools), key=str)
    new_in_current = sorted(set(curr_tools) - set(tbom_tools))
    tampered_tools = []
    for name in sorted(set(tbom_tools) & set(curr_tools)):
        tbom_fp = str(tbom_tools[name].get("fingerprint", ""))
        curr_fp = f"sha256:{curr_tools[name].fingerprint()}"
        if not hmac.compare_digest(tbom_fp, curr_fp):
            tampered_tools.append({"name": name, "expectedFingerprint": tbom_fp, "actualFingerprint": curr_fp})

    component = (tbom_data.get("metadata", {}) or {}).get("component", {}) if isinstance(tbom_data, dict) else {}
    server_fp_ok = isinstance(component, dict) and \
        component.get("fingerprint") == f"sha256:{current_manifest.fingerprint()}"

    fingerprints_ok = not (duplicates or missing_in_current or new_in_current or tampered_tools) and server_fp_ok

    signature_checked = secret_key is not None
    signature_ok = signature_checked and verify_tbom_signature(tbom_data, secret_key)
    issuer = tbom_data.get("signatureIssuer") if isinstance(tbom_data, dict) else None
    issuer_ok = expected_issuer is None or (signature_ok and issuer == expected_issuer)

    valid = fingerprints_ok and (signature_ok or not signature_checked) and issuer_ok
    if not fingerprints_ok:
        status = "TAMPER_DETECTED"
    elif signature_checked and not signature_ok:
        status = "SIGNATURE_INVALID"
    elif not issuer_ok:
        status = "ISSUER_MISMATCH"
    elif signature_checked:
        status = "VERIFIED"
    else:
        status = "FINGERPRINTS_MATCH_SIGNATURE_NOT_CHECKED"

    return {
        "valid": valid,
        "serverName": current_manifest.server_name,
        "tbomSerialNumber": tbom_data.get("serialNumber", "unknown") if isinstance(tbom_data, dict) else "unknown",
        "serverFingerprintMatches": server_fp_ok,
        "duplicateToolNames": duplicates,
        "tamperedTools": tampered_tools,
        "missingTools": missing_in_current,
        "addedTools": new_in_current,
        "signatureChecked": signature_checked,
        "signatureValid": signature_ok,
        "signatureIssuer": issuer,
        "verificationStatus": status,
    }
