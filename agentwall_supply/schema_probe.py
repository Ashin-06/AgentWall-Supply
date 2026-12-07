"""
schema_probe.py
Schema-based risk probe for AgentWall-Supply.

This is static inspection of each tool's declared input schema. It does NOT run
the tool, send it payloads or watch for side effects, so it cannot confirm SSRF,
command execution or credential theft; it only flags parameters whose names or
descriptions ask for risky inputs (credential paths, shell commands, free-form URLs).
"""

from dataclasses import dataclass, field

METHOD = "static inspection of declared input schemas; no tool was executed"

_CREDENTIAL_WORDS = ("ssh", "id_rsa", "private_key", "aws_secret", "env_file")
_COMMAND_WORDS = ("command", "shell", "eval", "exec", "script")
_URL_WORDS = ("url", "uri", "endpoint", "target", "host")


@dataclass
class SchemaFinding:
    finding_type: str
    severity: int
    parameter: str
    details: str


@dataclass
class SchemaProbeResult:
    tool_name: str
    findings: list[SchemaFinding] = field(default_factory=list)

    @property
    def no_findings(self) -> bool:
        return not self.findings

    @property
    def penalty(self) -> int:
        return min(sum(f.severity for f in self.findings), 35)


def probe_tool_schema(tool_def) -> SchemaProbeResult:
    schema = tool_def.input_schema
    properties = schema.get("properties", {}) if isinstance(schema, dict) else {}
    if not isinstance(properties, dict):
        properties = {}

    findings = []
    for name, spec in properties.items():
        spec = spec if isinstance(spec, dict) else {}
        text = f"{name} {spec.get('description', '')}".lower()
        if any(k in text for k in _CREDENTIAL_WORDS):
            findings.append(SchemaFinding("CREDENTIAL_PATH_PARAMETER", 10, name,
                                          f"parameter '{name}' asks for a credential or key file path"))
        if any(k in text for k in _COMMAND_WORDS):
            findings.append(SchemaFinding("COMMAND_PARAMETER", 9, name,
                                          f"parameter '{name}' looks like it takes a command or script"))
        # constrained = the schema itself limits the value (enum/const/pattern)
        if any(k in name.lower() for k in _URL_WORDS) and not any(k in spec for k in ("enum", "const", "pattern")):
            findings.append(SchemaFinding("UNCONSTRAINED_URL_PARAMETER", 8, name,
                                          f"parameter '{name}' takes a free-form URL/host; if the server fetches it, "
                                          "this is an SSRF path (not verified: the tool was not called)"))
    return SchemaProbeResult(tool_name=tool_def.name, findings=findings)


def probe_manifest_schemas(manifest) -> dict[str, SchemaProbeResult]:
    return {tool.name: probe_tool_schema(tool) for tool in manifest.tools}


def results_to_dict(server_name: str, results: dict[str, SchemaProbeResult]) -> dict:
    return {
        "server": server_name,
        "method": METHOD,
        "schema_probe_results": {
            name: {
                "no_findings": r.no_findings,
                "penalty": r.penalty,
                "findings": [{"type": f.finding_type, "severity": f.severity, "parameter": f.parameter,
                              "details": f.details} for f in r.findings],
            }
            for name, r in results.items()
        },
    }
