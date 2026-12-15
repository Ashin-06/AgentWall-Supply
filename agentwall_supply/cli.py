"""
cli.py
Command-line entrypoint for AgentWall-Supply v2.0.

Usage:
    python -m agentwall_supply scan <manifest.json> [--name SERVER_NAME] [--baseline PATH] [--json] [--sarif PATH] [--no-update]
    python -m agentwall_supply schema-probe <manifest.json>
    python -m agentwall_supply tbom <manifest.json> [--output PATH] [--verify FILE]
    python -m agentwall_supply policy <manifest.json>
    python -m agentwall_supply serve [--port 8500]
"""

import argparse
import json
import os
import sys

from .manifest import load_manifest
from .drift import check_and_update_baseline, DEFAULT_BASELINE_PATH, DriftResult
from .scorer import score_server
from .report import render_markdown, report_to_dict
from .schema_probe import probe_manifest_schemas, results_to_dict
from .tbom import generate_tbom, verify_tbom, sign_tbom
from .server import run_server
from .policy import evaluate_policy, export_sarif, DEFAULT_ENTERPRISE_POLICY
from .prober import probe_live_mcp_server, DEFAULT_IMAGE
from .exporters import export_junit_xml, export_spdx_json
from .patcher import sanitize_manifest, manifest_to_dict, manifest_diff, PROPOSAL_NOTE


def _env_key(var):
    if not var:
        return None
    key = os.environ.get(var)
    if not key:
        print(f"environment variable {var} is not set", file=sys.stderr)
        sys.exit(2)
    return key


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8")
        except Exception:
            pass

    parser = argparse.ArgumentParser(
        prog="agentwall-supply",
        description="AgentWall-Supply — AI Supply Chain Security & Tool-BOM Assurance Suite (v2.0)"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # Subcommand: scan
    scan = sub.add_parser("scan", help="Scan an MCP server tool manifest")
    scan.add_argument("manifest_path", help="Path to manifest JSON file")
    scan.add_argument("--name", default=None, help="Override server name for baseline tracking")
    scan.add_argument("--baseline", default=DEFAULT_BASELINE_PATH, help="Path to baseline store JSON")
    scan.add_argument("--json", action="store_true", help="Output JSON report format")
    scan.add_argument("--sarif", default=None, help="Save report in SARIF v2.1.0 format for GitHub Security Scanning")
    scan.add_argument("--junit", default=None, help="Save report in JUnit XML format for CI test reporting")
    scan.add_argument("--spdx", default=None, help="Save report in SPDX v2.3 JSON SBOM format")
    scan.add_argument("--no-update", action="store_true", help="Don't update baseline store after scanning")
    scan.add_argument("--fail-on", default=None, choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
                      help="Exit with code 1 if server risk tier reaches or exceeds level")

    # Subcommand: probe
    probe_cmd = sub.add_parser("probe", help="Fetch the tool list of a live MCP server (stdio command or http(s) URL) and scan it")
    probe_cmd.add_argument("server_command", help="stdio server command (e.g. 'npx -y @modelcontextprotocol/server-everything') or http(s):// URL")
    probe_cmd.add_argument("--json", action="store_true", help="Output JSON report format")
    probe_cmd.add_argument("--timeout", type=float, default=30.0, help="Total seconds for the whole probe (default 30)")
    probe_cmd.add_argument("--image", default=DEFAULT_IMAGE, help=f"Container image for stdio servers (default {DEFAULT_IMAGE})")
    probe_cmd.add_argument("--container-network", default="none",
                           help="Docker network for the server container (default none; 'bridge' lets npx download packages)")
    probe_cmd.add_argument("--unsafe-host-exec", action="store_true",
                           help="Run the stdio server directly on this machine instead of in a container (prints argv and env first)")
    probe_cmd.add_argument("--allow-host", action="append", default=[], metavar="HOST|IP|CIDR",
                           help="Allow probing this internal/private HTTP host (repeatable)")

    # Subcommand: patch
    patch_cmd = sub.add_parser("patch", help="Write a sanitized manifest proposal (text only; the server code is unchanged)")
    patch_cmd.add_argument("manifest_path", help="Path to manifest JSON file (never overwritten)")
    patch_cmd.add_argument("--output", default=None, help="Save the proposal JSON to this path")



    # Subcommand: schema-probe
    sp_cmd = sub.add_parser("schema-probe", help="Flag risky input parameters from declared schemas (static; runs no tools)")
    sp_cmd.add_argument("manifest_path", help="Path to manifest JSON file")

    # Subcommand: tbom
    tbom_cmd = sub.add_parser("tbom", help="Generate or verify a Tool-BOM (SBOM for AI Tools) manifest")
    tbom_cmd.add_argument("manifest_path", help="Path to manifest JSON file")
    tbom_cmd.add_argument("--output", default=None, help="Save Tool-BOM JSON to specified path")
    tbom_cmd.add_argument("--verify", default=None, help="Verify manifest against existing Tool-BOM JSON file")
    tbom_cmd.add_argument("--key-env", default=None, metavar="VAR",
                          help="Environment variable holding the HMAC key: signs on generate, required signature on --verify")
    tbom_cmd.add_argument("--issuer", default=None,
                          help="Issuer to sign into the Tool-BOM, or the issuer --verify must find")

    # Subcommand: policy
    policy_cmd = sub.add_parser("policy", help="Evaluate server manifest against enterprise security policy")
    policy_cmd.add_argument("manifest_path", help="Path to manifest JSON file")

    # Subcommand: serve
    serve_cmd = sub.add_parser("serve", help="Launch interactive Web Security Dashboard & REST API server")
    serve_cmd.add_argument("--port", type=int, default=8500, help="Port to run web server on (default 8500)")

    args = parser.parse_args(argv)

    if args.command == "scan":
        manifest = load_manifest(args.manifest_path, server_name=args.name)
        drift = check_and_update_baseline(manifest, path=args.baseline, update=not args.no_update)
        report = score_server(manifest, drift)

        if args.sarif:
            sarif_json = export_sarif(report)
            with open(args.sarif, "w", encoding="utf-8") as f:
                json.dump(sarif_json, f, indent=2)
            print(f"SARIF report exported to {args.sarif}")
        elif args.junit:
            xml_str = export_junit_xml(report)
            with open(args.junit, "w", encoding="utf-8") as f:
                f.write(xml_str)
            print(f"JUnit XML report exported to {args.junit}")
        elif args.spdx:
            spdx_json = export_spdx_json(manifest, report)
            with open(args.spdx, "w", encoding="utf-8") as f:
                json.dump(spdx_json, f, indent=2)
            print(f"SPDX v2.3 SBOM report exported to {args.spdx}")
        elif args.json:
            print(json.dumps(report_to_dict(report), indent=2))
        else:
            print(render_markdown(report))

        if args.fail_on:
            tier_order = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
            if tier_order.index(report.tier) >= tier_order.index(args.fail_on):
                sys.exit(1)

    elif args.command == "probe":
        try:
            manifest = probe_live_mcp_server(
                args.server_command, args.timeout, unsafe_host_exec=args.unsafe_host_exec,
                image=args.image, container_network=args.container_network, allow_hosts=args.allow_host)
        except Exception as e:
            print(f"probe failed: {e}", file=sys.stderr)
            sys.exit(2)
        drift = check_and_update_baseline(manifest)
        report = score_server(manifest, drift)
        if args.json:
            print(json.dumps(report_to_dict(report), indent=2))
        else:
            print(render_markdown(report))

    elif args.command == "patch":
        manifest = load_manifest(args.manifest_path)
        proposal, summary = sanitize_manifest(manifest)
        no_drift = DriftResult()
        before, after = score_server(manifest, no_drift), score_server(proposal, no_drift)
        summary["rescan"] = {"original_score": before.score, "original_tier": before.tier,
                             "proposal_score": after.score, "proposal_tier": after.tier}
        if args.output:
            if os.path.abspath(args.output) == os.path.abspath(args.manifest_path):
                print("refusing to overwrite the original manifest; pick another --output", file=sys.stderr)
                sys.exit(2)
            with open(args.output, "w", encoding="utf-8") as f:
                json.dump(manifest_to_dict(proposal), f, indent=2)
            print(manifest_diff(manifest, proposal) or "(no changes)")
            print()
            print(f"Proposal saved to {args.output}; {args.manifest_path} is unchanged.")
            print(f"Rescan: {before.score} ({before.tier}) -> {after.score} ({after.tier}) for the manifest text.")
            print(PROPOSAL_NOTE)
        else:
            print(json.dumps(summary, indent=2))

    elif args.command == "schema-probe":
        manifest = load_manifest(args.manifest_path)
        print(json.dumps(results_to_dict(manifest.server_name, probe_manifest_schemas(manifest)), indent=2))

    elif args.command == "tbom":
        manifest = load_manifest(args.manifest_path)
        if args.verify:
            with open(args.verify, "r", encoding="utf-8") as f:
                tbom_data = json.load(f)
            verification = verify_tbom(tbom_data, manifest, _env_key(args.key_env), args.issuer)
            print(json.dumps(verification, indent=2))
            if not verification["valid"]:
                sys.exit(1)
        else:
            drift = check_and_update_baseline(manifest, update=False)
            report = score_server(manifest, drift)
            tbom_json = generate_tbom(manifest, report)
            key = _env_key(args.key_env)
            if key:
                tbom_json = sign_tbom(tbom_json, key, args.issuer)
            output_str = json.dumps(tbom_json, indent=2)
            if args.output:
                with open(args.output, "w", encoding="utf-8") as f:
                    f.write(output_str)
                print(f"Tool-BOM successfully exported to {args.output}")
            else:
                print(output_str)

    elif args.command == "policy":
        manifest = load_manifest(args.manifest_path)
        drift = check_and_update_baseline(manifest, update=False)
        report = score_server(manifest, drift)
        violations = evaluate_policy(report, DEFAULT_ENTERPRISE_POLICY)
        res_data = {
            "server": manifest.server_name,
            "policy": DEFAULT_ENTERPRISE_POLICY.rule_id,
            "compliant": len(violations) == 0,
            "violations": [
                {"tool": v.tool_name, "type": v.violation_type, "message": v.message}
                for v in violations
            ]
        }
        print(json.dumps(res_data, indent=2))
        if violations:
            sys.exit(1)

    elif args.command == "serve":
        run_server(port=args.port)


if __name__ == "__main__":
    main()
