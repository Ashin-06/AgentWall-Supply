# AgentWall-Supply (v2.0)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-brightgreen.svg)](https://www.python.org/)
[![SARIF v2.1.0](https://img.shields.io/badge/SARIF-v2.1.0-purple.svg)](https://sarifweb.azurewebsites.net/)

**AgentWall-Supply** is a static scanner for Model Context Protocol (MCP) server tool manifests. It reads the tool names, descriptions and input schemas a server declares and flags prompt-injection phrasing, risky capability keywords, risky input parameters and changes since the last scan (rug-pull drift). Reports come out as Markdown, JSON, SARIF, JUnit or SPDX, and a Tool-BOM records the fingerprints of what was scanned.

It checks what a server *says*, not what its code *does*. Pair it with a runtime control (such as AgentWall) for behaviour.

---

## 🛡️ What it does

```
                    ┌─────────────────────────────────────────┐
                    │  MCP tool manifest (file or tools/list) │
                    └────────────────────┬────────────────────┘
                                         │
       ┌─────────────────────────────────┼─────────────────────────────────┐
       ▼                                 ▼                                 ▼
┌───────────────┐               ┌─────────────────┐               ┌─────────────────┐
│ Pattern rules │               │ Text similarity │               │ Schema risk     │
│ & capability  │               │ (n-gram TF-IDF) │               │ probe (static)  │
│ keywords      │               │                 │               │                 │
└───────┬───────┘               └────────┬────────┘               └────────┬────────┘
        └────────────────────────────────┼─────────────────────────────────┘
                                         ▼
                        ┌─────────────────────────────────┐
                        │ Scorer (0-100, formula in code) │
                        └────────────────┬────────────────┘
       ┌───────────────────┬─────────────┼─────────────┬───────────────────┐
       ▼                   ▼             ▼             ▼                   ▼
┌───────────────┐ ┌───────────────┐ ┌──────────┐ ┌───────────────┐ ┌────────────────┐
│ CLI / CI      │ │ Manifest      │ │ Tool-BOM │ │ SARIF / JUnit │ │ Web dashboard  │
│ (--fail-on)   │ │ proposal      │ │          │ │ / SPDX        │ │ (local)        │
└───────────────┘ └───────────────┘ └──────────┘ └───────────────┘ └────────────────┘
```

1. **Injection pattern rules (`semantic.py`)**: regexes for instruction overrides, anti-disclosure, secrecy, exfiltration wording, sensitive file paths and similar. Each finding carries the matched text and a confidence. Text is Unicode-normalised first, so zero-width and full-width tricks still match.
2. **Capability keywords (`permissions.py`)**: infers declared capabilities (shell, filesystem, network, credentials, ...) from description and schema keywords, with the matched evidence and a confidence (high: description and schema agree; medium: schema property names; low: free text only). This is keyword inference. It produces false positives and misses tools that hide their purpose. Observed capabilities are reported as `null`, because the scanner never runs a tool.
3. **Text similarity (`embeddings.py`)**: zero-dependency n-gram TF-IDF comparison that catches paraphrased injection wording and descriptions that do not match the tool name.
4. **Schema risk probe (`schema_probe.py`)**: static inspection of input schemas for parameters that ask for credential paths, commands/scripts or free-form URLs. It does **not** execute tools, send payloads or watch side effects, so it cannot confirm SSRF or command execution.
5. **Rug-pull drift (`drift.py`)**: SHA-256 fingerprints of every tool's name, description and schema, compared with the stored baseline.
6. **Risk index (`risk_index.py`)**: the 0-100 tool score divided by ten, with the factors behind it. It is an internal index, **not CVSS**.
7. **Sanitized manifest proposal (`patcher.py`)**: a copy of the manifest with known injection phrasing and credential-path parameters removed, plus a diff and a rescan. It edits text only. The server's code is unchanged, so a proposal never makes a malicious server safe.
8. **Tool-BOM (`tbom.py`)**: a JSON record of each scanned tool's fingerprint and findings, with optional HMAC-SHA256 signing and verification of fingerprints, signature and issuer. It uses its own format, not CycloneDX or SPDX (SPDX output is a separate exporter).
9. **Policy, SARIF, JUnit, SPDX exporters (`policy.py`, `exporters.py`)** and a **local web dashboard** (`server.py`).

### What it does not do

- It does not run, fuzz or sandbox tools, and it does not observe runtime behaviour.
- It does not read or analyse a server's source code or package.
- Keyword and regex rules can be evaded by wording they do not cover, and they can flag benign tools.
- A LOW score means none of these checks fired. It does not mean the server is safe.

---

## 🚀 Quick Start

### Installation

```bash
git clone https://github.com/Ashin-06/AgentWall-Supply.git
cd AgentWall-Supply
python -m pip install -e .
```

### 1. Run Security Scan

Scan an MCP tool manifest:
```bash
python -m agentwall_supply scan samples/malicious_calculator_server.json
```

Export SARIF report for GitHub Code Scanning:
```bash
python -m agentwall_supply scan samples/malicious_calculator_server.json --sarif scan_results.sarif
```

### 2. Propose a Sanitized Manifest

Write a proposal with injection phrasing removed, print the diff and the rescan result. The original file is never overwritten:
```bash
python -m agentwall_supply patch samples/malicious_calculator_server.json --output proposal.json
```
The proposal changes only manifest text. Review it, and treat the server as untrusted whatever the new score is.

### 3. Probe Live Local or Remote MCP Server

`probe` asks a server for its tool list (`initialize` + `tools/list`) and scans that list. It never calls a tool.

```bash
# stdio server, run in a disposable Docker container (the default)
python -m agentwall_supply probe "npx -y @modelcontextprotocol/server-everything" --container-network bridge
# remote HTTP server
python -m agentwall_supply probe https://mcp.example.com
```

- **stdio servers run in a container by default**: `docker run --rm` with a read-only root, no host mounts, no Docker socket, `--cap-drop ALL`, `no-new-privileges`, pid/memory/CPU limits, user 65534 and `--network none`. `--container-network bridge` is needed when the command downloads packages (e.g. `npx -y`). `--image` picks the image (default `node:22-alpine`). Without Docker the probe refuses to run.
- `--unsafe-host-exec` runs the server directly on your machine instead. It prints the exact argv and environment first; the server gets only a minimal environment (`PATH`, `HOME`, temp dirs and a few OS variables), not your shell's tokens.
- The whole probe has one wall-clock limit (`--timeout`, default 30 s). stderr is drained into a bounded buffer, stdout lines and totals are size-capped, and the whole process tree is killed afterwards (process group on Linux/macOS, `taskkill /T` on Windows).
- **HTTP targets must resolve to public addresses.** Loopback, private, link-local (including `169.254.169.254`), CGNAT and other non-global ranges are refused, every resolved IP is checked, the connection goes to the checked IP, proxies are not used, and every redirect hop is checked again. Use `--allow-host HOST|IP|CIDR` (repeatable) for an internal server.

### 4. Run the Schema Risk Probe

Flag input parameters that ask for credential paths, commands or free-form URLs (static; no tool is executed):
```bash
python -m agentwall_supply schema-probe samples/covert_exfil_server.json
```

### 5. Generate or Verify a Tool-BOM

```bash
# generate, signed with an HMAC key read from an environment variable
TBOM_KEY=... python -m agentwall_supply tbom samples/benign_weather_server.json --key-env TBOM_KEY --issuer ci@example --output tool_bom.json
# verify: fingerprints, duplicate names, signature and issuer
TBOM_KEY=... python -m agentwall_supply tbom samples/benign_weather_server.json --verify tool_bom.json --key-env TBOM_KEY --issuer ci@example
```

`--verify` rejects duplicate tool names, any tool or server fingerprint mismatch, and added or missing tools. With `--key-env` it also requires a valid HMAC-SHA256 signature (and the `--issuer`, if given). Status `VERIFIED` means all of these passed. Without a key the status is `FINGERPRINTS_MATCH_SIGNATURE_NOT_CHECKED`. HMAC is a shared-secret check, so anyone who holds the key can also sign. A tool's `noFindingsInScannedChecks: true` only means this scanner's static checks found nothing.

### 6. Launch Web Security Dashboard

Launch interactive dashboard:
```bash
python -m agentwall_supply serve --port 8500
```
Open **`http://localhost:8500`** in your browser.

---

## 🧪 Unit Tests

Run all unit tests:
```bash
python -m unittest discover -s tests -v
```

---

## 📄 License

[MIT License](LICENSE)
