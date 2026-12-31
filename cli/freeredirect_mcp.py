#!/usr/bin/env python3
"""
FreeRedirect 5.0 Zero-Dependency Model Context Protocol (MCP) Server (stdio JSON-RPC 2.0).

Speaks standard MCP (2024-11-05 / 2025-03-26) over newline-delimited JSON-RPC on stdin/stdout
with ZERO external Python packages.

Exposes:
  - 17 pure headless FreeRedirect tools via persistent `node cli/freeredirect_agent_bridge.mjs serve`
    (works even when Thunderbird is NOT running; <5ms warm latency!)
  - 12 live Thunderbird daemon tools via the 0600 bearer-authenticated Unix socket
    (dry_run=True safety default on `tb_send_job` and `tb_import_config`)
  - 10 MCP Resources (docs, curated references, schema, manifest)
  - 5 MCP Prompts (incl. run-durable-email-workflow)

Example Claude Desktop / Cursor / Antigravity MCP config:
  {
    "mcpServers": {
      "freeredirect": {
        "command": "python3",
        "args": ["/path/to/FreeRedirect/cli/freeredirect_mcp.py"]
      }
    }
  }
"""
import json
import os
import subprocess
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(SCRIPT_DIR)
BRIDGE_MJS = os.path.join(SCRIPT_DIR, "freeredirect_agent_bridge.mjs")

# Import local daemon RPC helper without failing if socket isn't running
sys.path.insert(0, SCRIPT_DIR)
import freeredirect_cli  # noqa: E402

SERVER_INFO = {
    "name": "freeredirect-mcp",
    "version": "5.0.0",
}

LIVE_TB_TOOLS = [
    {
        "name": "tb_status",
        "description": "Query live Thunderbird FreeRedirect daemon status, version, Experiment API availability, and queue length.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "tb_capabilities",
        "description": "Query live Thunderbird Experiment API capabilities (nativeDns, tcpSocket, socks5Proxy, serverSocket, watchFolder, directMx) and IndexedDB storage backend.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "tb_queue_list",
        "description": "List queued, sending, interrupted, and recent jobs from Thunderbird's persistent IndexedDB queue.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "tb_queue_drain",
        "description": "Trigger immediate processing of ready jobs in Thunderbird's background queue.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "tb_queue_cancel",
        "description": "Cancel a queued, sending, or interrupted job in Thunderbird by job ID.",
        "inputSchema": {
            "type": "object",
            "properties": {"id": {"type": "string", "description": "Job UUID to cancel"}},
            "required": ["id"],
        },
    },
    {
        "name": "tb_send_job",
        "description": "Submit a FreeRedirect job JSON object to Thunderbird's persistent send queue. Defaults to dry_run=true for human-in-the-loop safety; pass dry_run=false to actually enqueue for live delivery.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "job": {"type": "object", "description": "FreeRedirect job object ({ items: [...], adHocRelay?, httpBackend?, directMx?, ... })"},
                "dry_run": {"type": "boolean", "default": True, "description": "When true (default), validates and summarizes without sending to Thunderbird."},
            },
            "required": ["job"],
        },
    },
    {
        "name": "tb_export_config",
        "description": "Export saved profiles, aliases, presets, templates, routing rules, and scrub defaults from live Thunderbird.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "tb_import_config",
        "description": "Import a configuration object into live Thunderbird storage. Defaults to dry_run=true.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "data": {"type": "object", "description": "Storage key/value object to import"},
                "dry_run": {"type": "boolean", "default": True},
            },
            "required": ["data"],
        },
    },
    {
        "name": "tb_audit_list",
        "description": "List tamper-evident SHA-256 hash-chained audit receipts from Thunderbird's IndexedDB store.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "tb_audit_verify",
        "description": "Cryptographically verify integrity of the SHA-256 hash-chained audit log in Thunderbird.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "tb_probe_relay",
        "description": "Probe an SMTP relay via Thunderbird's privileged TCPSocket/SOCKS5 adapter and return the full wire EHLO/TLS/AUTH transcript.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "host": {"type": "string"},
                "port": {"type": "number", "default": 587},
                "tlsMode": {"type": "string", "default": "starttls"},
                "ehloHost": {"type": "string"},
                "proxy": {"type": "object"},
            },
            "required": ["host"],
        },
    },
    {
        "name": "tb_mfp_bridge",
        "description": "Control Thunderbird's embedded LAN MFP/printer/scanner SMTP capture bridge (start, stop, captures, clear).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["start", "stop", "captures", "clear"], "default": "captures"},
                "options": {"type": "object", "description": "Start options ({ port, bindLan, allowedIps, authUser, authPass })"},
            },
        },
    },
]

MCP_RESOURCES = [
    ("freeredirect://docs/codebase-map", "FreeRedirect Codebase Map", "docs/CODEBASE_MAP.md", "text/markdown"),
    ("freeredirect://docs/dns-studio", "Custom DNS, DMARCbis, SPF & DKIM Studio Guide", "docs/DNS_STUDIO.md", "text/markdown"),
    ("freeredirect://docs/printer-fax-microsoft", "Printers, Fax & Microsoft Ecosystem Guide", "docs/PRINTER_FAX_MICROSOFT.md", "text/markdown"),
    ("freeredirect://docs/security-and-freedom", "Security, Privacy & Freedom Charter", "docs/SECURITY_AND_FREEDOM.md", "text/markdown"),
    ("freeredirect://references/thunderbird-dual-track", "Thunderbird 128-162 Dual-Track API Digest", "docs/references/thunderbird-dual-track.md", "text/markdown"),
    ("freeredirect://references/microsoft-mail-apis", "Microsoft Graph, HVE, ACS & TNEF Digest", "docs/references/microsoft-mail-apis.md", "text/markdown"),
    ("freeredirect://references/mozilla-gecko-modern-web", "Mozilla Gecko 128-162 Modern Web Platform Digest", "docs/references/mozilla-gecko-modern-web.md", "text/markdown"),
    ("freeredirect://references/email-standards-rfcs", "Email & Crypto RFCs Digest (Dec 2026)", "docs/references/email-standards-rfcs.md", "text/markdown"),
    ("freeredirect://schema/experiment-api", "Thunderbird Experiment API Schema", "schema.json", "application/json"),
    ("freeredirect://manifest", "FreeRedirect Extension Manifest", "manifest.json", "application/json"),
]

MCP_PROMPTS = [
    {
        "name": "craft-authenticated-email",
        "description": "Compose, lint, and optionally DKIM-sign a clean RFC 5322 email ready for FreeRedirect.",
        "arguments": [
            {"name": "from", "description": "Sender From address", "required": True},
            {"name": "to", "description": "Recipient To address", "required": True},
            {"name": "subject", "description": "Email subject", "required": True},
            {"name": "topic", "description": "What the email should say", "required": True},
        ],
    },
    {
        "name": "audit-domain-dns",
        "description": "Audit and generate SPF, DMARCbis (RFC 9989), DKIM, MTA-STS, TLS-RPT, and BIMI records for a domain.",
        "arguments": [
            {"name": "domain", "description": "Domain name to engineer", "required": True},
        ],
    },
    {
        "name": "scrub-and-redirect",
        "description": "Scrub intermediary traces, Resent-* headers, canaries, and EXIF metadata before redirecting an email cleanly.",
        "arguments": [
            {"name": "to", "description": "Target recipient address", "required": True},
            {"name": "date", "description": "Optional RFC 5322 Date override", "required": False},
        ],
    },
    {
        "name": "setup-mfp-bridge",
        "description": "Walk through configuring FreeRedirect's LAN MFP/Printer/Scanner SMTP bridge with auto-scrub and DKIM re-signing.",
        "arguments": [
            {"name": "printer_ip", "description": "Allowed LAN printer/MFP IP address", "required": False},
        ],
    },
    {
        "name": "run-durable-email-workflow",
        "description": "Execute a checkpointed, pause/resume durable email workflow using run_workflow (stealth-redirect-and-sign, forensic-scrub-and-lint, dns-full-domain-audit, or print-or-fax-package).",
        "arguments": [
            {"name": "preset", "description": "Workflow preset name", "required": True},
            {"name": "to", "description": "Optional target recipient address", "required": False},
        ],
    },
]

import atexit
import threading

_cached_headless_tools = None
_bridge_proc = None
_bridge_lock = threading.Lock()
_bridge_seq = 0


def _stop_bridge():
    global _bridge_proc
    if _bridge_proc is not None:
        try:
            if _bridge_proc.stdin:
                _bridge_proc.stdin.close()
            _bridge_proc.terminate()
            _bridge_proc.wait(timeout=2)
        except Exception:
            try:
                _bridge_proc.kill()
            except Exception:
                pass
        _bridge_proc = None


atexit.register(_stop_bridge)


class _BridgeToolError(RuntimeError):
    """Raised when the persistent Node bridge returned a valid JSON tool error."""


def _bridge_rpc(payload):
    global _bridge_proc, _bridge_seq
    with _bridge_lock:
        for attempt in range(2):
            if _bridge_proc is None or _bridge_proc.poll() is not None:
                _bridge_proc = subprocess.Popen(
                    ["node", BRIDGE_MJS, "serve"],
                    cwd=REPO_ROOT,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=sys.stderr,
                    text=True,
                )
            _bridge_seq += 1
            req = {"id": _bridge_seq, **payload}
            try:
                assert _bridge_proc.stdin is not None and _bridge_proc.stdout is not None
                _bridge_proc.stdin.write(json.dumps(req) + "\n")
                _bridge_proc.stdin.flush()
                line = _bridge_proc.stdout.readline()
                if not line:
                    raise RuntimeError("Bridge closed stdout unexpectedly")
                resp = json.loads(line)
                if not resp.get("ok"):
                    raise _BridgeToolError(resp.get("error") or "Bridge call failed")
                return resp.get("result")
            except _BridgeToolError:
                raise
            except Exception:
                _stop_bridge()
                if attempt == 1:
                    raise


def load_headless_tools():
    global _cached_headless_tools
    if _cached_headless_tools is not None:
        return _cached_headless_tools
    _cached_headless_tools = _bridge_rpc({"cmd": "tools", "format": "mcp"})
    return _cached_headless_tools


def call_headless_tool(name, args):
    return _bridge_rpc({"cmd": "call", "name": name, "args": args or {}})


def call_live_tb_tool(name, args):
    a = args or {}
    if name == "tb_status":
        return freeredirect_cli.rpc("status")
    if name == "tb_capabilities":
        return freeredirect_cli.rpc("capabilities")
    if name == "tb_queue_list":
        return freeredirect_cli.rpc("queue")
    if name == "tb_queue_drain":
        return freeredirect_cli.rpc("drain")
    if name == "tb_queue_cancel":
        return freeredirect_cli.rpc("cancel", {"id": a["id"]})
    if name == "tb_send_job":
        job = a.get("job") or {}
        if a.get("dry_run", True):
            items = job.get("items") or []
            return {
                "ok": True,
                "dryRun": True,
                "note": "Dry-run only (nothing sent to Thunderbird). Re-call with dry_run=false after operator approval.",
                "itemCount": len(items),
                "transport": job.get("httpBackend", {}).get("type") if job.get("httpBackend") else ("direct-mx" if job.get("directMx") else "smtp"),
            }
        return freeredirect_cli.rpc("send", {"job": job})
    if name == "tb_export_config":
        return freeredirect_cli.rpc("export")
    if name == "tb_import_config":
        data = a.get("data") or {}
        if a.get("dry_run", True):
            return {"ok": True, "dryRun": True, "keys": sorted(data.keys()), "note": "Dry-run only. Re-call with dry_run=false to apply."}
        return freeredirect_cli.rpc("import", {"data": data})
    if name == "tb_audit_list":
        return freeredirect_cli.rpc("audit")
    if name == "tb_audit_verify":
        return freeredirect_cli.rpc("verify_audit")
    if name == "tb_probe_relay":
        return freeredirect_cli.rpc("probe_relay", a)
    if name == "tb_mfp_bridge":
        return freeredirect_cli.rpc("mfp_bridge", a)
    raise ValueError(f"Unknown live Thunderbird tool: {name}")


def handle_request(req):
    req_id = req.get("id")
    method = req.get("method", "")
    params = req.get("params") or {}

    if method == "initialize":
        proto = params.get("protocolVersion") or "2024-11-05"
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": proto,
                "capabilities": {
                    "tools": {"listChanged": False},
                    "resources": {"subscribe": False, "listChanged": False},
                    "prompts": {"listChanged": False},
                },
                "serverInfo": SERVER_INFO,
            },
        }

    if method in ("notifications/initialized", "notifications/cancelled"):
        return None

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        tools = load_headless_tools() + LIVE_TB_TOOLS
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": tools}}

    if method == "tools/call":
        tool_name = params.get("name", "")
        tool_args = params.get("arguments") or {}
        live_names = {t["name"] for t in LIVE_TB_TOOLS}
        try:
            if tool_name in live_names:
                res = call_live_tb_tool(tool_name, tool_args)
            else:
                res = call_headless_tool(tool_name, tool_args)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(res, indent=2)}],
                    "isError": False,
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps({"ok": False, "error": str(exc)}, indent=2)}],
                    "isError": True,
                },
            }

    if method == "resources/list":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "resources": [
                    {"uri": uri, "name": title, "mimeType": mime}
                    for uri, title, _, mime in MCP_RESOURCES
                ]
            },
        }

    if method == "resources/read":
        uri = params.get("uri", "")
        for r_uri, _, rel_path, mime in MCP_RESOURCES:
            if r_uri == uri:
                full = os.path.join(REPO_ROOT, rel_path)
                with open(full, "r", encoding="utf-8") as f:
                    text = f.read()
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"contents": [{"uri": uri, "mimeType": mime, "text": text}]},
                }
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": f"Unknown resource URI: {uri}"}}

    if method == "prompts/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"prompts": MCP_PROMPTS}}

    if method == "prompts/get":
        name = params.get("name", "")
        a = params.get("arguments") or {}
        if name == "craft-authenticated-email":
            msg = (
                f"Use `craft_email` to compose a clean RFC 5322 email from {a.get('from', '<sender>')} "
                f"to {a.get('to', '<recipient>')} with subject '{a.get('subject', '')}' covering: {a.get('topic', '')}. "
                "Then run `lint_email` to verify RFC 5322 compliance before presenting the wire output."
            )
        elif name == "audit-domain-dns":
            dom = a.get("domain", "example.org")
            msg = (
                f"Use `dns_studio` to design hardened SPF (`spf_adjust`/`spf_lint`), DMARCbis RFC 9989 (`dmarc_build`/`dmarc_lint`), "
                f"DKIM rotation (`dkim_rotation_plan`), and companion MTA-STS/TLS-RPT records for `{dom}`, "
                "then export them with `zone_export`."
            )
        elif name == "scrub-and-redirect":
            msg = (
                f"Use `inspect_forensics` on the raw email, then run `plan_stealth_redirect` targeting `{a.get('to', '')}` "
                f"(date override: `{a.get('date', 'now')}`), and confirm zero trace/Resent-* headers remain with `lint_email`."
            )
        elif name == "setup-mfp-bridge":
            ip = a.get("printer_ip", "192.168.1.50")
            msg = (
                f"Read resource `freeredirect://docs/printer-fax-microsoft` and produce a step-by-step setup "
                f"for FreeRedirect's LAN MFP SMTP bridge restricted to `{ip}` with 2-step AUTH PLAIN and DKIM re-signing."
            )
        elif name == "run-durable-email-workflow":
            preset = a.get("preset", "stealth-redirect-and-sign")
            to_addr = a.get("to", "")
            msg = (
                f"Run `run_workflow` with `preset: \"{preset}\"`"
                + (f" and `params: {{ \"to\": \"{to_addr}\", \"pauseForApproval\": true }}`" if to_addr else "")
                + ". Inspect the returned checkpoint and final RFC 5322 bytes before resuming or calling `tb_send_job`."
            )
        else:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": f"Unknown prompt: {name}"}}
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "messages": [{"role": "user", "content": {"type": "text", "text": msg}}]
            },
        }

    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def main():
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError as exc:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
            continue
        resp = handle_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
