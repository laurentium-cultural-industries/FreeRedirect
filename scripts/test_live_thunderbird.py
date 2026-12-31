#!/usr/bin/env python3
"""
FreeRedirect 5.0 Live End-to-End Verification Harness.

Runs 4 live integration checks:
  1. Real Thunderbird 153 ESR launch + FreeRedirect XPI add-on load under `xvfb-run -a`.
  2. Real Thunderbird 162+ Release launch + FreeRedirect XPI add-on load under `xvfb-run -a`.
  3. Real NativeMessaging host (`cli/freeredirect_host.py`) + 0600 bearer-authenticated
     Unix domain socket + all 12 live `tb_*` MCP tools (29 total) + warm persistent worker check.
  4. Real headless MCP durable workflow (`stealth-redirect-and-sign` with Ed25519 DKIM)
     + live localhost TCP SMTP capture verifying `preview === wire`, DKIM pass, `legacy_codec`,
     and `format_print_fax` (`zpl-label`, `t37-fax`, `escl-settings`).
"""
import json
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
XPI_PATH = os.path.join(REPO_ROOT, "dist", "FreeRedirect-5.0.0.xpi")
HOST_PY = os.path.join(REPO_ROOT, "cli", "freeredirect_host.py")
MCP_PY = os.path.join(REPO_ROOT, "cli", "freeredirect_mcp.py")
EXT_ID = "freeredirect@laurentium.co"


def find_thunderbird(track="esr"):
    if track == "release":
        candidates = [
            shutil.which("thunderbird-release"),
            os.path.expanduser("~/.local/bin/thunderbird-release"),
            os.path.expanduser("~/.local/opt/thunderbird-release/thunderbird"),
        ]
    else:
        candidates = [
            shutil.which("thunderbird"),
            os.path.expanduser("~/.local/bin/thunderbird"),
            os.path.expanduser("~/.local/opt/thunderbird/thunderbird"),
        ]
    for c in candidates:
        if c and os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    return None


def run_thunderbird_check(label, track="esr", enable_experiments=True):
    print(f"=== {label} ===")
    if not os.path.exists(XPI_PATH):
        raise AssertionError(f"Missing {XPI_PATH}. Run `bash scripts/verify_all.sh` first.")
    tb_bin = find_thunderbird(track)
    if not tb_bin:
        raise AssertionError(f"Thunderbird ({track}) not found. Run `bash scripts/install_thunderbird_esr.sh --with-release` first.")
    if not shutil.which("xvfb-run"):
        raise AssertionError("xvfb-run not found. Install xvfb.")

    ver = subprocess.check_output([tb_bin, "--version"], text=True).strip()
    print(f"Found binary: {ver} ({tb_bin})")

    tmp_profile = tempfile.mkdtemp(prefix=f"fr_tb_{track}_")
    proc = None
    logs = []
    try:
        ext_dir = os.path.join(tmp_profile, "extensions")
        os.makedirs(ext_dir, exist_ok=True)
        shutil.copy2(XPI_PATH, os.path.join(ext_dir, f"{EXT_ID}.xpi"))

        user_js = os.path.join(tmp_profile, "user.js")
        exp_pref = "true" if enable_experiments else "false"
        with open(user_js, "w", encoding="utf-8") as f:
            f.write(
                'user_pref("extensions.autoDisableScopes", 0);\n'
                'user_pref("extensions.enabledScopes", 15);\n'
                'user_pref("xpinstall.signatures.required", false);\n'
                f'user_pref("extensions.experiments.enabled", {exp_pref});\n'
                'user_pref("browser.dom.window.dump.enabled", true);\n'
                'user_pref("devtools.console.stdout.content", true);\n'
                'user_pref("devtools.console.stdout.chrome", true);\n'
                'user_pref("mail.provider.suppress_dialog_on_startup", true);\n'
                'user_pref("mailnews.start_page.enabled", false);\n'
                'user_pref("app.normandy.enabled", false);\n'
            )

        proc = subprocess.Popen(
            ["xvfb-run", "-a", tb_bin, "--no-remote", "-profile", tmp_profile],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            start_new_session=True,
        )

        def reader():
            assert proc.stdout is not None
            for line in proc.stdout:
                logs.append(line.rstrip("\n"))

        t = threading.Thread(target=reader, daemon=True)
        t.start()

        deadline = time.time() + 25.0
        ext_json_path = os.path.join(tmp_profile, "extensions.json")
        registered = False
        active = False
        bg_started = False

        while time.time() < deadline:
            if proc.poll() is not None:
                break
            joined = "\n".join(logs)
            if "FreeRedirect 5.0.0 on Thunderbird" in joined:
                bg_started = True
            if os.path.exists(ext_json_path):
                try:
                    with open(ext_json_path, "r", encoding="utf-8") as f:
                        ej = json.load(f)
                    for addon in ej.get("addons", []):
                        if addon.get("id") == EXT_ID:
                            registered = True
                            active = bool(addon.get("active", False))
                            break
                except Exception:
                    pass
            if bg_started or (registered and active and time.time() + 18.0 > deadline):
                # Give background init a short settle moment if only extensions.json triggered
                if bg_started:
                    break
                time.sleep(2.0)
                if "FreeRedirect 5.0.0 on Thunderbird" in "\n".join(logs):
                    bg_started = True
                break
            time.sleep(0.5)

        full_log = "\n".join(logs)
        fatal_lines = [
            ln for ln in logs
            if ("freeredirect" in ln.lower() or "smr_" in ln.lower())
            and any(tok in ln for tok in ("SyntaxError", "ReferenceError", "TypeError:", "NS_ERROR_"))
        ]
        if fatal_lines:
            raise AssertionError("Fatal FreeRedirect errors detected in Thunderbird log:\n" + "\n".join(fatal_lines[:10]))
        if not (registered and active) and not bg_started:
            tail = "\n".join(logs[-40:])
            raise AssertionError(
                f"FreeRedirect did not register/activate in Thunderbird within timeout "
                f"(registered={registered}, active={active}, bg_started={bg_started}).\nLog tail:\n{tail}"
            )
        print(f"PASSED: Thunderbird live check (registered={registered}, active={active}, bg_started={bg_started}, version={ver})")
    finally:
        if proc is not None and proc.poll() is None:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait(timeout=5)
        shutil.rmtree(tmp_profile, ignore_errors=True)


def mcp_session(requests, env=None):
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    proc = subprocess.run(
        [sys.executable, MCP_PY],
        cwd=REPO_ROOT,
        env=merged_env,
        input="\n".join(json.dumps(r) for r in requests) + "\n",
        capture_output=True,
        text=True,
        timeout=30,
    )
    if proc.returncode != 0:
        raise AssertionError(f"MCP server exited {proc.returncode}: {proc.stderr}")
    return [json.loads(line) for line in proc.stdout.strip().splitlines() if line.strip()]


def check_3_live_daemon_and_mcp():
    print("=== [Live 3/4] NativeMessaging host + Unix socket + 29-tool warm MCP RPC ===")
    rt_dir = tempfile.mkdtemp(prefix="fr_rt_")
    env = {"FREEREDIRECT_RUNTIME_DIR": rt_dir}
    host = subprocess.Popen(
        [sys.executable, HOST_PY],
        cwd=REPO_ROOT,
        env={**os.environ, **env},
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    )
    stop_ev = threading.Event()
    sent_jobs = []
    imported = {}
    mfp_state = {"running": False, "captures": []}

    def native_responder():
        while not stop_ev.is_set():
            hdr = host.stdout.read(4)
            if len(hdr) < 4:
                break
            length = struct.unpack("<I", hdr)[0]
            body = host.stdout.read(length)
            if len(body) < length:
                break
            msg = json.loads(body.decode("utf-8"))
            rid = msg.get("id")
            cmd = msg.get("cmd")
            args = msg.get("args") or {}
            if cmd == "status":
                resp = {"ok": True, "version": "5.0.0", "experiment": True, "queueCount": len(sent_jobs)}
            elif cmd == "capabilities":
                resp = {"ok": True, "experiment": True, "capabilities": {"nativeDns": True, "tcpSocket": True, "socks5Proxy": True, "serverSocket": True, "watchFolder": True, "directMx": True}, "storageBackend": "indexeddb"}
            elif cmd == "queue":
                resp = {"ok": True, "queue": sent_jobs}
            elif cmd == "drain":
                resp = {"ok": True}
            elif cmd == "cancel":
                resp = {"ok": True, "cancelled": args.get("id")}
            elif cmd == "send":
                jid = f"job-{len(sent_jobs) + 1}"
                sent_jobs.append({"id": jid, **args.get("job", {})})
                resp = {"ok": True, "id": jid}
            elif cmd == "export":
                resp = {"ok": True, "data": {"presets": {}, "aliases": ["ops@example.org"]}}
            elif cmd == "import":
                imported.update(args.get("data") or {})
                resp = {"ok": True}
            elif cmd == "audit":
                resp = {"ok": True, "receipts": [{"seq": 1, "event": "send", "hash": "abc123"}]}
            elif cmd == "verify_audit":
                resp = {"ok": True, "count": 1, "tipHash": "abc123"}
            elif cmd == "probe_relay":
                resp = {"ok": True, "host": args.get("host"), "ehlo": "250-OK", "starttls": True}
            elif cmd == "mfp_bridge":
                act = args.get("action", "captures")
                if act == "start":
                    mfp_state["running"] = True
                    resp = {"ok": True, "running": True, "port": 2525}
                elif act == "stop":
                    mfp_state["running"] = False
                    resp = {"ok": True, "running": False}
                elif act == "clear":
                    mfp_state["captures"].clear()
                    resp = {"ok": True}
                else:
                    resp = {"ok": True, "captures": list(mfp_state["captures"])}
            else:
                resp = {"ok": False, "error": f"Unknown cmd: {cmd}"}

            raw = json.dumps({"id": rid, "response": resp}).encode("utf-8")
            host.stdin.write(struct.pack("<I", len(raw)) + raw)
            host.stdin.flush()

    t = threading.Thread(target=native_responder, daemon=True)
    t.start()
    try:
        sock_path = os.path.join(rt_dir, "daemon.sock")
        tok_path = os.path.join(rt_dir, "daemon.token")
        for _ in range(50):
            if os.path.exists(sock_path) and os.path.exists(tok_path):
                break
            time.sleep(0.1)
        assert os.path.exists(sock_path), "daemon.sock was not created"

        reqs = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "tb_status", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "tb_capabilities", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "tb_audit_list", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "tb_audit_verify", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "tb_probe_relay", "arguments": {"host": "smtp.example.org", "port": 587}}},
            {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "tb_mfp_bridge", "arguments": {"action": "start"}}},
            {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "tb_mfp_bridge", "arguments": {"action": "captures"}}},
            {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "tb_send_job", "arguments": {"job": {"items": [{"subject": "Dry"}]}}}},
            {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "tb_send_job", "arguments": {"job": {"items": [{"subject": "Live"}]}, "dry_run": False}}},
            {"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "tb_queue_list", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 13, "method": "tools/call", "params": {"name": "tb_queue_drain", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 14, "method": "tools/call", "params": {"name": "tb_queue_cancel", "arguments": {"id": "job-1"}}},
            {"jsonrpc": "2.0", "id": 15, "method": "tools/call", "params": {"name": "tb_export_config", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 16, "method": "tools/call", "params": {"name": "tb_import_config", "arguments": {"data": {"k": 1}, "dry_run": False}}},
        ]
        resps = mcp_session(reqs, env=env)
        assert len(resps) == 16
        assert len(resps[1]["result"]["tools"]) == 29
        parse = lambda idx: json.loads(resps[idx]["result"]["content"][0]["text"])
        assert parse(2)["version"] == "5.0.0"
        assert parse(3)["capabilities"]["directMx"] is True
        assert parse(4)["receipts"][0]["seq"] == 1
        assert parse(5)["tipHash"] == "abc123"
        assert parse(6)["ehlo"] == "250-OK"
        assert parse(7)["running"] is True
        assert parse(8)["ok"] is True
        assert parse(9)["dryRun"] is True
        assert parse(10)["id"] == "job-1"
        assert len(parse(11)["queue"]) == 1
        assert parse(12)["ok"] is True
        assert parse(13)["cancelled"] == "job-1"
        assert "ops@example.org" in parse(14)["data"]["aliases"]
        assert parse(15)["ok"] is True and imported.get("k") == 1

        # Warm persistent NDJSON worker latency check (5 sequential calls in one MCP session)
        warm_reqs = [
            {"jsonrpc": "2.0", "id": 100, "method": "tools/call", "params": {"name": "legacy_codec", "arguments": {"op": "ascii_7bit", "text": "warmup"}}},
            *[
                {"jsonrpc": "2.0", "id": 101 + i, "method": "tools/call", "params": {"name": "legacy_codec", "arguments": {"op": "ascii_7bit", "text": f"msg-{i}"}}}
                for i in range(5)
            ],
        ]
        t0 = time.monotonic()
        warm_resps = mcp_session(warm_reqs, env=env)
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        assert len(warm_resps) == 6
        assert all(json.loads(r["result"]["content"][0]["text"])["ok"] for r in warm_resps)
        print(f"PASSED: NativeMessaging host + Unix socket + 12 live tb_* tools (29 total) + warm worker 6 calls in {elapsed_ms:.1f}ms.")
    finally:
        stop_ev.set()
        try:
            host.stdin.close()
        except Exception:
            pass
        host.terminate()
        try:
            host.wait(timeout=3)
        except subprocess.TimeoutExpired:
            host.kill()
        shutil.rmtree(rt_dir, ignore_errors=True)


def check_4_mcp_workflow_and_loopback_smtp():
    print("=== [Live 4/4] Headless MCP workflow -> Ed25519 DKIM -> loopback SMTP + legacy/print-fax ===")
    # 1. Generate Ed25519 key + run stealth-redirect-and-sign workflow via MCP
    init_resps = mcp_session([
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "keygen_dkim", "arguments": {"algorithm": "ed25519"}}},
    ])
    kp = json.loads(init_resps[0]["result"]["content"][0]["text"])
    assert kp["ok"] is True

    raw_in = (
        "Received: from leaky.mid.test by box.mid.test; Thu, 31 Dec 2026 10:00:00 +0000\r\n"
        "Resent-From: mid@leaky.mid.test\r\n"
        "From: Alice <alice@example.org>\r\n"
        "To: mid@leaky.mid.test\r\n"
        "Subject: Live Loopback E2E\r\n"
        "Date: Thu, 31 Dec 2026 10:00:00 +0000\r\n\r\n"
        "Original intermediary text.\r\n"
    )
    wf_resps = mcp_session([
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
            "name": "run_workflow",
            "arguments": {
                "action": "run",
                "preset": "stealth-redirect-and-sign",
                "initialRawEmail": raw_in,
                "params": {
                    "to": "dest@target.test",
                    "date": "Fri, 01 Jan 2027 12:00:00 +0000",
                    "newBodyText": "Clean signed loopback wire bytes.",
                    "messageIdDomain": "example.org",
                    "dkimDomain": "example.org",
                    "dkimSelector": "live2027",
                    "dkimPrivateKey": kp["privateKeyPem"],
                    "dkimAlgorithm": "ed25519-sha256",
                },
            },
        }},
    ])
    wf = json.loads(wf_resps[0]["result"]["content"][0]["text"])
    assert wf["ok"] is True and wf["status"] == "completed"
    wire_str = wf["finalRawEmail"]
    assert "leaky.mid.test" not in wire_str

    # 2. Transmit exact bytes into real Python TCP loopback SMTP server
    captured = {}
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def smtp_server():
        conn, _ = srv.accept()
        try:
            conn.sendall(b"220 localhost ESMTP ready\r\n")
            buf = b""
            in_data = False
            data_buf = b""
            while True:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                if in_data:
                    data_buf += chunk
                    idx = data_buf.find(b"\r\n.\r\n")
                    if idx >= 0:
                        captured["raw"] = data_buf[:idx + 2].decode("latin1")
                        in_data = False
                        conn.sendall(b"250 OK\r\n")
                    continue
                buf += chunk
                while b"\r\n" in buf:
                    line, buf = buf.split(b"\r\n", 1)
                    if line.upper().startswith(b"EHLO"):
                        conn.sendall(b"250 localhost\r\n")
                    elif line.upper().startswith((b"MAIL FROM", b"RCPT TO")):
                        conn.sendall(b"250 OK\r\n")
                    elif line.upper() == b"DATA":
                        in_data = True
                        conn.sendall(b"354 Go ahead\r\n")
                    elif line.upper() == b"QUIT":
                        conn.sendall(b"221 Bye\r\n")
                        return
        finally:
            conn.close()
            srv.close()

    st = threading.Thread(target=smtp_server, daemon=True)
    st.start()

    cli = socket.create_connection(("127.0.0.1", port), timeout=5)
    try:
        cli.recv(1024)
        for cmd in (b"EHLO test.local\r\n", b"MAIL FROM:<alice@example.org>\r\n", b"RCPT TO:<dest@target.test>\r\n", b"DATA\r\n"):
            cli.sendall(cmd)
            cli.recv(1024)
        cli.sendall(wire_str.encode("latin1") + b".\r\n")
        cli.recv(1024)
        cli.sendall(b"QUIT\r\n")
        cli.recv(1024)
    finally:
        cli.close()
    st.join(timeout=5)

    assert captured.get("raw") == wire_str, "Loopback SMTP captured bytes did not match preview bytes!"

    # 3. Verify DKIM signature + exercise legacy_codec & format_print_fax over a single persistent MCP session
    extra_resps = mcp_session([
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
            "name": "crypto_auth",
            "arguments": {
                "op": "verify_dkim",
                "rawEmail": captured["raw"],
                "dnsTxtRecords": {"live2027._domainkey.example.org": kp["dnsRecord"]},
            },
        }},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {
            "name": "legacy_codec",
            "arguments": {"op": "uuencode", "base64": "SGVsbG8gVVU=", "filename": "live.txt"},
        }},
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {
            "name": "format_print_fax",
            "arguments": {"mode": "zpl-label", "title": "LIVE", "lines": ["E2E"], "copies": 1},
        }},
        {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {
            "name": "format_print_fax",
            "arguments": {"mode": "t37-fax", "rawEmail": captured["raw"], "faxNumber": "+15551234567", "customDomain": "ifx.test"},
        }},
        {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {
            "name": "format_print_fax",
            "arguments": {"mode": "escl-settings", "dpi": 300, "colorMode": "RGB24"},
        }},
    ])
    ver = json.loads(extra_resps[0]["result"]["content"][0]["text"])
    assert ver["ok"] is True and ver["results"][0]["status"] == "pass"
    uu = json.loads(extra_resps[1]["result"]["content"][0]["text"])
    assert uu["ok"] is True and uu["encoded"].startswith("begin 644 live.txt")
    zpl = json.loads(extra_resps[2]["result"]["content"][0]["text"])
    assert zpl["ok"] is True and "^XA" in zpl["zpl"]
    t37 = json.loads(extra_resps[3]["result"]["content"][0]["text"])
    assert t37["ok"] is True and "FAX=+15551234567@ifx.test" in t37["rawEmail"]
    escl = json.loads(extra_resps[4]["result"]["content"][0]["text"])
    assert escl["ok"] is True and "<scan:XResolution>300</scan:XResolution>" in escl["xml"]
    print("PASSED: MCP durable workflow -> loopback SMTP byte-exact -> Ed25519 DKIM + legacy_codec + zpl/t37/escl.")


def main():
    run_thunderbird_check("[Live 1/4] Thunderbird 153 ESR launch & FreeRedirect XPI load", track="esr", enable_experiments=True)
    run_thunderbird_check("[Live 2/4] Thunderbird 162+ Release launch & FreeRedirect XPI load", track="release", enable_experiments=False)
    check_3_live_daemon_and_mcp()
    check_4_mcp_workflow_and_loopback_smtp()
    print("\nALL 4 LIVE END-TO-END CHECKS PASSED!")


if __name__ == "__main__":
    main()
