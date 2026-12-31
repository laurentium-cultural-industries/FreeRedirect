#!/usr/bin/env python3
"""
FreeRedirect 5.0 Native-Host Loopback Daemon.
Spawned by Thunderbird via WebExtension nativeMessaging (`freeredirect_host`).
Creates a 0600 Unix domain socket + 0600 bearer token so `freeredirect_cli.py`
can drive Thunderbird headlessly from cron, systemd, or shell scripts.
"""
import json
import os
import secrets
import socket
import struct
import sys
import threading

RUNTIME_DIR = os.path.expanduser(os.environ.get("FREEREDIRECT_RUNTIME_DIR", "~/.local/share/freeredirect"))
SOCK_PATH = os.path.join(RUNTIME_DIR, "daemon.sock")
TOKEN_PATH = os.path.join(RUNTIME_DIR, "daemon.token")

_native_lock = threading.Lock()
_pending = {}
_pending_lock = threading.Lock()


def send_native(msg):
    raw = json.dumps(msg).encode("utf-8")
    with _native_lock:
        sys.stdout.buffer.write(struct.pack("<I", len(raw)))
        sys.stdout.buffer.write(raw)
        sys.stdout.buffer.flush()


def read_native():
    hdr = sys.stdin.buffer.read(4)
    if len(hdr) < 4:
        return None
    length = struct.unpack("<I", hdr)[0]
    body = sys.stdin.buffer.read(length)
    if len(body) < length:
        return None
    return json.loads(body.decode("utf-8"))


def encode_native_frame(msg):
    raw = json.dumps(msg).encode("utf-8")
    return struct.pack("<I", len(raw)) + raw


def handle_client(conn, token):
    try:
        data = b""
        while b"\n" not in data and len(data) < 32 * 1024 * 1024:
            chunk = conn.recv(65536)
            if not chunk:
                break
            data += chunk
        if not data:
            return
        req = json.loads(data.split(b"\n", 1)[0].decode("utf-8"))
        if not secrets.compare_digest(str(req.get("token", "")), token):
            conn.sendall((json.dumps({"ok": False, "error": "Unauthorized"}) + "\n").encode("utf-8"))
            return
        req_id = secrets.token_hex(8)
        ev = threading.Event()
        holder = {}
        with _pending_lock:
            _pending[req_id] = (ev, holder)
        send_native({"id": req_id, "cmd": req.get("cmd"), "args": req.get("args", {})})
        if ev.wait(timeout=30):
            resp = holder.get("response", {"ok": False, "error": "Empty response"})
        else:
            resp = {"ok": False, "error": "Thunderbird bridge timed out"}
        with _pending_lock:
            _pending.pop(req_id, None)
        conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
    except Exception as exc:
        try:
            conn.sendall((json.dumps({"ok": False, "error": str(exc)}) + "\n").encode("utf-8"))
        except Exception:
            pass
    finally:
        conn.close()


def native_reader_loop():
    while True:
        msg = read_native()
        if msg is None:
            os._exit(0)
        req_id = msg.get("id")
        if req_id:
            with _pending_lock:
                entry = _pending.get(req_id)
            if entry:
                ev, holder = entry
                holder["response"] = msg.get("response", msg)
                ev.set()


def main():
    os.makedirs(RUNTIME_DIR, mode=0o700, exist_ok=True)
    token = secrets.token_hex(32)
    with open(TOKEN_PATH, "w", encoding="utf-8") as f:
        f.write(token)
    os.chmod(TOKEN_PATH, 0o600)

    if os.path.exists(SOCK_PATH):
        os.unlink(SOCK_PATH)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(SOCK_PATH)
    os.chmod(SOCK_PATH, 0o600)
    srv.listen(8)

    t = threading.Thread(target=native_reader_loop, daemon=True)
    t.start()

    try:
        while True:
            conn, _ = srv.accept()
            threading.Thread(target=handle_client, args=(conn, token), daemon=True).start()
    finally:
        srv.close()
        if os.path.exists(SOCK_PATH):
            os.unlink(SOCK_PATH)


if __name__ == "__main__":
    main()
