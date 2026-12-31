#!/usr/bin/env python3
"""
FreeRedirect 5.0 Headless CLI.
Usage:
  freeredirect status
  freeredirect queue
  freeredirect drain
  freeredirect cancel <job-id>
  freeredirect send <job.json>
  freeredirect export [out.json]
  freeredirect import <profiles.json>
"""
import json
import os
import socket
import sys

RUNTIME_DIR = os.path.expanduser("~/.local/share/freeredirect")
SOCK_PATH = os.path.join(RUNTIME_DIR, "daemon.sock")
TOKEN_PATH = os.path.join(RUNTIME_DIR, "daemon.token")


def rpc(cmd, args=None):
    if not os.path.exists(SOCK_PATH) or not os.path.exists(TOKEN_PATH):
        raise SystemExit(
            "FreeRedirect daemon socket not found. Enable Native CLI Bridge in Thunderbird "
            "(FreeRedirect -> Automation) and run cli/install_native_host.sh."
        )
    token = open(TOKEN_PATH, "r", encoding="utf-8").read().strip()
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(35)
    sock.connect(SOCK_PATH)
    try:
        payload = json.dumps({"token": token, "cmd": cmd, "args": args or {}}) + "\n"
        sock.sendall(payload.encode("utf-8"))
        data = b""
        while b"\n" not in data:
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
        return json.loads(data.decode("utf-8"))
    finally:
        sock.close()


def main():
    if len(sys.argv) < 2:
        print(__doc__.strip())
        raise SystemExit(1)
    cmd = sys.argv[1]
    if cmd in ("status", "queue", "drain"):
        print(json.dumps(rpc(cmd), indent=2))
    elif cmd == "cancel" and len(sys.argv) >= 3:
        print(json.dumps(rpc("cancel", {"id": sys.argv[2]}), indent=2))
    elif cmd == "send" and len(sys.argv) >= 3:
        with open(sys.argv[2], "r", encoding="utf-8") as f:
            job = json.load(f)
        print(json.dumps(rpc("send", {"job": job}), indent=2))
    elif cmd == "export":
        res = rpc("export")
        if len(sys.argv) >= 3:
            with open(sys.argv[2], "w", encoding="utf-8") as f:
                json.dump(res.get("data", res), f, indent=2)
            print(f"Exported to {sys.argv[2]}")
        else:
            print(json.dumps(res, indent=2))
    elif cmd == "import" and len(sys.argv) >= 3:
        with open(sys.argv[2], "r", encoding="utf-8") as f:
            data = json.load(f)
        print(json.dumps(rpc("import", {"data": data}), indent=2))
    else:
        print(__doc__.strip())
        raise SystemExit(1)


if __name__ == "__main__":
    main()
