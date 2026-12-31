# FreeRedirect 5.0 Headless CLI & MCP Server

FreeRedirect ships a zero-dependency **Model Context Protocol (MCP) server**, a **Node.js pure-ESM agent bridge**, and a **Thunderbird NativeMessaging loopback daemon** so both humans and AI agents (Claude Code, Cursor, Antigravity, Codex, Ollama/local LLMs, cron, systemd) can drive every feature headlessly.

---

## 1. Zero-Dependency MCP Server (Works With or Without Thunderbird Running)

Exposes **18 tools** (11 pure headless `lib/agent.js` tools + 7 live Thunderbird daemon tools), **6 documentation/schema resources**, and **4 prompt templates** over standard `stdio` JSON-RPC 2.0:

```json
{
  "mcpServers": {
    "freeredirect": {
      "command": "python3",
      "args": ["/ABSOLUTE/PATH/TO/FreeRedirect/cli/freeredirect_mcp.py"]
    }
  }
}
```

- **Headless tools (no Thunderbird needed):** `craft_email`, `edit_headers`, `scrub_email`, `lint_email`, `inspect_forensics`, `keygen_dkim`, `sign_dkim`, `dns_studio`, `format_print_fax`, `dry_run_merge`, `plan_stealth_redirect`.
- **Live Thunderbird tools (when daemon is connected):** `tb_status`, `tb_queue_list`, `tb_queue_drain`, `tb_queue_cancel`, `tb_send_job` (defaults to `dry_run: true`), `tb_export_config`, `tb_import_config` (defaults to `dry_run: true`).

---

## 2. Headless CLI & BYO-LLM Agent Runner

```bash
# Export JSON Schema tool definitions for OpenAI/Ollama, Anthropic, or MCP
python3 cli/freeredirect_cli.py tools --format openai
python3 cli/freeredirect_cli.py tools --format mcp

# Invoke any tool directly
python3 cli/freeredirect_cli.py call dns_studio --args '{"op":"dmarc_build","params":{"p":"reject","np":"reject","adkim":"s","aspf":"s"}}'

# Run the multi-step ReAct loop against a local Ollama or remote OpenAI-compatible LLM
python3 cli/freeredirect_cli.py agent \
  --endpoint http://127.0.0.1:11434/v1/chat/completions \
  --model qwen2.5:14b \
  --goal "Scrub all tracking headers, set Date to tomorrow, and lint the result" \
  --input draft.eml --output clean.eml
```

---

## 3. Live Thunderbird Native-Host Loopback Daemon

1. Run `./install_native_host.sh` (installs user-space `NativeMessagingHosts/freeredirect_host.json`).
2. Optionally symlink `freeredirect_cli.py` into `~/.local/bin/freeredirect`.
3. In Thunderbird → FreeRedirect → **Automation & Audit** tab → click **Connect CLI Daemon** (grants optional `nativeMessaging` permission).
4. Drive Thunderbird live:
   ```bash
   freeredirect status
   freeredirect queue
   freeredirect drain
   freeredirect cancel <job-id>
   freeredirect send job.json
   freeredirect export profiles.json
   freeredirect import profiles.json
   ```

The daemon binds a `0600` Unix domain socket (`~/.local/share/freeredirect/daemon.sock`, up to 32 MB payloads) authenticated with a random 256-bit bearer token (`0600`).
