# FreeRedirect 5.0 Headless Native-Host Loopback Daemon CLI

Allows cron, systemd, or shell scripts to drive FreeRedirect headlessly while Thunderbird is running:

1. Run `./install_native_host.sh` (installs the user-space `NativeMessagingHosts/freeredirect_host.json` manifest).
2. Symlink `freeredirect_cli.py` into `~/.local/bin/freeredirect`.
3. In Thunderbird → FreeRedirect → **Automation & Audit** tab, grant optional `nativeMessaging` permission and enable **Native CLI Daemon Bridge**.
4. Use:
   ```bash
   freeredirect status
   freeredirect queue
   freeredirect drain
   freeredirect cancel <job-id>
   freeredirect send job.json
   freeredirect export profiles.json
   freeredirect import profiles.json
   ```

The daemon binds a `0600` Unix domain socket (`~/.local/share/freeredirect/daemon.sock`) authenticated with a random 256-bit bearer token (`0600`).
