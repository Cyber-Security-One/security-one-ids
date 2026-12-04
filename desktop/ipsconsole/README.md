# Security One IPS console (Windows + macOS)

A local web console for the host IPS: what is blocked, why, which process was
behind the flow (EDR attribution), what the IPS *would* have blocked while it is
in observe mode, plus manual block / unblock and an allowlist.

```
Windows   tray icon (notification area) → 開啟 IPS 主控台 → browser
macOS     menu bar app → Open IPS console → browser
```

The page is served on `127.0.0.1` only. The console runs as the signed-in user
and reads the agent's world-readable state; every change (block, unblock,
allowlist) goes through the OS's own administrator prompt — UAC on Windows, the
password dialog on macOS — and runs `php artisan ids:ips …` elevated. The
console never runs privileged and never stores a credential.

## Build

Any machine with Go ≥ 1.24 (no C toolchain, no Mac needed):

```bash
desktop/ipsconsole/build.sh
# → dist/SecurityOneIPS-windows-amd64.exe, -windows-arm64.exe, -darwin-arm64, -darwin-amd64
```

`dist/` is not committed. The Windows installer picks up
`dist/SecurityOneIPS-windows-amd64.exe` if present and adds it to every user's
Startup folder; the macOS menu bar app launches `dist/SecurityOneIPS-darwin-<arch>`.

## Modes

The IPS ships in **observe** mode: Suricata alerts, the Hub's `blocked_ips`
and Hub-issued EDR `block_ip` commands are all decided and recorded as
"會封鎖" (would block), and nothing reaches the firewall. Only a manual block
from this console takes effect. Set `addons.ips_stage = enforce` at the Hub
(with `ips_enabled` and `suricata_mode = ips`) to enforce.
