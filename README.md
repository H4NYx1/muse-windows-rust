# Muse for Windows (Rust)

Two small Rust exes, no Electron:

- **`muse-agent.exe`** — PC control agent. Replaces the official Muse
  desktop app's computer control (which used ~518 MB RAM / 13 processes)
  with a single native exe: open apps, list windows/processes, click,
  type, key combos, scroll, screenshot (PNG), clipboard, and file
  list/read/write scoped to configured folders. Token-authenticated.
  **No Tailscale, no port forwarding** — for remote control it makes an
  *outbound* HTTPS long-poll to a relay you own (free Cloudflare Worker
  in [`relay/`](relay/)).
- **`muse.exe`** — lightweight wrapper window for Muse web (WebView2).

> Unofficial, not affiliated with Meta.

## Get the exes

Releases → latest → download `muse-agent.exe` (and/or `muse.exe`).
Unsigned, so SmartScreen may warn: *More info → Run anyway*.

## Agent setup (Windows PC)

```powershell
.\muse-agent.exe --setup     # creates config, prints your token once
.\muse-agent.exe             # local API on 127.0.0.1:8765
```

Config: `%LOCALAPPDATA%\MuseAgent\config.json`
(token, port, `lan`, `relay_url`, `relay_token`, file `roots` —
default Desktop/Documents/Downloads). `--rotate-token` mints a new token.

### Remote control via relay (recommended)

1. Deploy the relay (free Cloudflare account):
   ```bash
   cd relay && npx wrangler deploy
   npx wrangler secret put AGENT_TOKEN        # agent's relay_token
   npx wrangler secret put CONTROLLER_TOKEN   # different secret, controller only
   ```
2. On the PC: `.\muse-agent.exe --relay https://muse-relay.<you>.workers.dev`
   (set `relay_token` in config to the AGENT_TOKEN value; defaults to the
   local token if unset).
3. From anywhere:
   ```bash
   RELAY_URL=https://muse-relay.<you>.workers.dev CONTROLLER_TOKEN=... \
     python3 tools/agentctl.py windows
   RELAY_URL=... CONTROLLER_TOKEN=... \
     python3 tools/agentctl.py open_app '{"name":"Spotifast"}'
   RELAY_URL=... CONTROLLER_TOKEN=... \
     python3 tools/agentctl.py screenshot '{}' --save shot.png
   ```

The agent only ever dials out over HTTPS. Nothing inbound reaches the PC.

### Direct / LAN mode

`AGENT_URL=http://127.0.0.1:8765 AGENT_TOKEN=... python3 tools/agentctl.py ping`

`--lan` binds 0.0.0.0 for same-network control. That is **plain HTTP** —
trusted LAN only. Prefer relay mode.

## API

`POST /cmd` with `Authorization: Bearer <token>`, body
`{"action": "...", "params": {...}}` → `{"ok": true, "result": {...}}`.
`GET /health` is unauthenticated and reveals only version.

| action | params | result |
|---|---|---|
| `ping` | – | version, os |
| `windows` | – | hwnd, title, class, pid, rect, foreground |
| `processes` | – | pid, name |
| `open_app` / `open_url` | `name` / `url` | opened |
| `focus` | `hwnd` or `title_contains` | focused window |
| `move` / `click` | `x`, `y` (+`button`, `double`) | ok |
| `type` | `text` | ok (Unicode SendInput) |
| `key` | `keys: ["ctrl","s"]` | ok |
| `scroll` | `dy` (wheel notches) | ok |
| `screenshot` | optional `title_contains` crop | `png_base64` |
| `clipboard_get` / `clipboard_set` | `text` | text / ok |
| `files_list` / `files_read` / `files_write` | `path` (+`content_base64`) | scoped to roots, ≤5 MB, no delete |

## Security model

- 256-bit random token, constant-time compare, 20 auth failures/min cap.
- Relay uses **two** tokens (agent vs controller); leaking one doesn't
  grant the other role. Relay traffic is HTTPS; the relay sees command
  contents (incl. screenshots) — it's your own Worker, but know it.
- File actions are confined to `roots`; traversal rejected; no delete.
- Whoever holds a token effectively controls the PC. Treat tokens like
  passwords; rotate with `--rotate-token` / `wrangler secret put`.
- Runs as the logged-in user: cannot click UAC prompts or admin windows,
  and `SetForegroundWindow` can be refused by Windows focus rules.

## Build it yourself

Rust stable (MSVC on Windows) + VS Build Tools C++ workload; WebView2
runtime for `muse.exe` only.

```powershell
cargo build --release
.\target\release\muse-agent.exe --setup
```

## License

MIT
