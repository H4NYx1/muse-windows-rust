# Muse for Windows (Rust)

Unofficial, lightweight Rust tools for using Muse on Windows — no Electron.
Not affiliated with Meta.

## Versions — which one do you want?

| Version | Download | What it is |
|---|---|---|
| **v0.1.0** | `muse.exe` | **Browser wrapper.** A small native window (tao + wry/WebView2) that opens Muse web, instead of the heavy official desktop app / a full browser tab. It does **not** control your PC. |
| **v0.3.0** (latest) | `muse-agent.exe` | **PC control agent, native tray app.** No terminal: tray icon + window UI (status, relay connection, last action, live log), Start/Stop, Start with Windows, opt-in approval popups before actions, notifications, update check. Lets an AI agent control this PC: open apps, windows/processes, click, type, keys, scroll, screenshot, clipboard, scoped files. Token-authenticated. It is **not** a chat window. |

The two are separate downloads in separate releases:

- Want to *chat with Muse* in a light window → get `muse.exe` from the
  **v0.1.0** release. It is intentionally **not** included in v0.2.0.
- Want *PC control* (replacing the official Muse desktop app's computer
  control, which used ~518 MB RAM / 13 processes) → get `muse-agent.exe`
  from the **v0.3.0** release, then follow Agent setup below.
- Want both → download each exe from its own release; they run independently.

For remote control the agent needs **no Tailscale and no port forwarding** —
it makes an *outbound* HTTPS long-poll to a relay you own (free Cloudflare
Worker in [`relay/`](relay/)).

## Get the exes

Releases → pick the version above → download its exe.
Unsigned, so SmartScreen may warn: *More info → Run anyway*.

## Agent setup (Windows PC)

```powershell
.\muse-agent.exe --setup     # creates config, prints your token once
.\muse-agent.exe             # tray app + window, agent running, no terminal
.\muse-agent.exe --tray      # start hidden in tray (used by autostart)
.\muse-agent.exe --console   # old terminal mode (debugging)
```

Tray/window: left-click tray icon opens the window, right-click for menu
(Open, Start, Stop, Start with Windows, Require approval, Notifications,
Check for updates, Open log, Quit). Closing the window hides it to the
tray; Quit stops the agent. Settings persist in config.json
(`require_approval`, `notifications`, `update_check`). Log:
`%LOCALAPPDATA%\MuseAgent\agent.log`.

Approval mode (off by default): when on, every non-readonly action shows
an Allow/Deny popup on the PC first; denied actions return an error to
the controller. Readonly `ping`/`windows`/`processes` never prompt.

Config: `%LOCALAPPDATA%\MuseAgent\config.json`
(token, port, `lan`, `relay_url`, `relay_token`, file `roots` —
default Desktop/Documents/Downloads). `--rotate-token` mints a new token.

### Remote control via relay (recommended)

The relay is a tiny Cloudflare Worker + Durable Object in [`relay/`](relay/).
**Deploy it on your own Cloudflare account** — never use someone else's
relay URL, and never share your tokens. Whoever holds the controller token
controls your PC. The free Cloudflare plan is enough. The agent only ever
dials out over HTTPS; nothing inbound reaches the PC, no Tailscale, no port
forwarding.

#### Option A — let your AI agent set it up (copy-paste prompt)

Paste this to your agent (Muse, ChatGPT, etc.) and follow its prompts:

```text
Set up the muse-agent relay for me, step by step, and verify it works.

Repo: https://github.com/H4NYx1/muse-windows-rust
- v0.2.1 muse-agent.exe is the PC control agent (already downloaded). Note: v0.2.0 relay mode was broken ("Unknown Scheme: no TLS backend"); v0.2.1 fixes it with rustls.
- relay/worker.js + relay/wrangler.toml is the Cloudflare relay.

Rules:
1. Deploy the relay to MY OWN Cloudflare account only. Ask me to sign in /
   authorize Wrangler myself; never ask me to paste a Cloudflare API token,
   password, or any secret into chat.
2. Generate two different random 256-bit tokens: AGENT_TOKEN (PC agent only)
   and CONTROLLER_TOKEN (controller only). Store them only as Cloudflare
   Worker secrets (wrangler secret put) and, for AGENT_TOKEN, in
   %LOCALAPPDATA%\MuseAgent\config.json as relay_token. Never print tokens
   in chat, commit them, or write them to any other file. If you must hand
   me CONTROLLER_TOKEN, tell me to save it in my password manager and
   delete it from chat/history.
3. Deploy: cd relay && npx wrangler deploy, then
   npx wrangler secret put AGENT_TOKEN and
   npx wrangler secret put CONTROLLER_TOKEN.
   My relay URL will be https://muse-relay.<my-subdomain>.workers.dev —
   confirm GET /health returns {"ok":true} and unauthenticated /poll is 401.
4. Configure the PC: set relay_url to my relay URL and relay_token to
   AGENT_TOKEN in %LOCALAPPDATA%\MuseAgent\config.json (or run
   .\muse-agent.exe --relay https://muse-relay.<my-subdomain>.workers.dev
   after setting relay_token), then start muse-agent.exe and confirm it
   says it is long-polling the relay.
5. Test from the controller side with tools/agentctl.py: ping first, then
   windows. Report the results without showing any token.
6. If anything fails, stop and tell me the exact error and the one step
   you need from me. Do not use Tailscale or open any inbound port.
```

#### Option B — manual setup

You need: a free [Cloudflare account](https://dash.cloudflare.com/sign-up),
Node.js (for `npx wrangler`), and this repo cloned.

1. **Sign in to Cloudflare** (opens your browser; do not paste tokens
   anywhere):
   ```bash
   npx wrangler login
   ```
2. **Generate two different tokens** and save both in your password
   manager. Never commit them, paste them in chat, or reuse one for both
   roles:
   ```bash
   # run twice, save each output separately
   openssl rand -hex 32   # -> AGENT_TOKEN
   openssl rand -hex 32   # -> CONTROLLER_TOKEN
   ```
   On Windows PowerShell without openssl:
   ```powershell
   -join ((1..32) | ForEach-Object { '{0:x2}' -f (Get-Random -Maximum 256) })
   ```
3. **Deploy the relay to your account:**
   ```bash
   cd relay
   npx wrangler deploy
   ```
   Wrangler prints your relay URL:
   `https://muse-relay.<your-subdomain>.workers.dev`
   (first deploy may take a minute to go live; a 404 / error 1042 that
   clears on retry is normal propagation).
4. **Set the two Worker secrets** (Wrangler prompts you to paste each
   value into your own terminal — that is the only place they go):
   ```bash
   npx wrangler secret put AGENT_TOKEN
   npx wrangler secret put CONTROLLER_TOKEN
   ```
5. **Verify the relay:**
   ```bash
   curl https://muse-relay.<your-subdomain>.workers.dev/health
   # -> {"ok":true}
   curl -i https://muse-relay.<your-subdomain>.workers.dev/poll
   # -> 401 unauthorized (good: no token, no access)
   ```
6. **Configure the PC agent.** In
   `%LOCALAPPDATA%\MuseAgent\config.json` set:
   ```json
   "relay_url": "https://muse-relay.<your-subdomain>.workers.dev",
   "relay_token": "<AGENT_TOKEN value>"
   ```
   Keep `lan` false. This config file now holds a secret — do not share
   or commit it. Then start the agent:
   ```powershell
   .\muse-agent.exe --relay https://muse-relay.<your-subdomain>.workers.dev
   # -> relay mode: long-polling https://muse-relay... (outbound HTTPS)
   ```
   (`--relay` also saves `relay_url`, so later runs are just
   `.\muse-agent.exe`.)
7. **Test from the controller** (any machine; token via environment, not
   in a file or command history you share):
   ```bash
   RELAY_URL=https://muse-relay.<your-subdomain>.workers.dev \
   CONTROLLER_TOKEN=<CONTROLLER_TOKEN value> \
     python3 tools/agentctl.py ping
   RELAY_URL=... CONTROLLER_TOKEN=... \
     python3 tools/agentctl.py open_app '{"name":"Spotifast"}'
   RELAY_URL=... CONTROLLER_TOKEN=... \
     python3 tools/agentctl.py screenshot '{}' --save shot.png
   ```
   Note: some Python/urllib builds get Cloudflare error 1010 on
   workers.dev; if `agentctl.py` fails that way, use `curl` with the same
   `Authorization: Bearer` header, or a different Python.

**Rotating tokens:** generate new values, re-run both
`wrangler secret put` commands, update `relay_token` in the PC config,
restart `muse-agent.exe`. Old tokens stop working immediately. Rotate
immediately if a token was ever pasted in chat, committed, or shared.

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

Rust stable (MSVC on Windows) + VS Build Tools C++ workload. (WebView2
runtime is only needed for the v0.1.0 `muse.exe` wrapper.)

```powershell
cargo build --release --bin muse-agent   # v0.3.0 PC control agent (tray app)
.\target\release\muse-agent.exe --setup
# cargo build --release --bin muse       # v0.1.0 browser wrapper (optional)
```

## License

MIT
