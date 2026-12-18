# Muse for Windows (Rust wrapper)

Lightweight **unofficial** desktop wrapper for [Muse web](https://muse.ai),
built in Rust. No Electron, no bundled Chromium — it uses the system
**WebView2** runtime (Microsoft Edge) through [`wry`](https://crates.io/crates/wry)
and a native window through [`tao`](https://crates.io/crates/tao).
The release `.exe` is a few MB and RAM use is basically one Edge tab.

> Not affiliated with Meta. This is just a window around the Muse website;
> sign-in happens on muse.ai itself, inside the app's WebView2 profile.

## Features

- Persistent sign-in: profile stored in `%LOCALAPPDATA%\MuseRust\WebView2`
- Auth/Meta popups stay in-app (shared cookies, login works)
- External links open in your default browser
- `mailto:` / app links hand off to Windows
- No console window, resizable native window (1280×860, min 800×600)

## Get the .exe (no local build)

Every push builds on GitHub Actions (Windows):

1. Open the repo's **Actions** tab → latest **Build Windows exe** run
2. Download the `muse-windows-x64` artifact → unzip → run `muse.exe`

The exe is **unsigned**, so SmartScreen may warn on first run:
*More info → Run anyway*. That's expected for a personal build.

## Build it yourself (Windows)

Requirements:

- [Rust](https://rustup.rs) (stable, MSVC toolchain — the default on Windows)
- Visual Studio Build Tools with the **Desktop development with C++** workload
  (rustup's installer prompts for this)
- Microsoft Edge **WebView2 Runtime** (preinstalled on Windows 11 and
  current Windows 10; otherwise get the Evergreen installer from Microsoft)

```powershell
git clone https://github.com/H4NYx1/muse-windows-rust.git
cd muse-windows-rust
cargo build --release
.\target\release\muse.exe
```

Optional: pin to taskbar / Start by right-clicking `muse.exe` →
*Pin to taskbar*, or create a shortcut.

## Config

- `MUSE_URL` env var overrides the start URL (default `https://muse.ai`).
- To reset sign-in/profile, close the app and delete
  `%LOCALAPPDATA%\MuseRust`.

## Notes / limits

- Single window, no tray icon, no auto-update, no notifications —
  it's a wrapper, not the official app. For the official Windows app use
  the Microsoft Store / ai.meta.com/muse/download.
- Downloads, uploads, clipboard and mic/camera prompts are handled by
  WebView2 like in Edge.

## License

MIT
