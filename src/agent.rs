#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

//! muse-agent: lightweight Rust PC-control agent for Windows.
//!
//! Replaces the official Muse desktop app's computer control with a single
//! small exe. No Electron, no Tailscale, no port forwarding:
//!
//! * Local mode: HTTP JSON API on 127.0.0.1 (token auth). `--lan` binds
//!   0.0.0.0 for same-network control (plain HTTP - trusted LAN only).
//! * Relay mode (recommended for remote control): the agent makes an
//!   *outbound* HTTPS long-poll to a relay you control (see relay/worker.js,
//!   a free Cloudflare Worker). The controller posts commands to the relay;
//!   nothing inbound ever reaches the PC.
//!
//! Actions: ping, windows, processes, open_app, open_url, focus, click,
//! move, type, key, scroll, screenshot (PNG), clipboard_get/set,
//! files_list/read/write (scoped to configured roots, no delete).
//!
//! Security: 256-bit bearer token generated on first run, constant-time
//! compare, auth rate limiting, file access confined to roots. Whoever
//! holds the token controls the PC - treat it like a password. The agent
//! runs as the logged-in user; it cannot click UAC/admin windows.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_BODY: usize = 8 * 1024 * 1024;
const MAX_FILE: u64 = 5 * 1024 * 1024;

// ---------------------------------------------------------------- config

#[derive(Serialize, Deserialize, Clone)]
struct Config {
    /// Bearer token for the local API and (by default) the relay.
    token: String,
    #[serde(default = "default_port")]
    port: u16,
    /// Bind 0.0.0.0 instead of 127.0.0.1 (plain HTTP, trusted LAN only).
    #[serde(default)]
    lan: bool,
    /// Outbound relay base URL, e.g. https://muse-relay.<you>.workers.dev
    #[serde(default)]
    relay_url: Option<String>,
    /// Token the relay expects from the agent (defaults to `token`).
    #[serde(default)]
    relay_token: Option<String>,
    /// Directories files_* actions may touch.
    #[serde(default)]
    roots: Vec<String>,
    /// Ask on the PC (Allow/Deny popup) before each non-readonly action.
    #[serde(default)]
    require_approval: bool,
    /// Tray balloon notifications (start/stop/updates/approvals).
    #[serde(default = "default_true")]
    notifications: bool,
    /// Check GitHub releases for a newer version on startup.
    #[serde(default = "default_true")]
    update_check: bool,
}
fn default_true() -> bool {
    true
}

/// Live settings mirrored from config so tray toggles apply instantly.
static APPROVAL_REQUIRED: AtomicBool = AtomicBool::new(false);
static NOTIFICATIONS_ON: AtomicBool = AtomicBool::new(true);
static UPDATE_CHECK_ON: AtomicBool = AtomicBool::new(true);
static LAST_POLL_OK: AtomicU64 = AtomicU64::new(0);
static TRAY_HWND: AtomicUsize = AtomicUsize::new(0);

fn save_setting(key: &str, value: bool) {
    let path = config_dir().join("config.json");
    if let Ok(text) = std::fs::read_to_string(&path) {
        if let Ok(mut v) = serde_json::from_str::<Value>(&text) {
            v[key] = json!(value);
            let _ = std::fs::write(&path, serde_json::to_string_pretty(&v).unwrap());
        }
    }
}
fn last_action() -> &'static Mutex<String> {
    static LAST: std::sync::OnceLock<Mutex<String>> = std::sync::OnceLock::new();
    LAST.get_or_init(|| Mutex::new("none yet".into()))
}

fn default_port() -> u16 {
    8765
}

fn config_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    #[cfg(not(target_os = "windows"))]
    let base = std::env::var_os("HOME")
        .map(|h| PathBuf::from(h).join(".config"))
        .unwrap_or_else(std::env::temp_dir);
    base.join("MuseAgent")
}

fn default_roots() -> Vec<String> {
    let home = std::env::var_os(if cfg!(target_os = "windows") {
        "USERPROFILE"
    } else {
        "HOME"
    })
    .map(PathBuf::from)
    .unwrap_or_else(std::env::temp_dir);
    ["Desktop", "Documents", "Downloads"]
        .iter()
        .map(|d| home.join(d).to_string_lossy().into_owned())
        .collect()
}

fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    fill_random(&mut buf);
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(target_os = "windows")]
fn fill_random(buf: &mut [u8]) {
    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptGenRandom(
            alg: *mut core::ffi::c_void,
            buf: *mut u8,
            len: u32,
            flags: u32,
        ) -> i32;
    }
    // BCRYPT_USE_SYSTEM_PREFERRED_RNG = 2
    let rc = unsafe {
        BCryptGenRandom(
            core::ptr::null_mut(),
            buf.as_mut_ptr(),
            buf.len() as u32,
            2,
        )
    };
    assert!(rc >= 0, "BCryptGenRandom failed: {rc}");
}

#[cfg(not(target_os = "windows"))]
fn fill_random(buf: &mut [u8]) {
    let mut f = std::fs::File::open("/dev/urandom").expect("/dev/urandom");
    f.read_exact(buf).expect("read urandom");
}

fn load_or_create_config() -> (Config, PathBuf, bool) {
    let dir = config_dir();
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("config.json");
    if let Ok(text) = std::fs::read_to_string(&path) {
        if let Ok(mut cfg) = serde_json::from_str::<Config>(&text) {
            if cfg.roots.is_empty() {
                cfg.roots = default_roots();
            }
            return (cfg, path, false);
        }
    }
    let cfg = Config {
        token: random_hex(32),
        port: default_port(),
        lan: false,
        relay_url: None,
        relay_token: None,
        roots: default_roots(),
        require_approval: false,
        notifications: true,
        update_check: true,
    };
    save_config(&cfg, &path);
    (cfg, path, true)
}

fn save_config(cfg: &Config, path: &Path) {
    let text = serde_json::to_string_pretty(cfg).unwrap();
    std::fs::write(path, text).expect("write config");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
}

fn log_line(msg: &str) {
    let dir = config_dir();
    let _ = std::fs::create_dir_all(&dir);
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("agent.log"))
    {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let _ = writeln!(f, "[{secs}] {msg}");
    }
    println!("{msg}");
}

// ---------------------------------------------------------------- helpers

fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0] as u32,
            *chunk.get(1).unwrap_or(&0) as u32,
            *chunk.get(2).unwrap_or(&0) as u32,
        ];
        let n = (b[0] << 16) | (b[1] << 8) | b[2];
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            B64[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

fn b64_decode(s: &str) -> Result<Vec<u8>, String> {
    let mut table = [255u8; 256];
    for (i, c) in B64.iter().enumerate() {
        table[*c as usize] = i as u8;
    }
    let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let mut out = Vec::new();
    for chunk in clean.chunks(4) {
        if chunk.len() < 2 {
            return Err("bad base64".into());
        }
        let mut vals = [0u32; 4];
        let mut pad = 0;
        for (i, c) in chunk.iter().enumerate() {
            if *c == b'=' {
                pad += 1;
            } else {
                let v = table[*c as usize];
                if v == 255 {
                    return Err("bad base64".into());
                }
                vals[i] = v as u32;
            }
        }
        let n = (vals[0] << 18) | (vals[1] << 12) | (vals[2] << 6) | vals[3];
        out.push((n >> 16) as u8);
        if pad < 2 && chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 && chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    Ok(out)
}

/// Resolve `path` and require it to live under one of the configured roots.
/// `must_exist=false` canonicalizes the parent (for writes to new files).
fn scoped_path(cfg: &Config, path: &str, must_exist: bool) -> Result<PathBuf, String> {
    let raw = PathBuf::from(path);
    // Lexically reject parent traversal before touching the filesystem.
    if raw.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("path traversal rejected".into());
    }
    let resolved = if must_exist {
        raw.canonicalize().map_err(|e| format!("path: {e}"))?
    } else {
        let parent = raw.parent().ok_or("path has no parent")?;
        let name = raw.file_name().ok_or("path has no file name")?;
        parent
            .canonicalize()
            .map_err(|e| format!("parent: {e}"))?
            .join(name)
    };
    for root in &cfg.roots {
        if let Ok(root_c) = PathBuf::from(root).canonicalize() {
            if resolved.starts_with(&root_c) {
                return Ok(resolved);
            }
        }
    }
    Err(format!(
        "path outside allowed roots {:?}",
        cfg.roots
    ))
}

fn param_str<'a>(p: &'a Value, key: &str) -> Result<&'a str, String> {
    p.get(key)
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("missing string param {key}"))
}
fn param_i64(p: &Value, key: &str) -> Result<i64, String> {
    p.get(key)
        .and_then(|v| v.as_i64())
        .ok_or_else(|| format!("missing int param {key}"))
}

// ---------------------------------------------------------------- platform

#[derive(Serialize)]
struct WindowInfo {
    hwnd: usize,
    title: String,
    class: String,
    pid: u32,
    x: i32,
    y: i32,
    width: i32,
    height: i32,
    foreground: bool,
}

#[cfg(target_os = "windows")]
mod win {
    use super::WindowInfo;
    use std::ffi::c_void;

    pub type Hwnd = *mut c_void;

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct Rect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }

    #[link(name = "user32")]
    extern "system" {
        fn EnumWindows(cb: extern "system" fn(Hwnd, isize) -> i32, lp: isize) -> i32;
        fn IsWindowVisible(h: Hwnd) -> i32;
        fn GetWindowTextW(h: Hwnd, buf: *mut u16, max: i32) -> i32;
        fn GetClassNameW(h: Hwnd, buf: *mut u16, max: i32) -> i32;
        fn GetWindowRect(h: Hwnd, r: *mut Rect) -> i32;
        fn GetWindowThreadProcessId(h: Hwnd, pid: *mut u32) -> u32;
        fn GetForegroundWindow() -> Hwnd;
        fn SetForegroundWindow(h: Hwnd) -> i32;
        fn ShowWindow(h: Hwnd, cmd: i32) -> i32;
        fn GetSystemMetrics(i: i32) -> i32;
        fn SendInput(n: u32, inputs: *const Input, size: i32) -> u32;
        fn GetDC(h: Hwnd) -> *mut c_void;
        fn ReleaseDC(h: Hwnd, dc: *mut c_void) -> i32;
        fn OpenClipboard(h: Hwnd) -> i32;
        fn CloseClipboard() -> i32;
        fn EmptyClipboard() -> i32;
        fn GetClipboardData(fmt: u32) -> *mut c_void;
        fn SetClipboardData(fmt: u32, mem: *mut c_void) -> *mut c_void;
    }
    #[link(name = "gdi32")]
    extern "system" {
        fn CreateCompatibleDC(dc: *mut c_void) -> *mut c_void;
        fn CreateCompatibleBitmap(dc: *mut c_void, w: i32, h: i32) -> *mut c_void;
        fn SelectObject(dc: *mut c_void, obj: *mut c_void) -> *mut c_void;
        fn BitBlt(
            dst: *mut c_void,
            x: i32,
            y: i32,
            w: i32,
            h: i32,
            src: *mut c_void,
            sx: i32,
            sy: i32,
            rop: u32,
        ) -> i32;
        fn GetDIBits(
            dc: *mut c_void,
            bmp: *mut c_void,
            start: u32,
            lines: u32,
            bits: *mut c_void,
            info: *mut BitmapInfo,
            usage: u32,
        ) -> i32;
        fn DeleteObject(obj: *mut c_void) -> i32;
        fn DeleteDC(dc: *mut c_void) -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> *mut c_void;
        fn Process32FirstW(snap: *mut c_void, e: *mut ProcessEntry) -> i32;
        fn Process32NextW(snap: *mut c_void, e: *mut ProcessEntry) -> i32;
        fn CloseHandle(h: *mut c_void) -> i32;
        fn GlobalAlloc(flags: u32, bytes: usize) -> *mut c_void;
        fn GlobalLock(mem: *mut c_void) -> *mut c_void;
        fn GlobalUnlock(mem: *mut c_void) -> i32;
        fn GlobalFree(mem: *mut c_void) -> *mut c_void;
    }
    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteW(
            h: Hwnd,
            op: *const u16,
            file: *const u16,
            params: *const u16,
            dir: *const u16,
            show: i32,
        ) -> isize;
    }

    #[repr(C)]
    struct ProcessEntry {
        size: u32,
        cnt_usage: u32,
        pid: u32,
        default_heap: usize,
        module_id: u32,
        cnt_threads: u32,
        parent_pid: u32,
        pri_class_base: i32,
        flags: u32,
        exe: [u16; 260],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MouseInput {
        dx: i32,
        dy: i32,
        mouse_data: u32,
        flags: u32,
        time: u32,
        extra: usize,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct KeyInput {
        vk: u16,
        scan: u16,
        flags: u32,
        time: u32,
        extra: usize,
    }
    #[repr(C)]
    union InputUnion {
        mi: MouseInput,
        ki: KeyInput,
        _pad: [u8; 32],
    }
    #[repr(C)]
    struct Input {
        kind: u32,
        u: InputUnion,
    }

    #[repr(C)]
    struct BitmapInfoHeader {
        size: u32,
        width: i32,
        height: i32,
        planes: u16,
        bit_count: u16,
        compression: u32,
        size_image: u32,
        x_ppm: i32,
        y_ppm: i32,
        clr_used: u32,
        clr_important: u32,
    }
    #[repr(C)]
    struct BitmapInfo {
        header: BitmapInfoHeader,
        colors: [u32; 3],
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }
    fn from_wide(buf: &[u16]) -> String {
        let end = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..end])
    }

    extern "system" fn enum_cb(h: Hwnd, lp: isize) -> i32 {
        unsafe {
            if IsWindowVisible(h) == 0 {
                return 1;
            }
            let mut title = [0u16; 512];
            let n = GetWindowTextW(h, title.as_mut_ptr(), 512);
            if n == 0 {
                return 1;
            }
            let mut class = [0u16; 256];
            GetClassNameW(h, class.as_mut_ptr(), 256);
            let mut rect = Rect::default();
            GetWindowRect(h, &mut rect);
            let mut pid = 0u32;
            GetWindowThreadProcessId(h, &mut pid);
            let list = &mut *(lp as *mut Vec<WindowInfo>);
            list.push(WindowInfo {
                hwnd: h as usize,
                title: from_wide(&title),
                class: from_wide(&class),
                pid,
                x: rect.left,
                y: rect.top,
                width: rect.right - rect.left,
                height: rect.bottom - rect.top,
                foreground: GetForegroundWindow() == h,
            });
        }
        1
    }

    pub fn windows() -> Vec<WindowInfo> {
        let mut list: Vec<WindowInfo> = Vec::new();
        unsafe { EnumWindows(enum_cb, &mut list as *mut _ as isize) };
        list
    }

    pub fn processes() -> Vec<(u32, String)> {
        let mut out = Vec::new();
        unsafe {
            let snap = CreateToolhelp32Snapshot(0x2, 0); // TH32CS_SNAPPROCESS
            if snap as isize == -1 {
                return out;
            }
            let mut e = ProcessEntry {
                size: std::mem::size_of::<ProcessEntry>() as u32,
                cnt_usage: 0,
                pid: 0,
                default_heap: 0,
                module_id: 0,
                cnt_threads: 0,
                parent_pid: 0,
                pri_class_base: 0,
                flags: 0,
                exe: [0; 260],
            };
            if Process32FirstW(snap, &mut e) != 0 {
                loop {
                    out.push((e.pid, from_wide(&e.exe)));
                    e.size = std::mem::size_of::<ProcessEntry>() as u32;
                    if Process32NextW(snap, &mut e) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
        }
        out
    }

    pub fn open(target: &str) -> Result<(), String> {
        match shell_open(target) {
            Ok(()) => Ok(()),
            Err(e) => {
                // Fall back to Desktop / Start Menu shortcuts by name,
                // e.g. open_app "Spotifast" finds Spotifast.lnk.
                if let Some(lnk) = find_shortcut(target) {
                    shell_open(&lnk.to_string_lossy())
                } else {
                    Err(e)
                }
            }
        }
    }

    fn find_shortcut(name: &str) -> Option<std::path::PathBuf> {
        let want = format!("{}.lnk", name.trim().to_ascii_lowercase());
        let mut roots = Vec::new();
        for var in ["USERPROFILE", "PUBLIC"] {
            if let Some(h) = std::env::var_os(var) {
                roots.push(std::path::PathBuf::from(h).join("Desktop"));
            }
        }
        if let Some(appdata) = std::env::var_os("APPDATA") {
            roots.push(
                std::path::PathBuf::from(appdata)
                    .join(r"Microsoft\Windows\Start Menu\Programs"),
            );
        }
        if let Some(pd) = std::env::var_os("ProgramData") {
            roots.push(
                std::path::PathBuf::from(pd)
                    .join(r"Microsoft\Windows\Start Menu\Programs"),
            );
        }
        fn walk(dir: &std::path::Path, want: &str, depth: u32) -> Option<std::path::PathBuf> {
            if depth > 4 {
                return None;
            }
            for entry in std::fs::read_dir(dir).ok()?.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    if let Some(found) = walk(&path, want, depth + 1) {
                        return Some(found);
                    }
                } else if entry.file_name().to_string_lossy().to_ascii_lowercase() == want {
                    return Some(path);
                }
            }
            None
        }
        roots.iter().find_map(|r| walk(r, &want, 0))
    }

    fn shell_open(target: &str) -> Result<(), String> {
        let op = wide("open");
        let file = wide(target);
        let rc = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                op.as_ptr(),
                file.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1, // SW_SHOWNORMAL
            )
        };
        if rc > 32 {
            Ok(())
        } else {
            Err(format!("ShellExecute failed ({rc}) for {target}"))
        }
    }

    pub fn focus(hwnd: usize) -> Result<(), String> {
        unsafe {
            ShowWindow(hwnd as Hwnd, 9); // SW_RESTORE
            if SetForegroundWindow(hwnd as Hwnd) == 0 {
                return Err("SetForegroundWindow refused (focus rules)".into());
            }
        }
        Ok(())
    }

    fn send(inputs: &[Input]) -> Result<(), String> {
        let sent = unsafe {
            SendInput(
                inputs.len() as u32,
                inputs.as_ptr(),
                std::mem::size_of::<Input>() as i32,
            )
        };
        if sent as usize == inputs.len() {
            Ok(())
        } else {
            Err(format!("SendInput sent {sent}/{}", inputs.len()))
        }
    }

    fn mouse(flags: u32, dx: i32, dy: i32, data: u32) -> Input {
        Input {
            kind: 0,
            u: InputUnion {
                mi: MouseInput {
                    dx,
                    dy,
                    mouse_data: data,
                    flags,
                    time: 0,
                    extra: 0,
                },
            },
        }
    }

    fn abs_coords(x: i32, y: i32) -> (i32, i32) {
        unsafe {
            let w = GetSystemMetrics(0).max(1); // SM_CXSCREEN
            let h = GetSystemMetrics(1).max(1); // SM_CYSCREEN
            (x * 65535 / w, y * 65535 / h)
        }
    }

    pub fn move_to(x: i32, y: i32) -> Result<(), String> {
        let (ax, ay) = abs_coords(x, y);
        send(&[mouse(0x0001 | 0x8000, ax, ay, 0)]) // MOVE|ABSOLUTE
    }

    pub fn click(x: i32, y: i32, button: &str, double: bool) -> Result<(), String> {
        move_to(x, y)?;
        let (down, up) = match button {
            "right" => (0x0008, 0x0010),
            "middle" => (0x0020, 0x0040),
            _ => (0x0002, 0x0004),
        };
        let mut inputs = vec![mouse(down, 0, 0, 0), mouse(up, 0, 0, 0)];
        if double {
            inputs.push(mouse(down, 0, 0, 0));
            inputs.push(mouse(up, 0, 0, 0));
        }
        send(&inputs)
    }

    pub fn scroll(dy: i32) -> Result<(), String> {
        send(&[mouse(0x0800, 0, 0, (dy * 120) as u32)]) // WHEEL
    }

    fn key_input(vk: u16, scan: u16, flags: u32) -> Input {
        Input {
            kind: 1,
            u: InputUnion {
                ki: KeyInput {
                    vk,
                    scan,
                    flags,
                    time: 0,
                    extra: 0,
                },
            },
        }
    }

    pub fn type_text(text: &str) -> Result<(), String> {
        let mut inputs = Vec::new();
        for unit in text.encode_utf16() {
            inputs.push(key_input(0, unit, 0x0004)); // KEYEVENTF_UNICODE
            inputs.push(key_input(0, unit, 0x0004 | 0x0002)); // + KEYUP
        }
        for chunk in inputs.chunks(256) {
            send(chunk)?;
        }
        Ok(())
    }

    pub fn vk(name: &str) -> Option<u16> {
        Some(match name.to_ascii_lowercase().as_str() {
            "ctrl" | "control" => 0x11,
            "alt" => 0x12,
            "shift" => 0x10,
            "win" | "meta" => 0x5B,
            "enter" | "return" => 0x0D,
            "esc" | "escape" => 0x1B,
            "tab" => 0x09,
            "space" => 0x20,
            "backspace" => 0x08,
            "delete" | "del" => 0x2E,
            "home" => 0x24,
            "end" => 0x23,
            "pageup" => 0x21,
            "pagedown" => 0x22,
            "left" => 0x25,
            "up" => 0x26,
            "right" => 0x27,
            "down" => 0x28,
            s if s.len() == 1 => {
                let c = s.chars().next().unwrap().to_ascii_uppercase();
                if c.is_ascii_alphanumeric() {
                    c as u16
                } else {
                    return None;
                }
            }
            s if s.starts_with('f') => {
                let n: u16 = s[1..].parse().ok()?;
                if (1..=12).contains(&n) {
                    0x70 + n - 1
                } else {
                    return None;
                }
            }
            _ => return None,
        })
    }

    pub fn key_combo(names: &[String]) -> Result<(), String> {
        let mut vks = Vec::new();
        for n in names {
            vks.push(vk(n).ok_or_else(|| format!("unknown key {n}"))?);
        }
        let mut inputs: Vec<Input> = vks.iter().map(|v| key_input(*v, 0, 0)).collect();
        inputs.extend(vks.iter().rev().map(|v| key_input(*v, 0, 0x0002)));
        send(&inputs)
    }

    /// Full-screen screenshot as PNG bytes. Optional crop rect (x,y,w,h).
    pub fn screenshot(crop: Option<(i32, i32, i32, i32)>) -> Result<Vec<u8>, String> {
        unsafe {
            let (sx, sy, w, h) = match crop {
                Some(c) => c,
                None => (0, 0, GetSystemMetrics(0), GetSystemMetrics(1)),
            };
            if w <= 0 || h <= 0 {
                return Err("bad screenshot size".into());
            }
            let screen = GetDC(std::ptr::null_mut());
            let mem = CreateCompatibleDC(screen);
            let bmp = CreateCompatibleBitmap(screen, w, h);
            let old = SelectObject(mem, bmp);
            let ok = BitBlt(mem, 0, 0, w, h, screen, sx, sy, 0x00CC0020); // SRCCOPY
            let mut pixels = vec![0u8; (w * h * 4) as usize];
            let mut info = BitmapInfo {
                header: BitmapInfoHeader {
                    size: std::mem::size_of::<BitmapInfoHeader>() as u32,
                    width: w,
                    height: -h, // top-down
                    planes: 1,
                    bit_count: 32,
                    compression: 0,
                    size_image: 0,
                    x_ppm: 0,
                    y_ppm: 0,
                    clr_used: 0,
                    clr_important: 0,
                },
                colors: [0; 3],
            };
            let lines = GetDIBits(
                mem,
                bmp,
                0,
                h as u32,
                pixels.as_mut_ptr() as *mut c_void,
                &mut info,
                0,
            );
            SelectObject(mem, old);
            DeleteObject(bmp);
            DeleteDC(mem);
            ReleaseDC(std::ptr::null_mut(), screen);
            if ok == 0 || lines == 0 {
                return Err("screenshot capture failed".into());
            }
            // BGRA -> RGBA
            for px in pixels.chunks_exact_mut(4) {
                px.swap(0, 2);
                px[3] = 255;
            }
            let mut png_bytes = Vec::new();
            {
                let mut enc = png::Encoder::new(&mut png_bytes, w as u32, h as u32);
                enc.set_color(png::ColorType::Rgba);
                enc.set_depth(png::BitDepth::Eight);
                let mut writer = enc.write_header().map_err(|e| e.to_string())?;
                writer
                    .write_image_data(&pixels)
                    .map_err(|e| e.to_string())?;
            }
            Ok(png_bytes)
        }
    }

    pub fn clipboard_get() -> Result<String, String> {
        unsafe {
            if OpenClipboard(std::ptr::null_mut()) == 0 {
                return Err("OpenClipboard failed".into());
            }
            let mem = GetClipboardData(13); // CF_UNICODETEXT
            let result = if mem.is_null() {
                Ok(String::new())
            } else {
                let ptr = GlobalLock(mem) as *const u16;
                if ptr.is_null() {
                    Err("GlobalLock failed".into())
                } else {
                    let mut len = 0usize;
                    while *ptr.add(len) != 0 && len < 1_000_000 {
                        len += 1;
                    }
                    let s = String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len));
                    GlobalUnlock(mem);
                    Ok(s)
                }
            };
            CloseClipboard();
            result
        }
    }

    pub fn clipboard_set(text: &str) -> Result<(), String> {
        unsafe {
            let wide = wide(text);
            let bytes = wide.len() * 2;
            let mem = GlobalAlloc(0x0002, bytes); // GMEM_MOVEABLE
            if mem.is_null() {
                return Err("GlobalAlloc failed".into());
            }
            let ptr = GlobalLock(mem) as *mut u16;
            std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
            GlobalUnlock(mem);
            if OpenClipboard(std::ptr::null_mut()) == 0 {
                GlobalFree(mem);
                return Err("OpenClipboard failed".into());
            }
            EmptyClipboard();
            let rc = SetClipboardData(13, mem);
            CloseClipboard();
            if rc.is_null() {
                GlobalFree(mem);
                return Err("SetClipboardData failed".into());
            }
            Ok(())
        }
    }
}

#[cfg(not(target_os = "windows"))]
mod win {
    use super::WindowInfo;
    fn na<T>() -> Result<T, String> {
        Err("not supported on this OS (Windows agent)".into())
    }
    pub fn windows() -> Vec<WindowInfo> {
        Vec::new()
    }
    pub fn processes() -> Vec<(u32, String)> {
        Vec::new()
    }
    pub fn open(_: &str) -> Result<(), String> {
        na()
    }
    pub fn focus(_: usize) -> Result<(), String> {
        na()
    }
    pub fn move_to(_: i32, _: i32) -> Result<(), String> {
        na()
    }
    pub fn click(_: i32, _: i32, _: &str, _: bool) -> Result<(), String> {
        na()
    }
    pub fn scroll(_: i32) -> Result<(), String> {
        na()
    }
    pub fn type_text(_: &str) -> Result<(), String> {
        na()
    }
    pub fn key_combo(_: &[String]) -> Result<(), String> {
        na()
    }
    pub fn screenshot(_: Option<(i32, i32, i32, i32)>) -> Result<Vec<u8>, String> {
        na()
    }
    pub fn clipboard_get() -> Result<String, String> {
        na()
    }
    pub fn clipboard_set(_: &str) -> Result<(), String> {
        na()
    }
}

// ---------------------------------------------------------------- dispatch

fn execute(cfg: &Config, action: &str, p: &Value) -> Result<Value, String> {
    *last_action().lock().unwrap() = action.to_string();
    #[cfg(target_os = "windows")]
    if APPROVAL_REQUIRED.load(Ordering::SeqCst)
        && !matches!(action, "ping" | "windows" | "processes")
        && !tray::approve(action, p)
    {
        log_line(&format!("action {action} denied by user approval"));
        tray::notify("Muse Agent", &format!("Denied: {action}"));
        return Err("denied by user approval on the PC".into());
    }
    match action {
        "ping" => Ok(json!({"version": VERSION, "os": std::env::consts::OS})),
        "windows" => Ok(json!({"windows": serde_json::to_value(win::windows()).unwrap()})),
        "processes" => {
            let procs: Vec<Value> = win::processes()
                .into_iter()
                .map(|(pid, name)| json!({"pid": pid, "name": name}))
                .collect();
            Ok(json!({"processes": procs}))
        }
        "open_app" | "open_url" => {
            let target = param_str(p, "name").or_else(|_| param_str(p, "url"))?;
            win::open(target)?;
            Ok(json!({"opened": target}))
        }
        "focus" => {
            if let Some(hwnd) = p.get("hwnd").and_then(|v| v.as_u64()) {
                win::focus(hwnd as usize)?;
                return Ok(json!({"focused_hwnd": hwnd}));
            }
            let needle = param_str(p, "title_contains")?.to_ascii_lowercase();
            let w = win::windows()
                .into_iter()
                .find(|w| w.title.to_ascii_lowercase().contains(&needle))
                .ok_or_else(|| format!("no window matching {needle}"))?;
            win::focus(w.hwnd)?;
            Ok(json!({"focused": w.title, "hwnd": w.hwnd}))
        }
        "move" => {
            win::move_to(param_i64(p, "x")? as i32, param_i64(p, "y")? as i32)?;
            Ok(json!({"ok": true}))
        }
        "click" => {
            let button = p.get("button").and_then(|v| v.as_str()).unwrap_or("left");
            let double = p.get("double").and_then(|v| v.as_bool()).unwrap_or(false);
            win::click(
                param_i64(p, "x")? as i32,
                param_i64(p, "y")? as i32,
                button,
                double,
            )?;
            Ok(json!({"ok": true}))
        }
        "type" => {
            win::type_text(param_str(p, "text")?)?;
            Ok(json!({"ok": true}))
        }
        "key" => {
            let keys: Vec<String> = p
                .get("keys")
                .and_then(|v| v.as_array())
                .ok_or("missing keys array")?
                .iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect();
            win::key_combo(&keys)?;
            Ok(json!({"ok": true}))
        }
        "scroll" => {
            win::scroll(param_i64(p, "dy")? as i32)?;
            Ok(json!({"ok": true}))
        }
        "screenshot" => {
            let crop = if let Some(title) = p.get("title_contains").and_then(|v| v.as_str()) {
                let needle = title.to_ascii_lowercase();
                let w = win::windows()
                    .into_iter()
                    .find(|w| w.title.to_ascii_lowercase().contains(&needle))
                    .ok_or_else(|| format!("no window matching {needle}"))?;
                Some((w.x, w.y, w.width, w.height))
            } else {
                None
            };
            let png = win::screenshot(crop)?;
            Ok(json!({"png_base64": b64_encode(&png), "bytes": png.len()}))
        }
        "clipboard_get" => Ok(json!({"text": win::clipboard_get()?})),
        "clipboard_set" => {
            win::clipboard_set(param_str(p, "text")?)?;
            Ok(json!({"ok": true}))
        }
        "files_list" => {
            let path = scoped_path(cfg, param_str(p, "path")?, true)?;
            let mut entries = Vec::new();
            for e in std::fs::read_dir(&path).map_err(|e| e.to_string())? {
                let e = e.map_err(|e| e.to_string())?;
                let meta = e.metadata().ok();
                entries.push(json!({
                    "name": e.file_name().to_string_lossy(),
                    "path": e.path().to_string_lossy(),
                    "is_dir": meta.as_ref().map(|m| m.is_dir()).unwrap_or(false),
                    "size": meta.map(|m| m.len()).unwrap_or(0),
                }));
            }
            Ok(json!({"path": path.to_string_lossy(), "entries": entries}))
        }
        "files_read" => {
            let path = scoped_path(cfg, param_str(p, "path")?, true)?;
            let meta = std::fs::metadata(&path).map_err(|e| e.to_string())?;
            if meta.len() > MAX_FILE {
                return Err(format!("file too large ({} > {MAX_FILE})", meta.len()));
            }
            let data = std::fs::read(&path).map_err(|e| e.to_string())?;
            Ok(json!({"content_base64": b64_encode(&data), "bytes": data.len()}))
        }
        "files_write" => {
            let path = scoped_path(cfg, param_str(p, "path")?, false)?;
            let data = b64_decode(param_str(p, "content_base64")?)?;
            if data.len() as u64 > MAX_FILE {
                return Err("content too large".into());
            }
            std::fs::write(&path, &data).map_err(|e| e.to_string())?;
            Ok(json!({"path": path.to_string_lossy(), "bytes": data.len()}))
        }
        other => Err(format!("unknown action {other}")),
    }
}

// ---------------------------------------------------------------- HTTP server

struct AuthGuard {
    failures: Mutex<Vec<Instant>>,
}
impl AuthGuard {
    fn check(&self, provided: Option<&str>, expected: &str) -> Result<(), u16> {
        let mut fails = self.failures.lock().unwrap();
        let now = Instant::now();
        fails.retain(|t| now.duration_since(*t) < Duration::from_secs(60));
        if fails.len() >= 20 {
            return Err(429);
        }
        match provided {
            Some(t) if ct_eq(t, expected) => Ok(()),
            _ => {
                fails.push(now);
                Err(401)
            }
        }
    }
}

fn respond(stream: &mut TcpStream, code: u16, body: &Value) {
    let text = body.to_string();
    let status = match code {
        200 => "OK",
        401 => "Unauthorized",
        404 => "Not Found",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        _ => "Error",
    };
    let _ = write!(
        stream,
        "HTTP/1.1 {code} {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
        text.len()
    );
}

fn handle_conn(mut stream: TcpStream, cfg: Arc<Config>, guard: Arc<AuthGuard>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end = loop {
        match stream.read(&mut chunk) {
            Ok(0) => return,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                if buf.len() > 16384 {
                    return;
                }
            }
            Err(_) => return,
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.lines();
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");
    let mut headers: HashMap<String, String> = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    if method == "GET" && path == "/health" {
        respond(&mut stream, 200, &json!({"ok": true, "version": VERSION}));
        return;
    }
    if method != "POST" || path != "/cmd" {
        respond(&mut stream, 404, &json!({"error": "not found"}));
        return;
    }
    let bearer = headers
        .get("authorization")
        .and_then(|v| v.strip_prefix("Bearer "));
    if let Err(code) = guard.check(bearer, &cfg.token) {
        respond(&mut stream, code, &json!({"error": "unauthorized"}));
        return;
    }
    let len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    if len > MAX_BODY {
        respond(&mut stream, 413, &json!({"error": "body too large"}));
        return;
    }
    let mut body = buf[header_end..].to_vec();
    while body.len() < len {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
    body.truncate(len);
    let req: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            respond(&mut stream, 400, &json!({"error": format!("bad json: {e}")}));
            return;
        }
    };
    let action = req.get("action").and_then(|v| v.as_str()).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or(json!({}));
    match execute(&cfg, action, &params) {
        Ok(result) => respond(&mut stream, 200, &json!({"ok": true, "result": result})),
        Err(e) => respond(&mut stream, 200, &json!({"ok": false, "error": e})),
    }
}

fn serve(cfg: Arc<Config>, running: Arc<AtomicBool>) {
    let host = if cfg.lan { "0.0.0.0" } else { "127.0.0.1" };
    let addr = format!("{host}:{}", cfg.port);
    let listener = match TcpListener::bind(&addr) {
        Ok(l) => l,
        Err(e) => {
            log_line(&format!("bind {addr} failed: {e}"));
            return;
        }
    };
    let _ = listener.set_nonblocking(true);
    log_line(&format!(
        "muse-agent {VERSION} listening on http://{addr} (POST /cmd, Bearer auth)"
    ));
    if cfg.lan {
        log_line("WARNING: LAN mode is plain HTTP. Trusted network only; prefer relay mode.");
    }
    let guard = Arc::new(AuthGuard {
        failures: Mutex::new(Vec::new()),
    });
    while running.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                let (cfg, guard) = (cfg.clone(), guard.clone());
                std::thread::spawn(move || handle_conn(stream, cfg, guard));
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    }
    log_line("local API stopped");
}

// ---------------------------------------------------------------- relay client

fn relay_loop(cfg: Arc<Config>, running: Arc<AtomicBool>) {
    let base = cfg.relay_url.clone().unwrap().trim_end_matches('/').to_string();
    let token = cfg
        .relay_token
        .clone()
        .unwrap_or_else(|| cfg.token.clone());
    let mut builder = ureq::AgentBuilder::new().timeout(Duration::from_secs(40));
    // Honor HTTPS_PROXY/https_proxy if set (corporate / filtered networks).
    if let Ok(proxy) = std::env::var("HTTPS_PROXY").or_else(|_| std::env::var("https_proxy")) {
        if let Ok(p) = ureq::Proxy::new(&proxy) {
            builder = builder.proxy(p);
        }
    }
    let agent = builder.build();
    log_line(&format!("relay mode: long-polling {base} (outbound HTTPS, no inbound ports)"));
    let mut backoff = Duration::from_secs(1);
    while running.load(Ordering::SeqCst) {
        let poll = agent
            .get(&format!("{base}/poll"))
            .set("Authorization", &format!("Bearer {token}"))
            .call();
        match poll {
            Ok(resp) if resp.status() == 200 => {
                backoff = Duration::from_secs(1);
                LAST_POLL_OK.store(
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0),
                    Ordering::SeqCst,
                );
                let cmd: Value = match resp.into_json() {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                let id = cmd.get("id").cloned().unwrap_or(Value::Null);
                let action = cmd.get("action").and_then(|v| v.as_str()).unwrap_or("");
                let params = cmd.get("params").cloned().unwrap_or(json!({}));
                let result = if !running.load(Ordering::SeqCst) {
                    json!({"id": id, "ok": false, "error": "agent stopped"})
                } else {
                    match execute(&cfg, action, &params) {
                    Ok(r) => json!({"id": id, "ok": true, "result": r}),
                        Err(e) => json!({"id": id, "ok": false, "error": e}),
                    }
                };
                let _ = agent
                    .post(&format!("{base}/result"))
                    .set("Authorization", &format!("Bearer {token}"))
                    .send_json(result);
            }
            Ok(_) => {
                // 204: no command queued; poll again.
                backoff = Duration::from_secs(1);
                LAST_POLL_OK.store(
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0),
                    Ordering::SeqCst,
                );
            }
            Err(e) => {
                log_line(&format!("relay poll error: {e}; retry in {backoff:?}"));
                std::thread::sleep(backoff);
                backoff = (backoff * 2).min(Duration::from_secs(30));
            }
        }
    }
    log_line("relay polling stopped");
}

// ---------------------------------------------------------------- agent control

/// Start/stop the local API + relay threads (tray Start/Stop).
struct AgentControl {
    cfg: Arc<Config>,
    running: Arc<AtomicBool>,
}
impl AgentControl {
    fn new(cfg: Arc<Config>) -> Self {
        Self {
            cfg,
            running: Arc::new(AtomicBool::new(false)),
        }
    }
    fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }
    fn start(&self) {
        if self.running.swap(true, Ordering::SeqCst) {
            return;
        }
        log_line("agent starting");
        if self.cfg.relay_url.is_some() {
            let (c, r) = (self.cfg.clone(), self.running.clone());
            std::thread::spawn(move || relay_loop(c, r));
        }
        let (c, r) = (self.cfg.clone(), self.running.clone());
        std::thread::spawn(move || serve(c, r));
    }
    fn stop(&self) {
        if self.running.swap(false, Ordering::SeqCst) {
            log_line("agent stopping (relay poll may take up to ~25s to notice)");
        }
    }
}

// ---------------------------------------------------------------- main

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (mut cfg, path, created) = load_or_create_config();

    #[cfg(target_os = "windows")]
    if args.iter().any(|a| a == "--setup" || a == "--rotate-token" || a == "--console") {
        attach_console();
    }
    if args.iter().any(|a| a == "--rotate-token") {
        cfg.token = random_hex(32);
        save_config(&cfg, &path);
        println!("New token: {}", cfg.token);
        return;
    }
    if args.iter().any(|a| a == "--lan") {
        cfg.lan = true;
    }
    if let Some(i) = args.iter().position(|a| a == "--port") {
        if let Some(p) = args.get(i + 1).and_then(|v| v.parse().ok()) {
            cfg.port = p;
        }
    }
    if let Some(i) = args.iter().position(|a| a == "--relay") {
        if let Some(url) = args.get(i + 1) {
            cfg.relay_url = Some(url.clone());
            save_config(&cfg, &path);
        }
    }
    if args.iter().any(|a| a == "--setup") || created {
        println!("Config: {}", path.display());
        println!("Token (keep secret, controller needs it): {}", cfg.token);
        println!("File roots: {:?}", cfg.roots);
        println!("Relay: {:?}", cfg.relay_url);
        if args.iter().any(|a| a == "--setup") {
            return;
        }
    }

    APPROVAL_REQUIRED.store(cfg.require_approval, Ordering::SeqCst);
    NOTIFICATIONS_ON.store(cfg.notifications, Ordering::SeqCst);
    UPDATE_CHECK_ON.store(cfg.update_check, Ordering::SeqCst);
    let cfg = Arc::new(cfg);
    let control = Arc::new(AgentControl::new(cfg));
    #[cfg(target_os = "windows")]
    {
        if args.iter().any(|a| a == "--console") {
            control.start();
            loop {
                std::thread::sleep(Duration::from_secs(3600));
            }
        }
        // Default on Windows: tray app, no terminal window.
        tray::run(control, !args.iter().any(|a| a == "--tray"));
        return;
    }
    #[cfg(not(target_os = "windows"))]
    {
        control.start();
        loop {
            std::thread::sleep(Duration::from_secs(3600));
        }
    }
}

// ---------------------------------------------------------------- tray + window UI (Windows)

#[cfg(target_os = "windows")]
mod tray {
    use super::{
        config_dir, last_action, log_line, save_setting, AgentControl, APPROVAL_REQUIRED,
        LAST_POLL_OK, NOTIFICATIONS_ON, TRAY_HWND, UPDATE_CHECK_ON, VERSION,
    };
    use std::ffi::c_void;
    use std::sync::atomic::Ordering;
    use std::sync::Arc;

    type Hwnd = *mut c_void;
    const WM_APP: u32 = 0x8000;
    const WM_TRAY: u32 = WM_APP + 1;
    const WM_COMMAND: u32 = 0x0111;
    const WM_DESTROY: u32 = 0x0002;
    const WM_CLOSE: u32 = 0x0010;
    const WM_TIMER: u32 = 0x0113;
    const WM_LBUTTONUP: u32 = 0x0202;
    const WM_RBUTTONUP: u32 = 0x0205;
    const WM_LBUTTONDBLCLK: u32 = 0x0203;
    const ID_STATUS: usize = 1001;
    const ID_START: usize = 1002;
    const ID_STOP: usize = 1003;
    const ID_AUTOSTART: usize = 1004;
    const ID_LOG: usize = 1005;
    const ID_QUIT: usize = 1006;
    const ID_OPEN: usize = 1007;
    const ID_UPDATE: usize = 1008;
    const ID_APPROVAL: usize = 1009;
    const ID_NOTIFY: usize = 1010;
    const ID_CONFIG: usize = 1011;
    // window controls
    const C_STATUS: usize = 2001;
    const C_RELAY: usize = 2002;
    const C_LOG: usize = 2011;

    #[repr(C)]
    #[derive(Default)]
    struct Point {
        x: i32,
        y: i32,
    }
    #[repr(C)]
    struct Msg {
        hwnd: Hwnd,
        message: u32,
        wparam: usize,
        lparam: isize,
        time: u32,
        pt: Point,
        private: u32,
    }
    #[repr(C)]
    struct WndClass {
        style: u32,
        wnd_proc: Option<extern "system" fn(Hwnd, u32, usize, isize) -> isize>,
        cls_extra: i32,
        wnd_extra: i32,
        instance: *mut c_void,
        icon: *mut c_void,
        cursor: *mut c_void,
        background: *mut c_void,
        menu_name: *const u16,
        class_name: *const u16,
    }
    #[repr(C)]
    struct NotifyIconData {
        cb_size: u32,
        hwnd: Hwnd,
        id: u32,
        flags: u32,
        callback_message: u32,
        icon: *mut c_void,
        tip: [u16; 128],
        state: u32,
        state_mask: u32,
        info: [u16; 256],
        timeout_or_version: u32,
        info_title: [u16; 64],
        info_flags: u32,
        guid: [u8; 16],
        balloon_icon: *mut c_void,
    }

    #[link(name = "user32")]
    extern "system" {
        fn RegisterClassW(c: *const WndClass) -> u16;
        fn CreateWindowExW(
            ex: u32,
            class: *const u16,
            title: *const u16,
            style: u32,
            x: i32,
            y: i32,
            w: i32,
            h: i32,
            parent: Hwnd,
            menu: *mut c_void,
            inst: *mut c_void,
            param: *mut c_void,
        ) -> Hwnd;
        fn DefWindowProcW(h: Hwnd, m: u32, w: usize, l: isize) -> isize;
        fn GetMessageW(m: *mut Msg, h: Hwnd, min: u32, max: u32) -> i32;
        fn TranslateMessage(m: *const Msg) -> i32;
        fn DispatchMessageW(m: *const Msg) -> isize;
        fn PostQuitMessage(code: i32);
        fn DestroyWindow(h: Hwnd) -> i32;
        fn ShowWindow(h: Hwnd, cmd: i32) -> i32;
        fn IsWindowVisible(h: Hwnd) -> i32;
        fn SetWindowTextW(h: Hwnd, text: *const u16) -> i32;
        fn SendMessageW(h: Hwnd, m: u32, w: usize, l: isize) -> isize;
        fn SetTimer(h: Hwnd, id: usize, ms: u32, cb: *mut c_void) -> usize;
        fn LoadIconW(inst: *mut c_void, name: *const u16) -> *mut c_void;
        fn LoadCursorW(inst: *mut c_void, name: *const u16) -> *mut c_void;
        fn CreatePopupMenu() -> *mut c_void;
        fn AppendMenuW(menu: *mut c_void, flags: u32, id: usize, text: *const u16) -> i32;
        fn TrackPopupMenu(
            menu: *mut c_void,
            flags: u32,
            x: i32,
            y: i32,
            reserved: i32,
            hwnd: Hwnd,
            rect: *const c_void,
        ) -> i32;
        fn DestroyMenu(menu: *mut c_void) -> i32;
        fn GetCursorPos(p: *mut Point) -> i32;
        fn SetForegroundWindow(h: Hwnd) -> i32;
        fn MessageBoxW(h: Hwnd, text: *const u16, caption: *const u16, kind: u32) -> i32;
        fn GetDlgItem(h: Hwnd, id: i32) -> Hwnd;
    }
    #[link(name = "gdi32")]
    extern "system" {
        fn GetStockObject(i: i32) -> *mut c_void;
    }
    #[link(name = "shell32")]
    extern "system" {
        fn Shell_NotifyIconW(msg: u32, data: *mut NotifyIconData) -> i32;
        fn ShellExecuteW(
            h: Hwnd,
            op: *const u16,
            file: *const u16,
            params: *const u16,
            dir: *const u16,
            show: i32,
        ) -> isize;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetModuleHandleW(name: *const u16) -> *mut c_void;
        fn CreateMutexW(attr: *mut c_void, owner: i32, name: *const u16) -> *mut c_void;
        fn GetLastError() -> u32;
    }
    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            key: *mut c_void,
            sub: *const u16,
            opts: u32,
            sam: u32,
            out: *mut *mut c_void,
        ) -> i32;
        fn RegQueryValueExW(
            key: *mut c_void,
            name: *const u16,
            reserved: *mut u32,
            ty: *mut u32,
            data: *mut u8,
            len: *mut u32,
        ) -> i32;
        fn RegSetValueExW(
            key: *mut c_void,
            name: *const u16,
            reserved: u32,
            ty: u32,
            data: *const u8,
            len: u32,
        ) -> i32;
        fn RegDeleteValueW(key: *mut c_void, name: *const u16) -> i32;
        fn RegCloseKey(key: *mut c_void) -> i32;
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }
    static mut CONTROL: Option<Arc<AgentControl>> = None;
    fn control() -> Arc<AgentControl> {
        unsafe { CONTROL.clone().expect("tray control") }
    }
    fn main_hwnd() -> Hwnd {
        TRAY_HWND.load(Ordering::SeqCst) as Hwnd
    }

    // ------------------------------------------------------------ autostart
    fn run_key(write: bool) -> Option<*mut c_void> {
        let sub = wide(r"Software\Microsoft\Windows\CurrentVersion\Run");
        let mut key: *mut c_void = std::ptr::null_mut();
        let sam = if write { 0x0002 } else { 0x0001 };
        let rc = unsafe {
            RegOpenKeyExW(0x80000001usize as *mut c_void, sub.as_ptr(), 0, sam, &mut key)
        };
        if rc == 0 {
            Some(key)
        } else {
            None
        }
    }
    pub fn autostart_enabled() -> bool {
        match run_key(false) {
            Some(key) => {
                let name = wide("MuseAgent");
                let mut len = 0u32;
                let rc = unsafe {
                    RegQueryValueExW(
                        key,
                        name.as_ptr(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        &mut len,
                    )
                };
                unsafe { RegCloseKey(key) };
                rc == 0
            }
            None => false,
        }
    }
    fn set_autostart(on: bool) {
        if let Some(key) = run_key(true) {
            let name = wide("MuseAgent");
            unsafe {
                if on {
                    let exe = std::env::current_exe()
                        .map(|p| p.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    let cmd = wide(&format!("\"{exe}\" --tray"));
                    RegSetValueExW(
                        key,
                        name.as_ptr(),
                        0,
                        1,
                        cmd.as_ptr() as *const u8,
                        (cmd.len() * 2) as u32,
                    );
                } else {
                    RegDeleteValueW(key, name.as_ptr());
                }
                RegCloseKey(key);
            }
            log_line(&format!("autostart {}", if on { "enabled" } else { "disabled" }));
        }
    }

    // ------------------------------------------------------------ tray icon / notifications
    fn notify_data(hwnd: Hwnd) -> NotifyIconData {
        let running = control().is_running();
        let tip_text = format!(
            "Muse Agent {VERSION} - {}",
            if running { "Running" } else { "Stopped" }
        );
        let mut tip = [0u16; 128];
        for (i, c) in tip_text.encode_utf16().take(127).enumerate() {
            tip[i] = c;
        }
        NotifyIconData {
            cb_size: std::mem::size_of::<NotifyIconData>() as u32,
            hwnd,
            id: 1,
            flags: 0x1 | 0x2 | 0x4,
            callback_message: WM_TRAY,
            icon: unsafe { LoadIconW(std::ptr::null_mut(), 32512usize as *const u16) },
            tip,
            state: 0,
            state_mask: 0,
            info: [0; 256],
            timeout_or_version: 0,
            info_title: [0; 64],
            info_flags: 0,
            guid: [0; 16],
            balloon_icon: std::ptr::null_mut(),
        }
    }
    fn refresh_tip(hwnd: Hwnd) {
        let mut data = notify_data(hwnd);
        unsafe { Shell_NotifyIconW(1, &mut data) };
    }
    pub fn notify(title: &str, body: &str) {
        if !NOTIFICATIONS_ON.load(Ordering::SeqCst) {
            return;
        }
        let hwnd = main_hwnd();
        if hwnd.is_null() {
            return;
        }
        let mut data = notify_data(hwnd);
        data.flags |= 0x10; // NIF_INFO
        for (i, c) in body.encode_utf16().take(255).enumerate() {
            data.info[i] = c;
        }
        for (i, c) in title.encode_utf16().take(63).enumerate() {
            data.info_title[i] = c;
        }
        data.info_flags = 1; // NIIF_INFO
        unsafe { Shell_NotifyIconW(1, &mut data) };
    }

    // ------------------------------------------------------------ approvals
    pub fn approve(action: &str, params: &serde_json::Value) -> bool {
        let mut summary = params.to_string();
        if summary.len() > 300 {
            summary.truncate(300);
            summary.push_str("...");
        }
        let text = wide(&format!(
            "Allow this PC action?\n\nAction: {action}\nParams: {summary}"
        ));
        let cap = wide("Muse Agent - approval");
        // MB_YESNO | MB_ICONQUESTION | MB_SETFOREGROUND | MB_TOPMOST
        let rc = unsafe {
            MessageBoxW(
                std::ptr::null_mut(),
                text.as_ptr(),
                cap.as_ptr(),
                0x4 | 0x20 | 0x10000 | 0x40000,
            )
        };
        rc == 6 // IDYES
    }

    // ------------------------------------------------------------ updates
    fn parse_ver(s: &str) -> (u64, u64, u64) {
        let mut it = s.trim_start_matches('v').split('.').map(|x| {
            x.chars()
                .take_while(|c| c.is_ascii_digit())
                .collect::<String>()
                .parse::<u64>()
                .unwrap_or(0)
        });
        (
            it.next().unwrap_or(0),
            it.next().unwrap_or(0),
            it.next().unwrap_or(0),
        )
    }
    pub fn check_update(manual: bool) {
        std::thread::spawn(move || {
            let url =
                "https://api.github.com/repos/H4NYx1/muse-windows-rust/releases/latest";
            let resp = ureq::get(url)
                .set("User-Agent", "muse-agent")
                .call();
            let tag = match resp {
                Ok(r) => r
                    .into_json::<serde_json::Value>()
                    .ok()
                    .and_then(|v| {
                        v.get("tag_name")
                            .and_then(|t| t.as_str())
                            .map(String::from)
                    }),
                Err(e) => {
                    log_line(&format!("update check failed: {e}"));
                    if manual {
                        notify("Muse Agent", "Update check failed (see log)");
                    }
                    return;
                }
            };
            match tag {
                Some(tag) if parse_ver(&tag) > parse_ver(VERSION) => {
                    log_line(&format!("update available: {tag} (current {VERSION})"));
                    notify(
                        "Muse Agent update",
                        &format!("{tag} is available (you have {VERSION})"),
                    );
                    if manual {
                        let text = wide(&format!(
                            "{tag} is available (you have {VERSION}).\nOpen the download page?"
                        ));
                        let cap = wide("Muse Agent update");
                        let rc = unsafe {
                            MessageBoxW(
                                std::ptr::null_mut(),
                                text.as_ptr(),
                                cap.as_ptr(),
                                0x4 | 0x40 | 0x10000,
                            )
                        };
                        if rc == 6 {
                            let op = wide("open");
                            let file = wide(
                                "https://github.com/H4NYx1/muse-windows-rust/releases/latest",
                            );
                            unsafe {
                                ShellExecuteW(
                                    std::ptr::null_mut(),
                                    op.as_ptr(),
                                    file.as_ptr(),
                                    std::ptr::null(),
                                    std::ptr::null(),
                                    1,
                                )
                            };
                        }
                    }
                }
                Some(tag) => {
                    log_line(&format!("up to date ({VERSION}, latest {tag})"));
                    if manual {
                        notify("Muse Agent", &format!("Up to date ({VERSION})"));
                    }
                }
                None => log_line("update check: no tag in response"),
            }
        });
    }

    // ------------------------------------------------------------ window UI
    fn child(
        parent: Hwnd,
        class: &str,
        text: &str,
        style: u32,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        id: usize,
    ) -> Hwnd {
        let cls = wide(class);
        let txt = wide(text);
        unsafe {
            let hwnd = CreateWindowExW(
                0,
                cls.as_ptr(),
                txt.as_ptr(),
                0x40000000 | 0x10000000 | style, // WS_CHILD|WS_VISIBLE|style
                x,
                y,
                w,
                h,
                parent,
                id as *mut c_void,
                GetModuleHandleW(std::ptr::null()),
                std::ptr::null_mut(),
            );
            // DEFAULT_GUI_FONT = 17, WM_SETFONT = 0x30
            SendMessageW(hwnd, 0x30, GetStockObject(17) as usize, 1);
            hwnd
        }
    }
    fn set_text(hwnd: Hwnd, text: &str) {
        let t = wide(text);
        unsafe { SetWindowTextW(hwnd, t.as_ptr()) };
    }
    fn check_state(parent: Hwnd, id: usize) -> bool {
        unsafe {
            let h = GetDlgItem(parent, id as i32);
            SendMessageW(h, 0xF0, 0, 0) == 1 // BM_GETCHECK == BST_CHECKED
        }
    }
    fn set_check(parent: Hwnd, id: usize, on: bool) {
        unsafe {
            let h = GetDlgItem(parent, id as i32);
            SendMessageW(h, 0xF1, if on { 1 } else { 0 }, 0); // BM_SETCHECK
        }
    }
    fn refresh_ui(hwnd: Hwnd) {
        let ctl = control();
        let running = ctl.is_running();
        let last_poll = LAST_POLL_OK.load(Ordering::SeqCst);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let poll_text = if ctl.cfg.relay_url.is_none() {
            "relay: not configured (local only)".to_string()
        } else if last_poll == 0 {
            "relay: no successful poll yet".to_string()
        } else {
            format!("relay: connected, last poll {}s ago", now.saturating_sub(last_poll))
        };
        unsafe {
            set_text(
                GetDlgItem(hwnd, C_STATUS as i32),
                &format!(
                    "Status: {}    Last action: {}",
                    if running { "Running" } else { "Stopped" },
                    last_action().lock().unwrap()
                ),
            );
            set_text(
                GetDlgItem(hwnd, C_RELAY as i32),
                &format!(
                    "{poll_text}\n{}",
                    ctl.cfg.relay_url.clone().unwrap_or_default()
                ),
            );
            // log tail, only when it grew (avoid scroll reset every second)
            static mut LAST_LOG_LEN: u64 = 0;
            let log_path = config_dir().join("agent.log");
            let len = std::fs::metadata(&log_path).map(|m| m.len()).unwrap_or(0);
            if len != LAST_LOG_LEN {
                LAST_LOG_LEN = len;
                let text = std::fs::read_to_string(&log_path).unwrap_or_default();
                let tail: String = text
                    .chars()
                    .skip(text.chars().count().saturating_sub(8000))
                    .collect();
                set_text(
                    GetDlgItem(hwnd, C_LOG as i32),
                    &tail.replace('\n', "\r\n"),
                );
            }
        }
    }
    fn create_controls(hwnd: Hwnd) {
        child(hwnd, "STATIC", &format!("Muse Agent {VERSION}"), 0, 16, 12, 480, 22, 0);
        child(hwnd, "STATIC", "Status: -", 0, 16, 40, 480, 20, C_STATUS);
        child(hwnd, "STATIC", "relay: -", 0, 16, 62, 480, 36, C_RELAY);
        child(hwnd, "BUTTON", "Start", 0, 16, 104, 90, 30, ID_START);
        child(hwnd, "BUTTON", "Stop", 0, 114, 104, 90, 30, ID_STOP);
        child(hwnd, "BUTTON", "Check for updates", 0, 212, 104, 140, 30, ID_UPDATE);
        child(hwnd, "BUTTON", "Open log", 0, 360, 104, 90, 30, ID_LOG);
        // BS_AUTOCHECKBOX = 3
        child(hwnd, "BUTTON", "Start with Windows", 3, 16, 146, 200, 22, ID_AUTOSTART);
        child(
            hwnd,
            "BUTTON",
            "Require approval for actions",
            3,
            16,
            172,
            260,
            22,
            ID_APPROVAL,
        );
        child(hwnd, "BUTTON", "Notifications", 3, 16, 198, 200, 22, ID_NOTIFY);
        child(hwnd, "BUTTON", "Open config folder", 0, 320, 168, 150, 30, ID_CONFIG);
        // ES_MULTILINE|ES_READONLY|WS_VSCROLL|WS_BORDER
        child(
            hwnd,
            "EDIT",
            "",
            0x4 | 0x800 | 0x200000 | 0x800000,
            16,
            232,
            488,
            280,
            C_LOG,
        );
        set_check(hwnd, ID_AUTOSTART, autostart_enabled());
        set_check(hwnd, ID_APPROVAL, APPROVAL_REQUIRED.load(Ordering::SeqCst));
        set_check(hwnd, ID_NOTIFY, NOTIFICATIONS_ON.load(Ordering::SeqCst));
    }
    fn open_window(hwnd: Hwnd) {
        unsafe {
            ShowWindow(hwnd, 5); // SW_SHOW
            SetForegroundWindow(hwnd);
        }
        refresh_ui(hwnd);
    }

    fn show_menu(hwnd: Hwnd) {
        let ctl = control();
        let running = ctl.is_running();
        unsafe {
            let menu = CreatePopupMenu();
            let add = |flags: u32, id: usize, text: &str| {
                let t = wide(text);
                AppendMenuW(menu, flags, id, t.as_ptr());
            };
            add(
                1,
                ID_STATUS,
                &format!(
                    "Muse Agent {VERSION} - {}",
                    if running { "Running" } else { "Stopped" }
                ),
            );
            add(0, ID_OPEN, "Open");
            add(0x800, 0, "");
            add(if running { 1 } else { 0 }, ID_START, "Start");
            add(if running { 0 } else { 1 }, ID_STOP, "Stop");
            add(0x800, 0, "");
            add(
                if autostart_enabled() { 8 } else { 0 },
                ID_AUTOSTART,
                "Start with Windows",
            );
            add(
                if APPROVAL_REQUIRED.load(Ordering::SeqCst) {
                    8
                } else {
                    0
                },
                ID_APPROVAL,
                "Require approval for actions",
            );
            add(
                if NOTIFICATIONS_ON.load(Ordering::SeqCst) {
                    8
                } else {
                    0
                },
                ID_NOTIFY,
                "Notifications",
            );
            add(0x800, 0, "");
            add(0, ID_UPDATE, "Check for updates");
            add(0, ID_LOG, "Open log");
            add(0x800, 0, "");
            add(0, ID_QUIT, "Quit");
            let mut pt = Point::default();
            GetCursorPos(&mut pt);
            SetForegroundWindow(hwnd);
            TrackPopupMenu(menu, 0x0002, pt.x, pt.y, 0, hwnd, std::ptr::null());
            DestroyMenu(menu);
        }
    }

    fn handle_command(hwnd: Hwnd, id: usize) {
        match id {
            ID_OPEN => open_window(hwnd),
            ID_START => {
                control().start();
                notify("Muse Agent", "Running");
            }
            ID_STOP => {
                control().stop();
                notify("Muse Agent", "Stopped");
            }
            ID_AUTOSTART => {
                // From window checkbox the state already flipped; from menu toggle.
                let want = if unsafe { IsWindowVisible(hwnd) } != 0
                    && check_state(hwnd, ID_AUTOSTART) != autostart_enabled()
                {
                    check_state(hwnd, ID_AUTOSTART)
                } else {
                    !autostart_enabled()
                };
                set_autostart(want);
                set_check(hwnd, ID_AUTOSTART, want);
            }
            ID_APPROVAL => {
                let want = !APPROVAL_REQUIRED.load(Ordering::SeqCst);
                APPROVAL_REQUIRED.store(want, Ordering::SeqCst);
                save_setting("require_approval", want);
                set_check(hwnd, ID_APPROVAL, want);
                log_line(&format!("require_approval={want}"));
            }
            ID_NOTIFY => {
                let want = !NOTIFICATIONS_ON.load(Ordering::SeqCst);
                NOTIFICATIONS_ON.store(want, Ordering::SeqCst);
                save_setting("notifications", want);
                set_check(hwnd, ID_NOTIFY, want);
            }
            ID_UPDATE => check_update(true),
            ID_LOG => {
                let log = config_dir().join("agent.log");
                let op = wide("open");
                let file = wide(&log.to_string_lossy());
                unsafe {
                    ShellExecuteW(
                        std::ptr::null_mut(),
                        op.as_ptr(),
                        file.as_ptr(),
                        std::ptr::null(),
                        std::ptr::null(),
                        1,
                    )
                };
            }
            ID_CONFIG => {
                let op = wide("open");
                let file = wide(&config_dir().to_string_lossy());
                unsafe {
                    ShellExecuteW(
                        std::ptr::null_mut(),
                        op.as_ptr(),
                        file.as_ptr(),
                        std::ptr::null(),
                        std::ptr::null(),
                        1,
                    )
                };
            }
            ID_QUIT => {
                control().stop();
                let mut data = notify_data(hwnd);
                unsafe {
                    Shell_NotifyIconW(2, &mut data);
                    DestroyWindow(hwnd);
                }
            }
            _ => {}
        }
        refresh_tip(hwnd);
        refresh_ui(hwnd);
    }

    extern "system" fn wnd_proc(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize {
        unsafe {
            match msg {
                WM_TRAY => {
                    match lparam as u32 {
                        WM_RBUTTONUP => show_menu(hwnd),
                        WM_LBUTTONUP | WM_LBUTTONDBLCLK => open_window(hwnd),
                        _ => {}
                    }
                    0
                }
                WM_COMMAND => {
                    handle_command(hwnd, wparam & 0xffff);
                    0
                }
                WM_CLOSE => {
                    // Close button hides to tray, like native apps. Quit is in tray menu.
                    ShowWindow(hwnd, 0);
                    0
                }
                WM_TIMER => {
                    if IsWindowVisible(hwnd) != 0 {
                        refresh_ui(hwnd);
                    }
                    0
                }
                WM_DESTROY => {
                    PostQuitMessage(0);
                    0
                }
                _ => DefWindowProcW(hwnd, msg, wparam, lparam),
            }
        }
    }

    pub fn run(ctl: Arc<AgentControl>, show_window: bool) {
        unsafe {
            let mutex_name = wide(r"Local\MuseAgentTray");
            CreateMutexW(std::ptr::null_mut(), 0, mutex_name.as_ptr());
            if GetLastError() == 183 {
                let text = wide("Muse Agent is already running in the system tray.");
                let cap = wide("Muse Agent");
                MessageBoxW(std::ptr::null_mut(), text.as_ptr(), cap.as_ptr(), 0x40);
                return;
            }
            CONTROL = Some(ctl.clone());
            let class_name = wide("MuseAgentTrayWindow");
            let wc = WndClass {
                style: 0,
                wnd_proc: Some(wnd_proc),
                cls_extra: 0,
                wnd_extra: 0,
                instance: GetModuleHandleW(std::ptr::null()),
                icon: LoadIconW(std::ptr::null_mut(), 32512usize as *const u16),
                cursor: LoadCursorW(std::ptr::null_mut(), 32512usize as *const u16),
                background: (6usize) as *mut c_void, // COLOR_WINDOW+1
                menu_name: std::ptr::null(),
                class_name: class_name.as_ptr(),
            };
            RegisterClassW(&wc);
            let title = wide("Muse Agent");
            // WS_OVERLAPPEDWINDOW & ~WS_MAXIMIZEBOX, not visible yet
            let hwnd = CreateWindowExW(
                0,
                class_name.as_ptr(),
                title.as_ptr(),
                0x00CF0000 & !0x00010000,
                200,
                120,
                540,
                560,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                GetModuleHandleW(std::ptr::null()),
                std::ptr::null_mut(),
            );
            TRAY_HWND.store(hwnd as usize, Ordering::SeqCst);
            create_controls(hwnd);
            ctl.start();
            let mut data = notify_data(hwnd);
            Shell_NotifyIconW(0, &mut data); // NIM_ADD
            SetTimer(hwnd, 1, 1000, std::ptr::null_mut());
            log_line("tray app started (no terminal)");
            notify("Muse Agent", &format!("Running ({VERSION})"));
            if UPDATE_CHECK_ON.load(Ordering::SeqCst) {
                check_update(false);
            }
            if show_window {
                open_window(hwnd);
            }
            let mut msg = Msg {
                hwnd: std::ptr::null_mut(),
                message: 0,
                wparam: 0,
                lparam: 0,
                time: 0,
                pt: Point::default(),
                private: 0,
            };
            while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            ctl.stop();
        }
    }
}

#[cfg(target_os = "windows")]
fn attach_console() {
    #[link(name = "kernel32")]
    extern "system" {
        fn AttachConsole(pid: u32) -> i32;
        fn AllocConsole() -> i32;
    }
    unsafe {
        // ATTACH_PARENT_PROCESS = -1; fall back to a fresh console.
        if AttachConsole(0xFFFFFFFF) == 0 {
            AllocConsole();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ct_eq_works() {
        assert!(ct_eq("abc", "abc"));
        assert!(!ct_eq("abc", "abd"));
        assert!(!ct_eq("abc", "abcd"));
    }

    #[test]
    fn b64_roundtrip() {
        for data in [&b""[..], b"a", b"ab", b"abc", b"hello world\x00\xff"] {
            assert_eq!(b64_decode(&b64_encode(data)).unwrap(), data);
        }
    }

    #[test]
    fn scoped_path_confines() {
        let dir = std::env::temp_dir().join(format!("muse-agent-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("ok.txt"), b"x").unwrap();
        let cfg = Config {
            token: "t".into(),
            port: 0,
            lan: false,
            relay_url: None,
            relay_token: None,
            roots: vec![dir.to_string_lossy().into_owned()],
            require_approval: false,
            notifications: true,
            update_check: true,
        };
        assert!(scoped_path(&cfg, dir.join("ok.txt").to_str().unwrap(), true).is_ok());
        assert!(scoped_path(&cfg, dir.join("new.txt").to_str().unwrap(), false).is_ok());
        assert!(scoped_path(&cfg, "/etc/passwd", true).is_err());
        assert!(scoped_path(&cfg, "../escape", true).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
