//! Lightweight unofficial Windows wrapper for Muse web.
//!
//! Uses the system WebView2 runtime (Microsoft Edge Chromium) via `wry`,
//! and a native window via `tao`. No Electron, no bundled Chromium.
//! Login/session cookies live in a persistent WebView2 profile under
//! `%LOCALAPPDATA%\MuseRust\WebView2`, so you stay signed in between runs.

// No console window in release builds on Windows.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;
use std::process::Command;

use tao::{
    dpi::LogicalSize,
    event::{Event, WindowEvent},
    event_loop::{ControlFlow, EventLoop},
    window::WindowBuilder,
};
use wry::{NewWindowResponse, WebContext, WebViewBuilder};

const DEFAULT_URL: &str = "https://muse.ai";

/// Hosts that must stay inside the app (auth popups need the shared
/// WebView2 profile/cookies; opening them in the default browser would
/// break the sign-in flow).
const IN_APP_HOSTS: &[&str] = &[
    "muse.ai",
    "meta.ai",
    "facebook.com",
    "instagram.com",
    "meta.com",
];

fn data_dir() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let dir = base.join("MuseRust").join("WebView2");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

fn host_of(url: &str) -> Option<String> {
    let rest = url.split("://").nth(1)?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit('@').next()?;
    let host = host_port.split(':').next()?;
    Some(host.to_ascii_lowercase())
}

fn is_in_app(url: &str) -> bool {
    match host_of(url) {
        Some(host) => IN_APP_HOSTS
            .iter()
            .any(|h| host == *h || host.ends_with(&format!(".{h}"))),
        None => false,
    }
}

/// Open a URL in the user's default browser (Windows).
fn open_external(url: &str) {
    if !(url.starts_with("https://") || url.starts_with("http://") || url.starts_with("mailto:"))
    {
        return;
    }
    #[cfg(target_os = "windows")]
    {
        let _ = Command::new("rundll32")
            .args(["url.dll,FileProtocolHandler", url])
            .spawn();
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = Command::new("xdg-open").arg(url).spawn();
    }
}

fn main() {
    let start_url = std::env::var("MUSE_URL").unwrap_or_else(|_| DEFAULT_URL.to_string());

    let event_loop = EventLoop::new();
    let window = WindowBuilder::new()
        .with_title("Muse")
        .with_inner_size(LogicalSize::new(1280.0, 860.0))
        .with_min_inner_size(LogicalSize::new(800.0, 600.0))
        .build(&event_loop)
        .expect("failed to create window");

    // Persistent profile: cookies/local storage survive restarts.
    let mut web_context = WebContext::new(Some(data_dir()));

    let _webview = WebViewBuilder::new_with_web_context(&mut web_context)
        .with_url(&start_url)
        .with_clipboard(true)
        // New-window requests (target=_blank / window.open):
        // auth + Muse hosts stay in-app, everything else goes to the
        // default browser.
        .with_new_window_req_handler(|url, _features| {
            if is_in_app(&url) {
                NewWindowResponse::Allow
            } else {
                open_external(&url);
                NewWindowResponse::Deny
            }
        })
        // Non-web schemes (mailto:, tel:, app links) go to the OS.
        .with_navigation_handler(|url| {
            if url.starts_with("https://")
                || url.starts_with("http://")
                || url.starts_with("about:")
                || url.starts_with("data:")
                || url.starts_with("blob:")
            {
                true
            } else {
                open_external(&url);
                false
            }
        })
        .build(&window)
        .expect("failed to create WebView2 webview (is the WebView2 runtime installed?)");

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        if let Event::WindowEvent {
            event: WindowEvent::CloseRequested,
            ..
        } = event
        {
            *control_flow = ControlFlow::Exit;
        }
        // Keep the webview + context alive for the whole loop.
        let _ = &_webview;
        let _ = &web_context;
        let _ = &window;
    });
}
