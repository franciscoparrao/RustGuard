#![windows_subsystem = "windows"]

mod app;
mod autostart;
mod icons;
mod menu;
mod notify;

use std::path::PathBuf;

use rustguard_core::Config;
use tracing::info;

fn find_config() -> (Config, PathBuf) {
    // 1. Next to the executable
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let path = dir.join("config").join("rustguard.toml");
            if path.exists() {
                if let Ok(mut config) = Config::load(&path) {
                    config.resolve_paths(dir);
                    return (config, path);
                }
            }
            // Also check directly next to exe
            let path = dir.join("rustguard.toml");
            if path.exists() {
                if let Ok(mut config) = Config::load(&path) {
                    config.resolve_paths(dir);
                    return (config, path);
                }
            }
        }
    }

    // 2. Current working directory
    if let Ok(cwd) = std::env::current_dir() {
        let path = cwd.join("config").join("rustguard.toml");
        if path.exists() {
            if let Ok(mut config) = Config::load(&path) {
                config.resolve_paths(&cwd);
                return (config, path);
            }
        }
    }

    // 3. Default config
    let path = PathBuf::from("config/rustguard.toml");
    (Config::default(), path)
}

fn main() {
    // Initialize logging to stderr (no console visible, but useful when debugging)
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();

    info!("RustGuard Tray starting");

    let (config, config_path) = find_config();
    info!(?config_path, "Config loaded");

    let mut app = app::TrayApp::new(config, config_path);
    info!("Tray icon created, entering message loop");

    // Set a 100ms timer for polling channels
    unsafe {
        windows_sys::Win32::UI::WindowsAndMessaging::SetTimer(
            0 as _, // HWND_TOP
            1,      // timer ID
            100,    // ms
            None,   // no callback — delivered as WM_TIMER
        );
    }

    // Win32 message loop
    let mut msg = unsafe { std::mem::zeroed::<windows_sys::Win32::UI::WindowsAndMessaging::MSG>() };
    loop {
        let ret = unsafe {
            windows_sys::Win32::UI::WindowsAndMessaging::GetMessageW(
                &mut msg,
                0 as _, // all windows
                0,
                0,
            )
        };

        if ret <= 0 {
            break; // WM_QUIT or error
        }

        // On WM_TIMER, poll channels + events
        if msg.message == windows_sys::Win32::UI::WindowsAndMessaging::WM_TIMER {
            app.poll_channels();

            // Check for menu events
            while let Some(event) = menu::try_recv_menu_event() {
                app.handle_menu_event(event.id().0.as_str());
            }
        }

        unsafe {
            windows_sys::Win32::UI::WindowsAndMessaging::TranslateMessage(&msg);
            windows_sys::Win32::UI::WindowsAndMessaging::DispatchMessageW(&msg);
        }
    }

    app.shutdown();
    info!("RustGuard Tray exited");
}
