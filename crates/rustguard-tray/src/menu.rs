use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem};

/// Holds references to menu items for dynamic updates.
#[allow(dead_code)]
pub struct MenuItems {
    pub scan_now: MenuItem,
    pub toggle_protection: MenuItem,
    pub update_sigs: MenuItem,
    pub status_line: MenuItem,
    pub stats_line: MenuItem,
    pub view_log: MenuItem,
    pub autostart: MenuItem,
    pub settings: MenuItem,
    pub exit: MenuItem,
}

/// Well-known menu IDs.
pub const ID_SCAN: &str = "scan_now";
pub const ID_TOGGLE: &str = "toggle_protection";
pub const ID_UPDATE: &str = "update_sigs";
pub const ID_STATUS: &str = "status_line";
pub const ID_STATS: &str = "stats_line";
pub const ID_VIEW_LOG: &str = "view_log";
pub const ID_AUTOSTART: &str = "autostart";
pub const ID_SETTINGS: &str = "settings";
pub const ID_EXIT: &str = "exit";

pub fn build_menu() -> (Menu, MenuItems) {
    let scan_now = MenuItem::with_id(MenuId::new(ID_SCAN), "Scan Now...", true, None);
    let toggle_protection =
        MenuItem::with_id(MenuId::new(ID_TOGGLE), "Pause Protection", true, None);
    let update_sigs =
        MenuItem::with_id(MenuId::new(ID_UPDATE), "Update Signatures", true, None);
    let status_line = MenuItem::with_id(
        MenuId::new(ID_STATUS),
        "Status: Protected",
        false, // disabled — informational
        None,
    );
    let stats_line = MenuItem::with_id(
        MenuId::new(ID_STATS),
        "Files scanned: 0",
        false, // disabled — informational
        None,
    );
    let view_log = MenuItem::with_id(MenuId::new(ID_VIEW_LOG), "View Log", true, None);
    let autostart_label = if crate::autostart::is_enabled() {
        "Start with Windows  ✓"
    } else {
        "Start with Windows"
    };
    let autostart = MenuItem::with_id(MenuId::new(ID_AUTOSTART), autostart_label, true, None);
    let settings = MenuItem::with_id(MenuId::new(ID_SETTINGS), "Settings", true, None);
    let exit = MenuItem::with_id(MenuId::new(ID_EXIT), "Exit RustGuard", true, None);

    let menu = Menu::new();
    let _ = menu.append(&scan_now);
    let _ = menu.append(&toggle_protection);
    let _ = menu.append(&update_sigs);
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&status_line);
    let _ = menu.append(&stats_line);
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&view_log);
    let _ = menu.append(&autostart);
    let _ = menu.append(&settings);
    let _ = menu.append(&exit);

    let items = MenuItems {
        scan_now,
        toggle_protection,
        update_sigs,
        status_line,
        stats_line,
        view_log,
        autostart,
        settings,
        exit,
    };

    (menu, items)
}

/// Receive a pending menu event (non-blocking).
pub fn try_recv_menu_event() -> Option<MenuEvent> {
    MenuEvent::receiver().try_recv().ok()
}
