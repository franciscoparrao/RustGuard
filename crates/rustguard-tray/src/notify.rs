use tracing::warn;
use tauri_winrt_notification::{Duration, Sound, Toast};

const APP_NAME: &str = "RustGuard";

pub fn notify_threat(path: &str, threat_name: &str, quarantined: bool) {
    let action = if quarantined {
        "Quarantined"
    } else {
        "Detected"
    };
    let body = format!("{action}: {threat_name}\n{path}");

    if let Err(e) = Toast::new(Toast::POWERSHELL_APP_ID)
        .title(&format!("{APP_NAME} — Threat {action}"))
        .text1(&body)
        .sound(Some(Sound::Default))
        .duration(Duration::Long)
        .show()
    {
        warn!("Toast notification failed: {e}");
    }
}

/// Show scan results with threat details.
pub fn notify_scan_complete(
    files_scanned: u64,
    threat_details: &[(String, String)], // [(file_path, threat_name)]
    elapsed_secs: u64,
) {
    let threats = threat_details.len();
    let mut body = format!("Scanned {files_scanned} files in {elapsed_secs}s — ");

    if threats == 0 {
        body.push_str("No threats found");
    } else {
        body.push_str(&format!("{threats} threat(s):\n"));
        // Show up to 3 threats in the toast (space is limited)
        for (i, (path, name)) in threat_details.iter().enumerate() {
            if i >= 3 {
                body.push_str(&format!("  ...and {} more", threats - 3));
                break;
            }
            // Show just the filename, not full path
            let filename = std::path::Path::new(path)
                .file_name()
                .and_then(|f| f.to_str())
                .unwrap_or(path);
            body.push_str(&format!("  {name} → {filename}\n"));
        }
    }

    if let Err(e) = Toast::new(Toast::POWERSHELL_APP_ID)
        .title(&format!("{APP_NAME} — Scan Complete"))
        .text1(&body)
        .sound(Some(Sound::Default))
        .duration(if threats > 0 {
            Duration::Long
        } else {
            Duration::Short
        })
        .show()
    {
        warn!("Toast notification failed: {e}");
    }
}

pub fn notify_update(count: usize) {
    let body = format!("Signature database updated: {count} signatures loaded");

    if let Err(e) = Toast::new(Toast::POWERSHELL_APP_ID)
        .title(&format!("{APP_NAME} — Signatures Updated"))
        .text1(&body)
        .sound(Some(Sound::Default))
        .duration(Duration::Short)
        .show()
    {
        warn!("Toast notification failed: {e}");
    }
}

pub fn notify_error(context: &str, error: &str) {
    let body = format!("{context}: {error}");

    if let Err(e) = Toast::new(Toast::POWERSHELL_APP_ID)
        .title(&format!("{APP_NAME} — Error"))
        .text1(&body)
        .duration(Duration::Short)
        .show()
    {
        warn!("Toast notification failed: {e}");
    }
}
