use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_SZ,
};

const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const VALUE_NAME: &str = "RustGuard";

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

/// Check if RustGuard is registered to start with Windows.
pub fn is_enabled() -> bool {
    let key_wide = to_wide(RUN_KEY);
    let name_wide = to_wide(VALUE_NAME);
    let mut hkey: HKEY = std::ptr::null_mut();

    unsafe {
        let ret = RegOpenKeyExW(
            HKEY_CURRENT_USER,
            key_wide.as_ptr(),
            0,
            KEY_READ,
            &mut hkey,
        );
        if ret != ERROR_SUCCESS {
            return false;
        }

        let ret = RegQueryValueExW(
            hkey,
            name_wide.as_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );

        RegCloseKey(hkey);
        ret == ERROR_SUCCESS
    }
}

/// Enable auto-start by writing the current exe path to the Run registry key.
pub fn enable() -> Result<(), String> {
    let exe_path = std::env::current_exe()
        .map_err(|e| format!("Failed to get exe path: {e}"))?;

    let key_wide = to_wide(RUN_KEY);
    let name_wide = to_wide(VALUE_NAME);
    let value = format!("\"{}\"", exe_path.display());
    let value_wide = to_wide(&value);
    let byte_len = (value_wide.len() * 2) as u32;
    let mut hkey: HKEY = std::ptr::null_mut();

    unsafe {
        let ret = RegOpenKeyExW(
            HKEY_CURRENT_USER,
            key_wide.as_ptr(),
            0,
            KEY_WRITE,
            &mut hkey,
        );
        if ret != ERROR_SUCCESS {
            return Err(format!("Failed to open registry key (error {ret})"));
        }

        let ret = RegSetValueExW(
            hkey,
            name_wide.as_ptr(),
            0,
            REG_SZ,
            value_wide.as_ptr() as *const u8,
            byte_len,
        );

        RegCloseKey(hkey);

        if ret != ERROR_SUCCESS {
            return Err(format!("Failed to write registry value (error {ret})"));
        }
    }

    Ok(())
}

/// Disable auto-start by removing the registry value.
pub fn disable() -> Result<(), String> {
    let key_wide = to_wide(RUN_KEY);
    let name_wide = to_wide(VALUE_NAME);
    let mut hkey: HKEY = std::ptr::null_mut();

    unsafe {
        let ret = RegOpenKeyExW(
            HKEY_CURRENT_USER,
            key_wide.as_ptr(),
            0,
            KEY_WRITE,
            &mut hkey,
        );
        if ret != ERROR_SUCCESS {
            return Err(format!("Failed to open registry key (error {ret})"));
        }

        let ret = RegDeleteValueW(hkey, name_wide.as_ptr());
        RegCloseKey(hkey);

        if ret != ERROR_SUCCESS {
            return Err(format!("Failed to delete registry value (error {ret})"));
        }
    }

    Ok(())
}
