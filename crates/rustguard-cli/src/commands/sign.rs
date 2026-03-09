use console::style;
use rustguard_core::{Result, RustGuardError, sign_content};
use std::path::Path;

pub fn run(file: &Path, key: Option<&str>, output: Option<&Path>) -> Result<()> {
    let private_key_hex = match key {
        Some(k) => k.to_string(),
        None => std::env::var("RUSTGUARD_SIGNING_KEY").map_err(|_| {
            RustGuardError::SignatureVerification(
                "no signing key provided — use --key <hex> or set RUSTGUARD_SIGNING_KEY".to_string(),
            )
        })?,
    };

    let content = std::fs::read(file).map_err(|e| RustGuardError::io(file, e))?;

    let sig_b64 = sign_content(&content, &private_key_hex)?;

    let output_path = match output {
        Some(p) => p.to_path_buf(),
        None => {
            let mut p = file.as_os_str().to_owned();
            p.push(".sig");
            p.into()
        }
    };

    std::fs::write(&output_path, format!("{sig_b64}\n"))
        .map_err(|e| RustGuardError::io(&output_path, e))?;

    println!(
        "{} Signed {} → {}",
        style("✓").green().bold(),
        file.display(),
        output_path.display()
    );

    Ok(())
}
