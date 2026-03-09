use console::style;
use rustguard_core::generate_keypair;

pub fn run() {
    let (private_hex, public_hex) = generate_keypair();

    println!("{}", style("RustGuard Ed25519 Keypair").cyan().bold());
    println!();
    println!(
        "{} {}",
        style("Private key (KEEP SECRET):").red().bold(),
        private_hex
    );
    println!(
        "{} {}",
        style("Public key (embed/share):").green().bold(),
        public_hex
    );
    println!();
    println!("To sign a signature file:");
    println!(
        "  rustguard sign hashes.txt --key {}",
        &private_hex[..16]
    );
    println!();
    println!("To configure verification, add to rustguard.toml:");
    println!("  [update]");
    println!("  public_key = \"{}\"", public_hex);
}
