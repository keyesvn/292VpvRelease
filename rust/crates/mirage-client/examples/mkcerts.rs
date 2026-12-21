//! Write a self-signed leaf certificate and key as DER, for the manual throughput
//! test against a real `mx-server`.
//!
//! An example rather than a shipped binary: it exists so `cargo run -p mirage-client
//! --example mkcerts -- DIR` works from a clean checkout without adding rcgen (a test
//! crate) to the client's dependency list.
//!
//! ```text
//! cargo run -p mirage-client --example mkcerts -- target/manual
//! mx-server --udp 127.0.0.1:18443 --tcp 127.0.0.1:18443 \
//!           --cert target/manual/cert.der --key target/manual/key.der
//! ```

use std::path::Path;

fn main() -> anyhow::Result<()> {
    let dir = std::env::args()
        .nth(1)
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::env::current_dir().expect("cwd").join("certs"));
    std::fs::create_dir_all(&dir)?;

    // The name must be the one `mirage_transport::tls::server_name()` sends as SNI,
    // because that is what the pinned-certificate client compares against.
    let certified = rcgen::generate_simple_self_signed(vec!["mirage-x.invalid".to_string()])
        .map_err(|e| anyhow::anyhow!("rcgen: {e}"))?;

    let cert = dir.join("cert.der");
    let key = dir.join("key.der");
    std::fs::write(&cert, certified.cert.der().as_ref())
        .map_err(|e| anyhow::anyhow!("ghi {}: {e}", cert.display()))?;
    std::fs::write(&key, certified.signing_key.serialize_der())
        .map_err(|e| anyhow::anyhow!("ghi {}: {e}", key.display()))?;
    println!("đã ghi {}", Path::new(&cert).display());
    Ok(())
}
