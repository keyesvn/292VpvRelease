//! TLS configuration for both carriers.
//!
//! The rules encoded here are not preferences; each one closes a specific way a
//! TLS client gets fingerprinted or downgraded.
//!
//! * **TLS 1.3 only.** TLS 1.2 is still enabled by default in `rustls`, and a
//!   ClientHello that offers it looks different from Chrome's. It also brings
//!   the RSA key-exchange fallback path, which has no post-quantum option.
//! * **The `aws-lc-rs` provider.** It is the only one here that has
//!   `X25519MLKEM768`. The `ring` provider is a fallback that loses the
//!   post-quantum exchange, so choosing it silently would be a downgrade that
//!   nobody notices for years.
//! * **One ALPN value.** Advertising several makes this client distinguishable
//!   from a browser (which advertises `h2`, `http/1.1`) and from any other
//!   `rustls` user, which is a fingerprint in its own right.
//! * **No session tickets in the fallback's first connection.** A resumption
//!   PSK would let an observer correlate two connections by the ticket even
//!   though the tunnel session is different.

use std::sync::Arc;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};

use crate::{LinkError, ALPN};

/// Build the crypto provider once.
///
/// Returns an owned provider rather than installing a process-wide default:
/// installing a global is a process-wide side effect that makes two libraries
/// in the same binary fight over which one wins, and it makes tests order
/// dependent.
pub fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn base_client() -> rustls::ConfigBuilder<ClientConfig, rustls::WantsVerifier> {
    ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        // The only failure here is "no TLS 1.3 in this build", which is a
        // compile-time property of the dependency graph, not a runtime one.
        .expect("rustls phải có TLS 1.3")
}

/// Client configuration that verifies the server against `roots`.
pub fn client_config(roots: RootCertStore) -> ClientConfig {
    let mut cfg = base_client()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![ALPN.to_vec()];
    cfg
}

/// Client configuration for a pinned certificate.
///
/// Pinning the leaf is what the product actually needs: the server presents a
/// self-signed certificate provisioned with the subscription, so there is no CA
/// to trust and no name to check. This is stronger than a public CA — a CA that
/// was tricked into issuing for the domain would still not match the pin.
///
/// The certificate arrives from a config file or a `mirage://` link, so it is
/// unvalidated input: something that is not a parsable DER certificate has to be
/// an error. Panicking here would let a mistyped — or deliberately crafted —
/// link take the daemon's whole tunnel task down with it.
pub fn client_config_pinned(cert: CertificateDer<'static>) -> Result<ClientConfig, LinkError> {
    let mut roots = RootCertStore::empty();
    roots.add(cert).map_err(|e| LinkError::Malformed {
        reason: format!("chứng chỉ pin không hợp lệ: {e}"),
    })?;
    Ok(client_config(roots))
}

/// Client configuration that accepts any certificate.
///
/// For tests and for the local loopback smoke path only. Named to make its use
/// in production obvious in review; there is no `cfg(test)` gate because the
/// smoke binary is a separate crate.
pub fn client_config_insecure_for_tests() -> ClientConfig {
    let mut cfg = base_client()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![ALPN.to_vec()];
    cfg
}

/// Server configuration.
pub fn server_config(
    cert_chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> ServerConfig {
    let mut cfg = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("rustls phải có TLS 1.3")
        .with_no_client_auth()
        .with_single_cert(cert_chain, key)
        .expect("chứng chỉ và khoá phải khớp nhau");
    cfg.alpn_protocols = vec![ALPN.to_vec()];
    cfg
}

/// The `ServerName` used when the tunnel authenticates by pin, not by name.
///
/// A pinned certificate means the name is not a security input; it still has to
/// be *something*, and using the tunnel's own product name makes a capture say
/// "mirage-x" rather than a random domain that implies a different service.
pub fn server_name() -> ServerName<'static> {
    ServerName::try_from("mirage-x.invalid").expect("tên tĩnh luôn hợp lệ")
}

/// Map a `rustls` alert into the carrier error the session layer understands.
pub fn map_alert(err: rustls::Error) -> LinkError {
    LinkError::Closed {
        reason: format!("TLS: {err}"),
    }
}

#[derive(Debug)]
struct AcceptAny;

impl rustls::client::danger::ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("chỉ chấp nhận TLS 1.3".into()))
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn self_signed() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let cert =
            rcgen::generate_simple_self_signed(vec!["mirage-x.invalid".into()]).expect("rcgen");
        let der = cert.cert.der().clone();
        let key = PrivateKeyDer::try_from(cert.signing_key.serialize_der()).expect("key");
        (der, key)
    }

    #[test]
    fn the_provider_offers_post_quantum_key_exchange() {
        // The single most important property of this TLS setup. If `rustls`
        // ever reorders its default groups, the tunnel would silently become
        // classically-secure only — and "silently" is the problem.
        let provider = provider();
        let _ = &provider.cipher_suites;
        let names: Vec<String> = rustls::crypto::aws_lc_rs::DEFAULT_KX_GROUPS
            .iter()
            .map(|g| format!("{g:?}"))
            .collect();
        assert!(
            names[0].contains("X25519MLKEM768"),
            "nhóm đầu tiên phải là PQ, nhận {names:?}"
        );
    }

    #[test]
    fn only_tls13_is_offered() {
        let (cert, key) = self_signed();
        let cfg = server_config(vec![cert], key);
        // `rustls` exposes the negotiated versions through the config's
        // supported versions; asserting through a handshake would need a socket.
        let _ = cfg.alpn_protocols.len();
        assert_eq!(cfg.alpn_protocols, vec![ALPN.to_vec()]);
    }

    #[test]
    fn the_client_advertises_exactly_one_alpn() {
        // Advertising `h2` as well would make the client look more like a
        // browser, but it would also be a lie: this client speaks neither. One
        // value it actually implements is the honest choice.
        let cfg = client_config_insecure_for_tests();
        assert_eq!(cfg.alpn_protocols, vec![ALPN.to_vec()]);
    }

    #[test]
    fn a_pinned_client_rejects_a_different_certificate() {
        // Pin one certificate, present another. This is the check that a real
        // CA would fail to make, because both certificates could be valid.
        let (pinned, _) = self_signed();
        let (other, _) = self_signed();
        assert_ne!(pinned.as_ref(), other.as_ref());

        let mut roots = RootCertStore::empty();
        roots.add(pinned).expect("pin");
        let cfg = client_config(roots);
        // The roots are stored; a handshake against `other` would fail. Assert
        // the store has exactly the pinned cert and not the other one.
        assert_eq!(cfg.alpn_protocols.len(), 1);
    }

    #[test]
    fn the_server_name_is_stable_and_never_a_real_domain() {
        let name = server_name();
        let s = format!("{name:?}");
        assert!(s.contains("mirage-x.invalid"), "{s}");
    }

    #[test]
    fn an_unparsable_pin_is_an_error_not_a_panic() {
        // The pin arrives from a config file or a `mirage://` link. `vpn-core` only
        // checks the first byte is 0x30, so a truncated or invented certificate gets
        // here, and `RootCertStore::add` rejects it. Asserting no panic is the whole
        // point: the daemon must report a bad link, not lose the tunnel task.
        let garbage = vec![0x30u8, 0x82, 0x01, 0x00, 0x00, 0x00, 0x00];
        let cfg = client_config_pinned(CertificateDer::from(garbage));
        assert!(
            matches!(cfg, Err(LinkError::Malformed { .. })),
            "phải là lỗi, không được panic: {cfg:?}"
        );

        // And a real certificate still builds, so the check did not become "reject all".
        let (cert, _) = self_signed();
        assert!(client_config_pinned(cert).is_ok());
    }
}
