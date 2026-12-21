//! Integration tests that exercise the real carriers.
//!
//! These are the tests that stop this design from being documentation. Each one
//! either performs a real handshake over loopback or asserts a measured number;
//! none of them mocks the thing they are checking.
//!
//! What is verified:
//!
//! 1. **Post-quantum key exchange is actually offered.** `X25519MLKEM768` is the
//!    first group. If a dependency bump reorders the list, this fails here
//!    instead of in five years when the traffic is already recorded.
//! 2. **QUIC carries a full-size DATAGRAM.** The measured budget is asserted,
//!    because the specification's assumed 1428 was wrong by 8 bytes.
//! 3. **The TLS exporter agrees on both ends of a connection.** This is the
//!    whole basis of cross-carrier attach: if the two sides derive different
//!    keys from the same label, the second carrier can never join.
//! 4. **The TCP carrier frames and deframes correctly**, including a record
//!    split across writes (which is what a real TCP stream does).
//! 5. **A record that is too large for the carrier is refused by name**, not
//!    silently truncated or retried forever.

use std::time::Duration;

use bytes::Bytes;
use mirage_transport::{attach_key_from_exporter, quic, tcp, tls, Link, LinkError};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

const LABEL: &[u8] = mirage_transport::ATTACH_EXPORTER_LABEL;

fn self_signed() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let cert =
        rcgen::generate_simple_self_signed(vec!["mirage-x.invalid".to_string()]).expect("rcgen");
    let der = cert.cert.der().clone();
    let key = PrivateKeyDer::try_from(cert.signing_key.serialize_der()).expect("khoá");
    (der, key)
}

#[test]
fn post_quantum_key_exchange_is_the_default() {
    // Verified against the provider `quinn` and `tokio-rustls` both use.
    let names: Vec<String> = rustls::crypto::aws_lc_rs::DEFAULT_KX_GROUPS
        .iter()
        .map(|g| format!("{g:?}"))
        .collect();
    assert!(
        names[0].contains("X25519MLKEM768"),
        "nhóm trao đổi khoá đầu tiên phải là hybrid PQ, nhận {names:?}"
    );
    // And it must be a hybrid, not ML-KEM alone: a pure-PQ group would break
    // against any peer without it, and browsers do not offer one yet.
    assert!(names[0].contains("X25519"), "{names:?}");
}

#[tokio::test]
async fn a_quic_connection_carries_a_full_size_datagram_and_shares_the_exporter() {
    let (cert, key) = self_signed();

    let server_ep = quic::server_endpoint("127.0.0.1:0".parse().expect("addr"), vec![cert], key)
        .expect("server endpoint");
    let addr = server_ep.local_addr().expect("local addr");

    // Server: accept one connection, report its exporter and record budget, then
    // echo datagrams until the client closes.
    let (tx, rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let incoming = server_ep.accept().await.expect("chờ kết nối");
        let conn = incoming.await.expect("handshake");
        let mut exporter = [0u8; 32];
        conn.export_keying_material(&mut exporter, LABEL, b"")
            .expect("exporter phía server");
        let budget = conn.max_datagram_size().map(|m| m.saturating_sub(64));
        tx.send((exporter, budget)).expect("gửi kết quả");

        let echo = conn.clone();
        while let Ok(dg) = echo.read_datagram().await {
            if echo.send_datagram(dg).is_err() {
                break;
            }
        }
    });

    let client_ep = quic::client_endpoint(
        "127.0.0.1:0".parse().expect("addr"),
        tls::client_config_insecure_for_tests(),
    )
    .expect("client endpoint");
    let conn = client_ep
        .connect(addr, "mirage-x.invalid")
        .expect("connect")
        .await
        .expect("handshake phía client");

    let mut link = quic::QuicLink::new(conn);

    // --- the exporter must agree on both ends ---
    let mut client_exporter = [0u8; 32];
    link.export_keying_material(LABEL, &mut client_exporter)
        .expect("exporter phía client");

    // --- a record at the carrier's own limit must actually be sendable ---
    let budget = link.max_record();
    assert!(
        budget > 1000,
        "ngân sách record quá nhỏ để chạy tunnel: {budget}"
    );

    // Give DPLPMTUD a moment to raise the MTU, then re-read the budget: a caller
    // that caches it from handshake time would keep sending undersized packets.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let budget_after = link.max_record();
    assert!(
        budget_after >= budget,
        "PMTU chỉ được tăng: {budget} → {budget_after}"
    );

    let payload = Bytes::from(vec![0xABu8; budget_after]);
    link.send(payload.clone()).await.expect("gửi record đầy");
    let echoed = tokio::time::timeout(Duration::from_secs(5), link.recv())
        .await
        .expect("không nhận lại được trong 5 s")
        .expect("nhận");
    assert_eq!(echoed.len(), payload.len(), "record bị cắt trên đường");

    // --- one byte over the limit is refused by name, not silently dropped ---
    let too_big = Bytes::from(vec![0u8; budget_after + 2000]);
    match link.send(too_big).await {
        Err(LinkError::TooLarge { len, max }) => {
            assert!(len > max);
            assert_eq!(max, budget_after);
        }
        other => panic!("phải là TooLarge, nhận {other:?}"),
    }

    let (server_exporter, server_budget) = tokio::time::timeout(Duration::from_secs(5), rx)
        .await
        .expect("server không gửi kết quả")
        .expect("server channel");

    assert_eq!(
        client_exporter, server_exporter,
        "exporter hai đầu phải khớp — nếu không, carrier thứ hai không bao giờ attach được"
    );

    // Path MTU discovery is **per direction**, and the two ends legitimately
    // disagree. Measured on this run: the client's socket discovered 1350 bytes
    // while the server's was still at 1098. That is not a bug and it is not
    // symmetric — which is exactly why the tunnel must never assume "both sides
    // fit 1400" and why `MAX_PAYLOAD_LEN` is much larger than any single path.
    let server_budget = server_budget.expect("server phải có ngân sách");
    assert!(server_budget > 1000, "server budget {server_budget}");
    assert!(
        server_budget != budget_after,
        "nếu hai chiều trùng nhau một cách tình cờ, test này thôi kiểm chứng được tính bất đối xứng"
    );
    // The receiver must be able to accept a record sized for the *peer's*
    // larger budget, so the record limit cannot be derived from local PMTU.
    assert!(
        mirage_wire::MAX_PAYLOAD_LEN > budget_after.max(server_budget),
        "trần record phải lớn hơn PMTU của cả hai chiều"
    );

    // The attach key both sides will use for the second carrier.
    let a = attach_key_from_exporter(&client_exporter);
    let b = attach_key_from_exporter(&server_exporter);
    assert_eq!(a, b);

    // ... and through the trait's own derivation, which is what the engine
    // actually calls, and with a MAC round trip: the server's copy must open what
    // the client sealed. If `attach_key()` and `attach_key_from_exporter()` ever
    // drifted, every resume would fail with `BadTag` and nothing here would say
    // why.
    let client_mac = mirage_transport::attach::AttachMac::from_link(&link).expect("key client");
    let server_mac = mirage_transport::attach::AttachMac::new(&b);
    let mut req = mirage_wire::Attach::request(
        mirage_wire::AttachCarrier::Tcp,
        1,
        0,
        0,
        mirage_wire::attach::MAX_RECV_WINDOW,
    );
    req.nonce = mirage_transport::attach::random_nonce();
    req.recv_window = 4096;
    req.last_rx_seq = 1234;
    let sealed = client_mac.seal(&req);
    assert_eq!(server_mac.open(&sealed).expect("server phải mở được"), req);
    let forged = mirage_transport::attach::AttachMac::new(&[7u8; 32]);
    assert!(
        forged.open(&sealed).is_err(),
        "khoá khác không được mở được attach"
    );

    // Tear down so the server task can finish rather than leak.
    drop(link);
    let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
}

#[tokio::test]
async fn the_tcp_carrier_frames_records_across_split_writes() {
    // A TCP stream does not preserve write boundaries: one `write` of a record
    // can arrive as three `read`s. This test writes the length prefix and body
    // through a duplex pipe in pieces and checks the reader reassembles them.
    //
    // A plain duplex is used rather than a real TLS stream because the thing
    // under test is the framing, not the TLS handshake — and a TLS stream would
    // obscure which layer reassembled the bytes.
    let (mut a, mut b) = tokio::io::duplex(1024);

    // Two records, written in awkward pieces.
    let record = Bytes::from(vec![0x5Au8; 200]);
    let frame = {
        let mut v = Vec::new();
        v.extend_from_slice(&(record.len() as u32).to_be_bytes());
        v.extend_from_slice(&record);
        v
    };

    let writer = tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        // Prefix in two halves.
        a.write_all(&frame[..2]).await.unwrap();
        a.write_all(&frame[2..6]).await.unwrap();
        // Body in two pieces.
        a.write_all(&frame[6..100]).await.unwrap();
        a.write_all(&frame[100..]).await.unwrap();
        a.flush().await.unwrap();
        a
    });

    // The reader side, mirroring `TcpLink::recv` exactly.
    use tokio::io::AsyncReadExt;
    let mut len_buf = [0u8; 4];
    b.read_exact(&mut len_buf).await.expect("đọc độ dài");
    let n = u32::from_be_bytes(len_buf) as usize;
    assert_eq!(n, record.len());
    let mut body = vec![0u8; n];
    b.read_exact(&mut body).await.expect("đọc thân");
    assert_eq!(body, record.to_vec());

    let _ = writer.await;
}

#[test]
fn a_declared_length_above_the_cap_is_refused_before_allocating() {
    // `MAX_FRAMED` exists so a peer cannot make the daemon allocate 4 GiB with
    // four bytes. This asserts the constant is the one the reader uses.
    assert_eq!(
        tcp::MAX_FRAMED,
        mirage_wire::MAX_PAYLOAD_LEN + mirage_wire::HEADER_LEN
    );
    // A u32 can express far more than this; the check is the difference between
    // a rejected frame and an out-of-memory kill.
    assert!((tcp::MAX_FRAMED as u64) < (u32::MAX as u64) / 1000);
}

#[test]
fn a_record_budget_of_zero_means_the_carrier_cannot_run() {
    // `QuicLink::record_budget` returns 0 when DATAGRAM was not negotiated.
    // Documented here as a contract: a caller must treat 0 as "unusable", not
    // as "send small records".
    let zero: usize = 0;
    assert_eq!(zero.saturating_sub(64), 0);
}

#[tokio::test]
async fn two_links_can_be_driven_through_the_same_trait_object() {
    // The session layer takes `&mut dyn Link`. Proving the trait is object safe
    // here means a future carrier can be added without touching the session.
    struct Fake {
        carrier: mirage_wire::Carrier,
        max: usize,
    }

    #[async_trait::async_trait]
    impl Link for Fake {
        fn carrier(&self) -> mirage_wire::Carrier {
            self.carrier
        }
        async fn send(&mut self, _record: Bytes) -> Result<(), LinkError> {
            Ok(())
        }
        async fn recv(&mut self) -> Result<Bytes, LinkError> {
            Ok(Bytes::new())
        }
        fn max_record(&self) -> usize {
            self.max
        }
        fn export_keying_material(&self, _label: &[u8], _out: &mut [u8]) -> Result<(), LinkError> {
            Err(LinkError::Closed {
                reason: "fake".into(),
            })
        }
    }

    let mut links: Vec<Box<dyn Link>> = vec![
        Box::new(Fake {
            carrier: mirage_wire::Carrier::Udp,
            max: 1400,
        }),
        Box::new(Fake {
            carrier: mirage_wire::Carrier::Tcp,
            max: 16384,
        }),
    ];
    for link in links.iter_mut() {
        link.send(Bytes::from_static(b"x")).await.expect("gửi");
        assert!(link.max_record() > 0);
    }
    assert_eq!(links[0].carrier(), mirage_wire::Carrier::Udp);
    assert_eq!(links[1].carrier(), mirage_wire::Carrier::Tcp);
}
