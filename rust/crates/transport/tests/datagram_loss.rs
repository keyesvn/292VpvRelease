//! Does the datagram carrier drop records under a bulk sender?
//!
//! This is not a correctness test of any API; it is a measurement. The tunnel
//! sends every record as one QUIC DATAGRAM, and DATAGRAM frames are explicitly
//! *not* retransmitted by QUIC. If the congestion controller or the send buffer
//! drops one under load, the tunnel loses the bytes it carried — and since the
//! mux has no retransmission of its own, that is a silently truncated stream.
//!
//! The answer, measured: DATAGRAM frames are dropped at both ends and neither end tells
//! the peer. The session layer therefore keeps its retransmit timer, and the carrier is
//! configured so that *its own* sender is never the thing that loses a record - the send
//! queue is larger than everything the session ring can have outstanding.

use std::time::Duration;

use mirage_transport::{quic, tls, Link};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

fn self_signed() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let cert =
        rcgen::generate_simple_self_signed(vec!["mirage-x.invalid".to_string()]).expect("rcgen");
    let der = cert.cert.der().clone();
    let key = PrivateKeyDer::try_from(cert.signing_key.serialize_der()).expect("khoá");
    (der, key)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn measure_bulk_datagram_loss() {
    const N: usize = 4000;

    let (cert, key) = self_signed();
    let server = quic::server_endpoint(
        "127.0.0.1:0".parse().expect("addr"),
        vec![cert.clone()],
        key,
    )
    .expect("server endpoint");
    let addr = server.local_addr().expect("addr");

    let acceptor = tokio::spawn(async move {
        let incoming = server.accept().await.expect("incoming");
        let conn = incoming.await.expect("handshake");
        let mut link = quic::QuicLink::new(conn);
        let mut got = 0usize;
        loop {
            match tokio::time::timeout(Duration::from_secs(5), link.recv()).await {
                Ok(Ok(_)) => got += 1,
                _ => break,
            }
            if got == N {
                break;
            }
        }
        got
    });

    let ep = quic::client_endpoint(
        "127.0.0.1:0".parse().expect("addr"),
        tls::client_config_insecure_for_tests(),
    )
    .expect("client endpoint");
    let conn = ep
        .connect(addr, "mirage-x.invalid")
        .expect("connect")
        .await
        .expect("handshake");
    let mut link = quic::QuicLink::new(conn);
    // The largest record this carrier takes *now*, not a guessed size: the point is to
    // move bytes, and a rejected record moves none.
    let size = link.max_record();
    assert!(size >= 1000, "record quá nhỏ để đo: {size}");

    let payload = bytes::Bytes::from(vec![0xABu8; size]);
    let mut sent = 0usize;
    let mut rejected = 0usize;
    for _ in 0..N {
        match link.send(payload.clone()).await {
            Ok(()) => sent += 1,
            Err(e) => {
                rejected += 1;
                eprintln!("send bị từ chối: {e}");
            }
        }
    }
    let got = tokio::time::timeout(Duration::from_secs(20), acceptor)
        .await
        .expect("acceptor timeout")
        .expect("join");

    eprintln!("gửi {sent}/{N} (bị từ chối {rejected}), nhận {got}, record {size} byte");
    assert_eq!(
        sent, N,
        "carrier từ chối {rejected} record hợp lệ thay vì chờ"
    );
    assert_eq!(
        got,
        sent,
        "DATAGRAM mất {}/{} record mà không báo lỗi — tầng session phải tự bù",
        sent - got,
        sent
    );
}

/// A full send queue discards records and tells the sender nothing.
///
/// `quinn::Connection::send_datagram` makes room by discarding the *oldest queued*
/// datagram - the trace line in quinn-proto is literally "dropping outgoing datagram" -
/// and still returns `Ok`. DATAGRAM frames are never retransmitted, so the sender has
/// already reported success for bytes that never left.
///
/// This is the hazard the shipped buffer size is chosen to make unreachable: a queued
/// record is an unacknowledged one, the session ring bounds those at `ring_capacity`, and
/// `the_send_queue_holds_every_record_the_ring_can_issue` checks the queue is larger than
/// that. This test does not prove the tunnel is safe; it proves the arithmetic matters.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_send_queue_discards_without_reporting_it() {
    const SEND_QUEUE: usize = 8 * 1024; // about six records
    const N: usize = 500;

    let (cert, key) = self_signed();
    // The receive side keeps the default buffer: loss has to come from the sender's queue,
    // not from a receive buffer this test shrank on purpose.
    let server = quic::server_endpoint("127.0.0.1:0".parse().expect("addr"), vec![cert], key)
        .expect("server endpoint");
    let addr = server.local_addr().expect("addr");

    let reader = tokio::spawn(async move {
        let incoming = server.accept().await.expect("incoming");
        let conn = incoming.await.expect("handshake");
        let mut link = quic::QuicLink::new(conn);
        // Count until the carrier goes quiet, rather than waiting for a number that is
        // exactly the number this test expects to be wrong.
        let mut got = 0usize;
        while let Ok(Ok(_)) = tokio::time::timeout(Duration::from_secs(2), link.recv()).await {
            got += 1;
        }
        got
    });

    let ep = quic::client_endpoint_with_send_queue(
        "127.0.0.1:0".parse().expect("addr"),
        tls::client_config_insecure_for_tests(),
        SEND_QUEUE,
    )
    .expect("client endpoint");
    let conn = ep
        .connect(addr, "mirage-x.invalid")
        .expect("connect")
        .await
        .expect("handshake");
    let mut link = quic::QuicLink::new(conn);

    let payload = bytes::Bytes::from(vec![0xABu8; link.max_record()]);
    for _ in 0..N {
        link.send(payload.clone()).await.expect("gửi record");
    }

    let got = tokio::time::timeout(Duration::from_secs(30), reader)
        .await
        .expect("reader treo")
        .expect("join");
    eprintln!(
        "queue {SEND_QUEUE} byte: gửi {N}, nhận {got}, mất {}",
        N - got
    );
    assert!(
        got < N,
        "queue {SEND_QUEUE} byte chở hết {N} record: carrier không còn âm thầm bỏ record \
         nữa, hãy kiểm tra lại cách chọn DATAGRAM_BUFFER"
    );
}
