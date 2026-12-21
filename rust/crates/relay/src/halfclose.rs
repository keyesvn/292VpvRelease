//! Half-close bookkeeping for one relayed stream.
//!
//! # Why half-close is not an edge case
//!
//! HTTP/1.0 and most HTTP clients send the request and then close their write
//! side while waiting for the response. A relay that treats the client's
//! `shutdown(SHUT_WR)` as "the connection is over" drops the response — a bug
//! that only shows on some clients, some of the time, and looks like a flaky
//! site rather than a proxy fault.
//!
//! The correct mapping is one for one:
//!
//! * Socket write side closes → send a mux `Fin`. Keep reading.
//! * Peer sends `Fin` → `shutdown` the local socket's write side. Keep writing.
//! * Both sides done → the stream can be forgotten.
//!
//! # Why the state is two booleans and not an enum
//!
//! The two directions close independently, so there are four states and they
//! are exactly the four combinations of two flags. An enum would let a
//! seven-variant `match` imply states that cannot occur, and every caller would
//! need a `_ =>` arm that hides a real change.
//!
//! Duplicates are tolerated: a `Fin` can be replayed after a carrier switch, and
//! each method returns a bool precisely so the caller can skip the redundant
//! syscall rather than repeat it.

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HalfClose {
    /// A `Fin` has been sent to the peer.
    local_fin: bool,
    /// A `Fin` has arrived from the peer.
    peer_fin: bool,
}

impl HalfClose {
    pub fn new() -> Self {
        Self::default()
    }

    /// The local socket reached EOF.
    ///
    /// Returns `true` the first time, meaning "send a `Fin` now". Reading from
    /// the socket must stop; writing continues until the peer's `Fin` arrives.
    pub fn local_eof(&mut self) -> bool {
        if self.local_fin {
            return false;
        }
        self.local_fin = true;
        true
    }

    /// The peer sent a `Fin`.
    ///
    /// Returns `true` the first time, meaning "`shutdown` the socket's write
    /// side". Sending must stop; reading continues until the local socket
    /// reports EOF.
    pub fn peer_fin(&mut self) -> bool {
        if self.peer_fin {
            return false;
        }
        self.peer_fin = true;
        true
    }

    /// Neither side will send again. The stream is safe to forget.
    pub fn both_closed(&self) -> bool {
        self.local_fin && self.peer_fin
    }

    pub fn local_closed(&self) -> bool {
        self.local_fin
    }

    pub fn peer_closed(&self) -> bool {
        self.peer_fin
    }

    /// Whether it is still legal to read from the socket.
    pub fn may_read(&self) -> bool {
        !self.local_fin
    }

    /// Whether it is still legal to write to the socket.
    pub fn may_write(&self) -> bool {
        !self.peer_fin
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_local_eof_asks_for_one_fin_and_keeps_the_read_side_closed() {
        let mut h = HalfClose::new();
        assert!(h.may_read());
        assert!(h.local_eof(), "phải gửi Fin");
        assert!(!h.local_eof(), "chỉ một lần");
        assert!(!h.may_read(), "không đọc thêm từ socket đã EOF");
        assert!(h.may_write(), "vẫn ghi được");
        assert!(!h.both_closed());
    }

    #[test]
    fn a_peer_fin_shuts_the_write_side_but_not_the_read_side() {
        // The HTTP/1.0 shape, mirrored: the server is done sending and the
        // client may still have bytes in flight.
        let mut h = HalfClose::new();
        assert!(h.peer_fin(), "phải shutdown ghi");
        assert!(!h.peer_fin(), "chỉ một lần");
        assert!(!h.may_write());
        assert!(h.may_read(), "vẫn đọc được");
    }

    #[test]
    fn the_two_directions_close_in_either_order() {
        for (first, second) in [("local", "peer"), ("peer", "local")] {
            let mut h = HalfClose::new();
            if first == "local" {
                h.local_eof();
                h.peer_fin();
            } else {
                h.peer_fin();
                h.local_eof();
            }
            assert!(h.both_closed(), "thứ tự {first} trước {second}");
        }
    }

    #[test]
    fn a_duplicate_fin_from_a_replay_is_ignored_rather_than_repeated() {
        // A `Fin` replayed after a carrier switch must not produce a second
        // shutdown syscall, and must not be an error either.
        let mut h = HalfClose::new();
        h.peer_fin();
        assert!(!h.peer_fin());
        h.local_eof();
        assert!(!h.local_eof());
        assert!(h.both_closed());
    }

    #[test]
    fn a_default_state_allows_both_directions() {
        let h = HalfClose::default();
        assert!(h.may_read() && h.may_write());
        assert!(!h.local_closed() && !h.peer_closed());
        assert!(!h.both_closed());
    }

    #[test]
    fn a_full_duplex_connection_stays_open_after_the_peer_stops_sending() {
        // The case a mux bug breaks: the server finished its response, and the
        // client still has a request body to send. Closing the stream here would
        // truncate it.
        let mut h = HalfClose::new();
        h.peer_fin();
        assert!(h.may_read(), "phải đọc tiếp được từ socket");
        assert!(!h.both_closed(), "chưa xong: ta còn gửi");
    }
}
