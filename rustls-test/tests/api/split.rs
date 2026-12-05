#![allow(
    clippy::disallowed_types,
    clippy::duplicate_mod,
    clippy::std_instead_of_core
)]

use std::io::Cursor;
use std::sync::Arc;

use pki_types::DnsName;
use rustls::client::{EchStatus, Resumption};
use rustls::crypto::CryptoProvider;
use rustls::crypto::cipher::OutboundPlain;
use rustls::error::{AlertDescription, ApiMisuse, InvalidMessage};
use rustls::server::ServerSide;
use rustls::split::{ReceiveTraffic, ReceiveTrafficState, SendTraffic, SplitConnection};
use rustls::{CompactOutcome, Error, SideData, SliceInput, TlsInputBuffer, TlsOutputBuffer};
use rustls_test::{
    ClientStorage, KeyType, make_client_config, make_pair, make_pair_for_arc_configs,
    make_pair_for_configs, make_server_config,
};

#[test]
fn split_pairwise() {
    let (mut client, mut server, mut buf) =
        make_pair(KeyType::default(), &super::provider::DEFAULT_PROVIDER);
    buf.handshake(&mut client, &mut server);

    let client_split = client.split().unwrap();
    println!("{client_split:?}");

    let SplitConnection {
        send: mut client_send,
        receive: mut client_recv,
        outputs: mut client_outputs,
        side_outputs: client_side_outputs,
    } = client_split;
    let SplitConnection {
        send: mut server_send,
        receive: mut server_recv,
        outputs: mut server_outputs,
        side_outputs: server_side_outputs,
    } = server.split().unwrap();

    println!("{client_side_outputs:?}");
    println!("{server_side_outputs:?}");

    assert_eq!(
        client_outputs.alpn_protocol(),
        server_outputs.alpn_protocol()
    );
    assert_eq!(
        client_outputs.handshake_kind(),
        server_outputs.handshake_kind()
    );
    assert_eq!(
        client_outputs.protocol_version(),
        server_outputs.protocol_version()
    );
    assert_eq!(
        client_outputs.negotiated_cipher_suite(),
        server_outputs.negotiated_cipher_suite()
    );
    assert_eq!(
        client_outputs
            .negotiated_key_exchange_group()
            .map(|kxg| kxg.name()),
        server_outputs
            .negotiated_key_exchange_group()
            .map(|kxg| kxg.name()),
    );
    assert_eq!(
        client_outputs
            .exporter()
            .unwrap()
            .derive(b"label", Some(b"context"), [0u8; 32])
            .unwrap(),
        server_outputs
            .exporter()
            .unwrap()
            .derive(b"label", Some(b"context"), [0u8; 32])
            .unwrap(),
    );
    assert_eq!(
        client_outputs.exporter().unwrap_err(),
        ApiMisuse::ExporterNotAvailable.into()
    );
    assert_eq!(
        server_outputs.exporter().unwrap_err(),
        ApiMisuse::ExporterNotAvailable.into()
    );

    assert_eq!(client_side_outputs.ech_status(), EchStatus::NotOffered);
    assert!(!client_side_outputs.is_early_data_accepted());

    assert_eq!(server_side_outputs.received_resumption_data(), None);
    assert_eq!(
        server_side_outputs.server_name(),
        Some(&DnsName::try_from("localhost").unwrap())
    );

    let mut flight = Vec::new();
    client_send
        .write(b"client to server".as_slice().into(), &mut flight)
        .unwrap();
    server_recv = check_receive_all(
        server_recv,
        flight,
        ExpectData {
            expected: b"client to server",
            then: ExpectReadMore,
        },
    )
    .unwrap();

    let mut flight = Vec::new();
    server_send
        .write(b"server to client".as_slice().into(), &mut flight)
        .unwrap();
    client_recv = check_receive_all(
        client_recv,
        flight,
        ExpectData {
            expected: b"server to client",
            then: ExpectReadMore,
        },
    )
    .unwrap();

    let mut flight = Vec::new();
    client_send.close(&mut flight).unwrap();
    check_receive_all(server_recv, flight, ExpectCloseNotify);
    let mut flight = Vec::new();
    server_send.close(&mut flight).unwrap();
    check_receive_all(client_recv, flight, ExpectCloseNotify);
}

#[test]
fn split_sender_refuses_data_after_close_notify() {
    let (mut client, mut server, mut buf) =
        make_pair(KeyType::default(), &super::provider::DEFAULT_PROVIDER);
    buf.handshake(&mut client, &mut server);

    client
        .send_close_notify(&mut buf.client_output)
        .unwrap();
    let SplitConnection {
        send: mut client_send,
        ..
    } = client.split().unwrap();

    let mut flight = Vec::new();
    assert_eq!(
        client_send.write(b"data".as_slice().into(), &mut flight),
        Err(ApiMisuse::WriteAfterSendPathClosed.into())
    );
    assert!(flight.is_empty());

    // Flushing pending data is still possible.
    client_send
        .write(OutboundPlain::new_empty(), &mut flight)
        .unwrap();
}

#[test]
fn split_incremental() {
    let (mut client, mut server, mut buf) =
        make_pair(KeyType::default(), &super::provider::DEFAULT_PROVIDER);
    buf.handshake(&mut client, &mut server);

    let SplitConnection {
        send: mut client_send,
        receive: _,
        outputs: _,
        side_outputs: _,
    } = client.split().unwrap();
    let SplitConnection {
        send: _,
        receive: mut server_recv,
        outputs: _,
        side_outputs: _,
    } = server.split().unwrap();

    let mut flight = Vec::new();
    client_send
        .write(b"client to server".as_slice().into(), &mut flight)
        .unwrap();

    // messages are not consumed until they are fully provided.
    for ll in 1..flight.len() - 1 {
        let (_, cont_recv) = check_receive(server_recv, flight[..ll].to_vec(), ExpectReadMore);
        server_recv = cont_recv.unwrap();
    }

    check_receive_all(
        server_recv,
        flight,
        ExpectData {
            expected: b"client to server",
            then: ExpectReadMore,
        },
    );
}

#[test]
fn split_client_tickets_received() {
    let (mut client, mut server, mut buf) =
        make_pair(KeyType::default(), &super::provider::DEFAULT_PROVIDER);
    buf.handshake(&mut client, &mut server);

    assert_eq!(
        client
            .split()
            .unwrap()
            .receive
            .tls13_tickets_received(),
        2
    );
}

#[test]
fn split_fails_during_handshake() {
    let (client, server, _) = make_pair(KeyType::default(), &super::provider::DEFAULT_PROVIDER);
    assert_eq!(
        client.split().err(),
        Some(Error::ApiMisuse(ApiMisuse::SplitDuringHandshake))
    );
    assert_eq!(
        server.split().err(),
        Some(Error::ApiMisuse(ApiMisuse::SplitDuringHandshake))
    );
}

#[test]
fn key_update() {
    let (mut client, mut server, mut buf) =
        make_pair(KeyType::default(), &super::provider::DEFAULT_PROVIDER);
    buf.handshake(&mut client, &mut server);

    let SplitConnection {
        send: mut client_send,
        receive: client_recv,
        ..
    } = client.split().unwrap();
    let SplitConnection {
        send: mut server_send,
        receive: mut server_recv,
        ..
    } = server.split().unwrap();

    let mut flight = Vec::new();
    client_send
        .refresh_traffic_keys(&mut flight)
        .unwrap();
    server_recv = check_receive_all(
        server_recv,
        flight,
        ExpectFlushSender {
            then: ExpectReadMore,
        },
    )
    .unwrap();

    let mut flight = Vec::new();
    server_send
        .write(b"server to client".as_slice().into(), &mut flight)
        .unwrap();
    check_receive_all(
        client_recv,
        flight,
        ExpectData {
            expected: b"server to client",
            then: ExpectReadMore,
        },
    );

    let mut flight = Vec::new();
    client_send
        .write(b"client to server".as_slice().into(), &mut flight)
        .unwrap();
    check_receive_all(
        server_recv,
        flight,
        ExpectData {
            expected: b"client to server",
            then: ExpectReadMore,
        },
    );
}

#[test]
fn key_update_alongside_data() {
    let (mut client, mut server, mut buf) =
        make_pair(KeyType::default(), &super::provider::DEFAULT_PROVIDER);
    buf.handshake(&mut client, &mut server);

    let SplitConnection {
        send: mut client_send,
        ..
    } = client.split().unwrap();
    let SplitConnection {
        receive: server_recv,
        ..
    } = server.split().unwrap();

    // arrange a flight that contains a key-update followed by application data.
    // both the application data and `FlushSender` should be emitted.
    let mut flight = Vec::new();
    client_send
        .refresh_traffic_keys(&mut flight)
        .unwrap();
    client_send
        .write(b"client to server".as_slice().into(), &mut flight)
        .unwrap();
    check_receive_all(
        server_recv,
        flight,
        ExpectData {
            expected: b"client to server",
            then: ExpectFlushSender {
                then: ExpectReadMore,
            },
        },
    );
}

#[test]
fn close_alongside_data() {
    let (mut client, mut server, mut buf) =
        make_pair(KeyType::default(), &super::provider::DEFAULT_PROVIDER);
    buf.handshake(&mut client, &mut server);

    let SplitConnection {
        send: mut client_send,
        ..
    } = client.split().unwrap();
    let SplitConnection {
        receive: server_recv,
        ..
    } = server.split().unwrap();

    let mut flight = Vec::new();
    client_send
        .write(b"client to server".as_slice().into(), &mut flight)
        .unwrap();
    client_send.close(&mut flight).unwrap();
    flight.extend(b"rubbish");

    // receive of appdata does not consume subsequent data
    let (flight, server_recv) = check_receive(
        server_recv,
        flight,
        ExpectData {
            expected: b"client to server",
            then: ExpectReadMore,
        },
    );
    // receive of close_notify also consumes and ignores remainder of buffer
    check_receive_all(server_recv.unwrap(), flight, ExpectCloseNotify);
}

#[test]
fn read_invalid_data_and_send_alert() {
    let (mut client, mut server, mut buf) =
        make_pair(KeyType::default(), &super::provider::DEFAULT_PROVIDER);
    buf.handshake(&mut client, &mut server);

    let SplitConnection { send, receive, .. } = client.split().unwrap();

    let err = receive
        .read(&mut SliceInput::new(&mut [0u8; 5]))
        .err()
        .unwrap();
    assert_eq!(
        err,
        Error::InvalidMessage(InvalidMessage::InvalidContentType)
    );

    buf.client_output.clear();
    send.close(&mut buf.client_output)
        .unwrap();

    buf.server_input
        .read(&mut Cursor::new(&mut buf.client_output))
        .unwrap();
    assert_eq!(
        server
            .read_tls(&mut buf.server_input, &mut buf.server_output)
            .handle_all(&mut Vec::new())
            .err(),
        Some(Error::AlertReceived(AlertDescription::DecodeError))
    );
}

#[test]
fn kernel_conversion_fails_with_pending_send_data() {
    // converting with a queued key-update response is refused: it would be
    // discarded, having already consumed a send sequence number
    let conn = split_server_with_queued_key_update();
    assert_eq!(
        conn.dangerous_into_kernel_connection()
            .err(),
        Some(ApiMisuse::KernelConnectionWithPendingSendData.into())
    );

    // flushing the send half first makes conversion possible
    let SplitConnection {
        send: mut server_send,
        receive: server_recv,
        outputs: server_outputs,
        side_outputs,
    } = split_server_with_queued_key_update();
    let mut flight = Vec::new();
    server_send
        .write(OutboundPlain::new_empty(), &mut flight)
        .unwrap();
    assert!(!flight.is_empty());
    SplitConnection {
        send: server_send,
        receive: server_recv,
        outputs: server_outputs,
        side_outputs,
    }
    .dangerous_into_kernel_connection()
    .unwrap();
}

#[test]
fn writes_announce_exactly_what_they_append() {
    let (mut client, mut server, mut buf) =
        make_pair(KeyType::default(), &super::provider::DEFAULT_PROVIDER);
    buf.handshake(&mut client, &mut server);

    // through an unsplit connection, of a pair of its own
    {
        let (mut client, mut server, mut buf) =
            make_pair(KeyType::default(), &super::provider::DEFAULT_PROVIDER);
        buf.handshake(&mut client, &mut server);
        let mut flight = Announced::default();
        client
            .write(vec![0x5a; 40_000].as_slice().into(), &mut flight)
            .unwrap();
        flight.check();
    }

    let SplitConnection {
        send: mut client_send,
        ..
    } = client.split().unwrap();
    let SplitConnection {
        receive: mut server_recv,
        ..
    } = server.split().unwrap();

    // a record's worth and less, a byte more than one record, and many records
    for len in [1, 100, 16_000, 16_384, 16_385, 100_000] {
        let data = vec![0x5a; len];
        let mut flight = Announced::default();
        client_send
            .write(data.as_slice().into(), &mut flight)
            .unwrap();
        flight.check();

        // and what was appended is what the peer expects
        let mut received = Vec::new();
        let mut chunk = flight.bytes;
        while received.len() < len {
            let (rest, recv) = check_receive(server_recv, chunk, Collect(&mut received));
            chunk = rest;
            server_recv = recv.unwrap();
        }
        assert!(chunk.is_empty());
        assert_eq!(received, data);
    }

    // into a buffer that already holds something
    let mut flight = Announced::default();
    flight
        .bytes
        .extend_from_slice(b"already here");
    client_send
        .write(b"more".as_slice().into(), &mut flight)
        .unwrap();
    flight.check();
    assert!(
        flight
            .bytes
            .starts_with(b"already here")
    );

    let mut flight = Announced::default();
    client_send
        .refresh_traffic_keys(&mut flight)
        .unwrap();
    flight.check();

    let mut flight = Announced::default();
    client_send.close(&mut flight).unwrap();
    flight.check();
}

#[test]
fn queued_key_update_response_is_announced_with_the_data_it_precedes() {
    let SplitConnection {
        send: mut server_send,
        ..
    } = split_server_with_queued_key_update();

    let mut flight = Announced::default();
    server_send
        .write(vec![0x5a; 40_000].as_slice().into(), &mut flight)
        .unwrap();
    flight.check();

    // the response went out, so the next write is of data alone, and shorter
    let mut again = Announced::default();
    server_send
        .write(vec![0x5a; 40_000].as_slice().into(), &mut again)
        .unwrap();
    again.check();
    assert!(again.bytes.len() < flight.bytes.len());
}

/// A [`TlsOutputBuffer`] that checks how it is used: everything appended to it must
/// have been announced by one `reserve()` call, made before the first byte arrived.
#[derive(Default)]
struct Announced {
    bytes: Vec<u8>,
    /// How long `reserve()` calls have said the buffer may become.
    promised: usize,
    /// How long the buffer was when the first of them was made.
    start: Option<usize>,
    /// `reserve()` calls that announced more after bytes had been appended.
    late: usize,
    /// The most by which the buffer outgrew what had been announced.
    unannounced: usize,
}

impl Announced {
    #[track_caller]
    fn check(&self) {
        assert_eq!(self.late, 0, "more was announced after the first byte");
        assert_eq!(self.unannounced, 0, "bytes were appended unannounced");
        assert_eq!(
            self.promised,
            self.bytes.len(),
            "more was announced than appended"
        );
    }

    /// The receive side's invariant: all is announced up front as on the send side, but
    /// it is the ciphertext that is announced and the shorter plaintext that is kept,
    /// so the buffer ends up no longer than was promised.
    #[track_caller]
    fn check_receive(&self) {
        assert_eq!(self.late, 0, "more was announced after the first byte");
        assert_eq!(self.unannounced, 0, "bytes were appended unannounced");
        assert!(
            self.promised >= self.bytes.len(),
            "the buffer outgrew what was announced"
        );
    }

    fn appended(&mut self) {
        let over = self
            .bytes
            .len()
            .saturating_sub(self.promised);
        self.unannounced = self.unannounced.max(over);
    }
}

impl TlsOutputBuffer for Announced {
    fn reserve(&mut self, additional: usize) {
        let start = *self
            .start
            .get_or_insert(self.bytes.len());
        let end = self.bytes.len() + additional;
        if end > self.promised {
            if self.bytes.len() > start {
                self.late += 1;
            }
            self.promised = end;
        }
    }

    fn extend_from_slice(&mut self, bytes: &[u8]) {
        self.bytes.extend_from_slice(bytes);
        self.appended();
    }

    fn grow(&mut self, additional: usize) -> &mut [u8] {
        let start = self.bytes.len();
        self.bytes.resize(start + additional, 0);
        self.appended();
        &mut self.bytes[start..]
    }

    fn len(&self) -> usize {
        self.bytes.len()
    }

    fn tail_mut(&mut self, start: usize) -> &mut [u8] {
        &mut self.bytes[start..]
    }

    fn truncate(&mut self, len: usize) {
        self.bytes.truncate(len);
    }
}

/// A split pair of TLS1.3 connections, or TLS1.2 ones from `provider`.
fn split_pair(
    provider: &CryptoProvider,
) -> (
    SplitConnection<rustls::ClientSide>,
    SplitConnection<ServerSide>,
) {
    let (mut client, mut server, mut buf) = make_pair(KeyType::default(), provider);
    buf.handshake(&mut client, &mut server);
    (client.split().unwrap(), server.split().unwrap())
}

/// Calls `read_into()` on all of `flight`, then drops what it consumed from `flight`.
#[track_caller]
fn read_into_flight<Side: SideData>(
    recv: &mut ReceiveTraffic<Side>,
    flight: &mut Vec<u8>,
    plain: &mut dyn TlsOutputBuffer,
) -> CompactOutcome {
    let mut input = SliceInput::new(flight);
    let outcome = recv
        .read_into(&mut input, plain)
        .unwrap();
    let used = input.into_used();
    flight.drain(..used);
    outcome
}

#[test]
fn read_into_packs_consecutive_records() {
    for provider in [
        super::provider::DEFAULT_PROVIDER,
        super::provider::DEFAULT_TLS12_PROVIDER,
    ] {
        let (client, server) = split_pair(&provider);
        let mut client_send = client.send;
        let mut server_recv = server.receive;

        // the middle piece makes two records
        let big = vec![0x5a; 20_000];
        let pieces: [&[u8]; 3] = [b"one", &big, b"three"];
        let mut flight = Vec::new();
        for piece in pieces {
            client_send
                .write(piece.into(), &mut flight)
                .unwrap();
        }

        // after what the buffer already holds
        let mut plain = Announced::default();
        plain.bytes.extend_from_slice(b"held:");
        let outcome = read_into_flight(&mut server_recv, &mut flight, &mut plain);
        assert_eq!(outcome, CompactOutcome::NeedMore);
        assert!(flight.is_empty(), "every record is taken from the input");
        plain.check_receive();
        assert_eq!(
            plain.bytes,
            [&b"held:"[..], b"one", &big, b"three"].concat()
        );
    }
}

/// A record that is not all there yet is left in the input until the rest comes.
#[test]
fn read_into_waits_for_the_rest_of_a_record() {
    let (client, server) = split_pair(&super::provider::DEFAULT_PROVIDER);
    let mut client_send = client.send;
    let mut server_recv = server.receive;

    let mut flight = Vec::new();
    client_send
        .write(b"first".as_slice().into(), &mut flight)
        .unwrap();
    let first = flight.len();
    client_send
        .write(b"second".as_slice().into(), &mut flight)
        .unwrap();
    let mut rest = flight.split_off(first + 7);

    let mut plain = Vec::new();
    let outcome = read_into_flight(&mut server_recv, &mut flight, &mut plain);
    assert_eq!(outcome, CompactOutcome::NeedMore);
    assert_eq!(plain, b"first");
    assert_eq!(flight.len(), 7, "the start of the second record stays");

    flight.append(&mut rest);
    let outcome = read_into_flight(&mut server_recv, &mut flight, &mut plain);
    assert_eq!(outcome, CompactOutcome::NeedMore);
    assert_eq!(plain, b"firstsecond");
    assert!(flight.is_empty());
}

/// At a handshake message, `read_into()` stops and leaves it for `read()`, which
/// deals with it as it would have anyway; then `read_into()` goes on.
#[test]
fn read_into_defers_at_a_key_update_and_the_normal_path_takes_it() {
    let (client, server) = split_pair(&super::provider::DEFAULT_PROVIDER);
    let mut client_send = client.send;
    let mut server_recv = server.receive;

    let mut flight = Vec::new();
    client_send
        .write(b"before".as_slice().into(), &mut flight)
        .unwrap();
    client_send
        .refresh_traffic_keys(&mut flight)
        .unwrap();
    client_send
        .write(b"after".as_slice().into(), &mut flight)
        .unwrap();

    let mut plain = Vec::new();
    let outcome = read_into_flight(&mut server_recv, &mut flight, &mut plain);
    assert_eq!(outcome, CompactOutcome::Deferred);
    assert_eq!(plain, b"before");

    // `read()` takes the key update, and the data after it
    let server_recv = check_receive_all(
        server_recv,
        flight,
        ExpectData {
            expected: b"after",
            then: ExpectFlushSender {
                then: ExpectReadMore,
            },
        },
    );
    let mut server_recv = server_recv.unwrap();

    // and `read_into()` goes on, under the new keys
    let mut flight = Vec::new();
    client_send
        .write(b"later".as_slice().into(), &mut flight)
        .unwrap();
    let outcome = read_into_flight(&mut server_recv, &mut flight, &mut plain);
    assert_eq!(outcome, CompactOutcome::NeedMore);
    assert_eq!(plain, b"beforelater");
}

/// Application data that comes through `read_into()` counts, as it does through
/// `read()`, towards letting the peer send more key updates: without that, a peer
/// that updates its keys between every write would be cut off after 32.
#[test]
fn read_into_refreshes_the_key_update_budget() {
    let (client, server) = split_pair(&super::provider::DEFAULT_PROVIDER);
    let (mut client_send, mut client_recv) = (client.send, client.receive);
    let (mut server_send, mut server_recv) = (server.send, server.receive);

    let mut plain = Vec::new();
    for round in 0..40 {
        // the key update alone, which `read_into()` leaves for `read()`
        let mut flight = Vec::new();
        client_send
            .refresh_traffic_keys(&mut flight)
            .unwrap();
        assert!(!flight.is_empty(), "round {round}: no key update sent");
        let outcome = read_into_flight(&mut server_recv, &mut flight, &mut plain);
        assert_eq!(outcome, CompactOutcome::Deferred);
        server_recv = check_receive_all(
            server_recv,
            flight,
            ExpectFlushSender {
                then: ExpectReadMore,
            },
        )
        .unwrap();

        // then data, which only `read_into()` sees
        let mut flight = Vec::new();
        client_send
            .write(b"x".as_slice().into(), &mut flight)
            .unwrap();
        let outcome = read_into_flight(&mut server_recv, &mut flight, &mut plain);
        assert_eq!(outcome, CompactOutcome::NeedMore, "round {round}");

        // the server's answer, so that the client may ask again
        client_recv = answer_key_update(&mut server_send, client_recv);
    }
    assert_eq!(plain, vec![b'x'; 40]);
}

/// Sends what `send` has queued, a key update answer, to `recv`, with a byte of data:
/// the receiver of key update answers counts them against the same limit.
#[track_caller]
fn answer_key_update<Side: SideData>(
    send: &mut SendTraffic,
    recv: ReceiveTraffic<Side>,
) -> ReceiveTraffic<Side> {
    let mut flight = Vec::new();
    send.write(b"y".as_slice().into(), &mut flight)
        .unwrap();
    check_receive_all(
        recv,
        flight,
        ExpectData {
            expected: b"y",
            then: ExpectReadMore,
        },
    )
    .unwrap()
}

/// What is decrypted for a record that turns out not to be kept is wiped before it
/// is given back, so it cannot be found in the output buffer afterwards.
#[test]
fn read_into_wipes_what_it_gives_back() {
    let (client, server) = split_pair(&super::provider::DEFAULT_PROVIDER);
    let mut client_send = client.send;
    let mut server_recv = server.receive;

    let mut flight = Vec::new();
    client_send
        .write(b"kept".as_slice().into(), &mut flight)
        .unwrap();
    client_send
        .refresh_traffic_keys(&mut flight)
        .unwrap();

    let mut plain = Remembering::new(0xaa);
    let outcome = read_into_flight(&mut server_recv, &mut flight, &mut plain);
    assert_eq!(outcome, CompactOutcome::Deferred);
    assert_eq!(&plain.bytes[..plain.len], b"kept");

    // The key update was decrypted after "kept", and its record is still there.
    let tried = flight.len() - 5;
    assert!(plain.grown >= 4 + tried);
    assert!(
        plain.bytes[4..4 + tried]
            .iter()
            .all(|&byte| byte == 0),
        "plaintext was left behind: {:?}",
        &plain.bytes[4..4 + tried]
    );
}

/// A [`TlsOutputBuffer`] that keeps the bytes past its length when it is truncated,
/// to show what was written there.
struct Remembering {
    bytes: Vec<u8>,
    len: usize,
    /// How far it ever grew.
    grown: usize,
}

impl Remembering {
    fn new(fill: u8) -> Self {
        Self {
            bytes: vec![fill; 64 * 1024],
            len: 0,
            grown: 0,
        }
    }
}

impl TlsOutputBuffer for Remembering {
    fn reserve(&mut self, _additional: usize) {}

    fn extend_from_slice(&mut self, bytes: &[u8]) {
        self.grow(bytes.len())
            .copy_from_slice(bytes);
    }

    fn grow(&mut self, additional: usize) -> &mut [u8] {
        let start = self.len;
        self.len += additional;
        self.grown = self.grown.max(self.len);
        &mut self.bytes[start..self.len]
    }

    fn len(&self) -> usize {
        self.len
    }

    fn tail_mut(&mut self, start: usize) -> &mut [u8] {
        &mut self.bytes[start..self.len]
    }

    fn truncate(&mut self, len: usize) {
        self.len = self.len.min(len);
    }
}

/// A record that does not authenticate is left for `read()`, which fails on it as
/// it always would; what came before it is kept.
#[test]
fn read_into_leaves_a_bad_record_for_the_normal_path() {
    let (client, server) = split_pair(&super::provider::DEFAULT_PROVIDER);
    let mut client_send = client.send;
    let mut server_recv = server.receive;

    let mut flight = Vec::new();
    client_send
        .write(b"good".as_slice().into(), &mut flight)
        .unwrap();
    client_send
        .write(b"bad".as_slice().into(), &mut flight)
        .unwrap();
    let last = flight.len() - 1;
    flight[last] ^= 1;
    let tampered = flight.clone();

    let mut plain = Vec::new();
    let outcome = read_into_flight(&mut server_recv, &mut flight, &mut plain);
    assert_eq!(outcome, CompactOutcome::Deferred);
    assert_eq!(plain, b"good");
    assert_eq!(flight, tampered[tampered.len() - flight.len()..]);

    let mut input = SliceInput::new(&mut flight);
    assert_eq!(
        server_recv.read(&mut input).err(),
        Some(Error::DecryptError)
    );
}

/// Before the handshake is done, there is nothing for `read_into()` to do, and the
/// input is left as it is.
#[test]
fn read_into_defers_while_handshaking() {
    let (mut client, mut server, mut buf) =
        make_pair(KeyType::default(), &super::provider::DEFAULT_PROVIDER);
    let mut hello = buf.client_output.clone();
    assert!(!hello.is_empty(), "the client sends its hello first");
    let before = hello.clone();

    let mut plain = Vec::new();
    let mut input = SliceInput::new(&mut hello);
    let outcome = server
        .read_into(&mut input, &mut plain)
        .unwrap();
    assert_eq!(outcome, CompactOutcome::Deferred);
    assert!(plain.is_empty());
    assert_eq!(input.slice_mut(), &before[..]);
    assert_eq!(input.into_used(), 0);

    // and the handshake goes ahead on the normal path
    buf.handshake(&mut client, &mut server);
}

/// Early data is not application data of the connection proper, and goes through
/// the early data path even once the server has the keys to decrypt it.
#[test]
fn read_into_leaves_early_data_to_the_early_data_path() {
    let provider = super::provider::DEFAULT_PROVIDER;
    let mut client_config = make_client_config(KeyType::default(), &provider);
    client_config.enable_early_data = true;
    client_config.resumption = Resumption::store(Arc::new(ClientStorage::new()));
    let client_config = Arc::new(client_config);
    let mut server_config = make_server_config(KeyType::default(), &provider);
    server_config.max_early_data_size = 1234;
    let server_config = Arc::new(server_config);

    // a full handshake, for a session to resume
    let (mut client, mut server, mut buf) =
        make_pair_for_arc_configs(&client_config, &server_config);
    buf.handshake(&mut client, &mut server);

    let (mut client, mut server, mut buf) =
        make_pair_for_arc_configs(&client_config, &server_config);
    client
        .early_data()
        .expect("early data is available on resumption")
        .write(b"early".as_slice().into(), &mut buf.client_output)
        .unwrap();

    // The server takes the hello, and any change_cipher_spec after it, alone: it then
    // has the early data key, and an early data record is next in its input.
    let mut front = 0;
    while buf.client_output[front] != 23 {
        front += 5 + usize::from(u16::from_be_bytes([
            buf.client_output[front + 3],
            buf.client_output[front + 4],
        ]));
    }
    let mut rest = buf.client_output.split_off(front);
    let mut server_output = Vec::new();
    let mut input = SliceInput::new(&mut buf.client_output);
    server
        .read_tls(&mut input, &mut server_output)
        .handle_all(&mut Vec::new())
        .unwrap();
    assert_eq!(input.into_used(), front);
    assert_eq!(rest[0], 23, "an application data record is next");

    let before = rest.clone();
    let mut plain = Vec::new();
    let mut input = SliceInput::new(&mut rest);
    let outcome = server
        .read_into(&mut input, &mut plain)
        .unwrap();
    assert_eq!(outcome, CompactOutcome::Deferred);
    assert!(plain.is_empty());
    assert_eq!(input.into_used(), 0);
    assert_eq!(rest, before);

    let mut early = Vec::new();
    let mut input = SliceInput::new(&mut rest);
    let mut handler = server.read_tls(&mut input, &mut server_output);
    while let Some(result) = handler.next_early_data() {
        early.extend_from_slice(result.unwrap().bytes());
    }
    handler
        .handle_all(&mut Vec::new())
        .unwrap();
    assert_eq!(early, b"early");
}

/// `Connection::read_into()` works as the split one does.
#[test]
fn connection_read_into_packs_and_defers() {
    let (mut client, mut server, mut buf) =
        make_pair(KeyType::default(), &super::provider::DEFAULT_PROVIDER);
    buf.handshake(&mut client, &mut server);

    let mut flight = Vec::new();
    client
        .write(b"one".as_slice().into(), &mut flight)
        .unwrap();
    client
        .write(b"two".as_slice().into(), &mut flight)
        .unwrap();
    client
        .refresh_traffic_keys(&mut flight)
        .unwrap();
    client
        .write(b"three".as_slice().into(), &mut flight)
        .unwrap();

    let mut plain = Vec::new();
    let mut input = SliceInput::new(&mut flight);
    assert_eq!(
        server
            .read_into(&mut input, &mut plain)
            .unwrap(),
        CompactOutcome::Deferred
    );
    let used = input.into_used();
    flight.drain(..used);
    assert_eq!(plain, b"onetwo");

    let mut rest = Vec::new();
    let mut tls = Vec::new();
    server
        .read_tls(&mut SliceInput::new(&mut flight), &mut tls)
        .handle_all(&mut rest)
        .unwrap();
    assert_eq!(rest, b"three");
}

/// Appends received data to a `Vec`, whatever state follows it.
struct Collect<'a>(&'a mut Vec<u8>);

impl ConsumeReceiveState for Collect<'_> {
    fn consume<'a, Side: SideData>(
        &mut self,
        state: ReceiveTrafficState<'a, Side>,
    ) -> Option<ReceiveTraffic<Side>> {
        match state {
            ReceiveTrafficState::Available(mut received) => {
                self.0
                    .extend_from_slice(received.data());
                match received.into_next() {
                    ReceiveTrafficState::ReadMore(recv) => Some(recv),
                    other => panic!("unexpected state after data: got {other:?}"),
                }
            }
            ReceiveTrafficState::ReadMore(recv) => Some(recv),
            other => panic!("unexpected state for Collect: got {other:?}"),
        }
    }
}

/// Handshake a pair, then deliver a `key_update` request to the server's
/// receive half.
///
/// This queues an encrypted response on the server's send half, awaiting the
/// next send-side operation.
fn split_server_with_queued_key_update() -> SplitConnection<ServerSide> {
    let mut server_config =
        make_server_config(KeyType::default(), &super::provider::DEFAULT_PROVIDER);
    server_config.enable_secret_extraction = true;
    let (mut client, mut server, mut buf) = make_pair_for_configs(
        make_client_config(KeyType::default(), &super::provider::DEFAULT_PROVIDER),
        server_config,
    );
    buf.handshake(&mut client, &mut server);

    let SplitConnection {
        send: mut client_send,
        ..
    } = client.split().unwrap();
    let SplitConnection {
        send: server_send,
        receive: server_recv,
        outputs: server_outputs,
        side_outputs,
    } = server.split().unwrap();

    let mut flight = Vec::new();
    client_send
        .refresh_traffic_keys(&mut flight)
        .unwrap();
    let server_recv = check_receive_all(
        server_recv,
        flight,
        ExpectFlushSender {
            then: ExpectReadMore,
        },
    )
    .unwrap();

    SplitConnection {
        send: server_send,
        receive: server_recv,
        outputs: server_outputs,
        side_outputs,
    }
}

#[track_caller]
fn check_receive<Side: SideData>(
    recv: ReceiveTraffic<Side>,
    mut chunk: Vec<u8>,
    mut consume_state: impl ConsumeReceiveState,
) -> (Vec<u8>, Option<ReceiveTraffic<Side>>) {
    let mut inp = SliceInput::new(&mut chunk);
    let recv = consume_state.consume(dbg!(recv.read(&mut inp).unwrap()));
    let used = inp.into_used();
    chunk.drain(..used);
    (chunk, recv)
}

#[track_caller]
fn check_receive_all<Side: SideData>(
    recv: ReceiveTraffic<Side>,
    mut chunk: Vec<u8>,
    mut consume_state: impl ConsumeReceiveState,
) -> Option<ReceiveTraffic<Side>> {
    let mut inp = SliceInput::new(&mut chunk);
    let recv = consume_state.consume(dbg!(recv.read(&mut inp).unwrap()));
    assert_eq!(inp.into_used(), chunk.len());
    recv
}

trait ConsumeReceiveState {
    fn consume<'a, Side: SideData>(
        &mut self,
        state: ReceiveTrafficState<'a, Side>,
    ) -> Option<ReceiveTraffic<Side>>;
}

struct ExpectData<'a, T: ConsumeReceiveState> {
    expected: &'a [u8],
    then: T,
}

impl<T: ConsumeReceiveState> ConsumeReceiveState for ExpectData<'_, T> {
    fn consume<'a, Side: SideData>(
        &mut self,
        state: ReceiveTrafficState<'a, Side>,
    ) -> Option<ReceiveTraffic<Side>> {
        match state {
            ReceiveTrafficState::Available(mut received) => {
                assert_eq!(received.data(), self.expected);
                self.then.consume(received.into_next())
            }
            other => panic!("unexpected state for ExpectData: got {other:?}"),
        }
    }
}

struct ExpectFlushSender<T: ConsumeReceiveState> {
    then: T,
}

impl<T: ConsumeReceiveState> ConsumeReceiveState for ExpectFlushSender<T> {
    fn consume<'a, Side: SideData>(
        &mut self,
        state: ReceiveTrafficState<'a, Side>,
    ) -> Option<ReceiveTraffic<Side>> {
        match state {
            ReceiveTrafficState::FlushSender(service_sender) => self
                .then
                .consume(service_sender.into_next()),
            other => panic!("unexpected state for ExpectFlushSender: got {other:?}"),
        }
    }
}

struct ExpectReadMore;

impl ConsumeReceiveState for ExpectReadMore {
    fn consume<'a, Side: SideData>(
        &mut self,
        state: ReceiveTrafficState<'a, Side>,
    ) -> Option<ReceiveTraffic<Side>> {
        match state {
            ReceiveTrafficState::ReadMore(receive_traffic) => Some(receive_traffic),
            other => panic!("unexpected state for ExpectReadMore: got {other:?}"),
        }
    }
}

struct ExpectCloseNotify;

impl ConsumeReceiveState for ExpectCloseNotify {
    fn consume<'a, Side: SideData>(
        &mut self,
        state: ReceiveTrafficState<'a, Side>,
    ) -> Option<ReceiveTraffic<Side>> {
        match state {
            ReceiveTrafficState::CloseNotify => None,
            other => panic!("unexpected state for ExpectCloseNotify: got {other:?}"),
        }
    }
}
