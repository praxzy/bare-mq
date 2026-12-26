use bare_mq::codec::{Decode, Decoder};
use bare_mq::config::Limits;
use bare_mq::core::ConnectionId;
use bare_mq::protocol::Reason;
use bare_mq::session::{Action, Deferred, Outcome, Phase, SessionCore};

#[path = "support/protocol.rs"]
mod fixture;

fn engine(connections: u32, effects: u16) -> SessionCore {
    SessionCore::new(
        Limits {
            connections,
            ..Limits::default()
        },
        effects,
    )
    .unwrap()
}

fn accept(engine: &mut SessionCore, request: u64) -> ConnectionId {
    assert_eq!(engine.connected(request).unwrap(), Outcome::Applied);
    let Some(Action::Admitted {
        request_id,
        connection,
    }) = engine.pop_action()
    else {
        panic!()
    };
    assert_eq!(request_id, request);
    connection
}

fn packet(engine: &mut SessionCore, connection: ConnectionId, wire: &[u8]) -> Outcome {
    let mut decoder = Decoder::new(65536).unwrap();
    let Decode::Packet(frame) = decoder.decode(&mut &wire[..]) else {
        panic!("invalid fixture")
    };
    engine.packet(connection, frame).unwrap()
}

fn login(engine: &mut SessionCore, connection: ConnectionId, id: &[u8]) -> Vec<u8> {
    assert_eq!(
        packet(engine, connection, &fixture::connect(2, id, &[], &[])),
        Outcome::Applied
    );
    let Some(Action::Send { reply, .. }) = engine.pop_action() else {
        panic!("missing CONNACK")
    };
    reply.as_bytes().to_vec()
}

fn close_action(engine: &mut SessionCore) -> (ConnectionId, u64, Option<Vec<u8>>, Option<Reason>) {
    let Some(Action::Close {
        connection,
        effect_id,
        reply,
        reason,
    }) = engine.pop_action()
    else {
        panic!("expected close")
    };
    (
        connection,
        effect_id,
        reply.map(|reply| reply.as_bytes().to_vec()),
        reason,
    )
}

#[test]
fn session_assigned_ids_are_unique_and_returned_in_connack() {
    let mut engine = engine(3, 1);
    let first = accept(&mut engine, 1);
    // A client may explicitly choose a generated-looking name; generation skips collisions.
    login(&mut engine, first, b"bm00000000000000000001");
    for request in 2..=3 {
        let connection = accept(&mut engine, request);
        let bytes = login(&mut engine, connection, b"");
        let id = engine.client_id(connection).unwrap();
        assert_eq!(id, format!("bm{request:020}"));
        assert_eq!(&bytes[34..], id.as_bytes());
        assert_eq!(bytes[2], 0); // Session Present.
        assert_eq!(engine.phase(connection), Some(Phase::Active));
        assert_eq!(engine.keep_alive_seconds(connection), Some(30));
    }
    engine.assert_invariants();
}

#[test]
fn session_connect_ping_disconnect_and_reconnect_has_no_stored_session() {
    let mut engine = engine(1, 2);
    let connection = accept(&mut engine, 1);
    login(&mut engine, connection, b"client");
    assert_eq!(
        packet(&mut engine, connection, &[0xc0, 0]),
        Outcome::Applied
    );
    let Some(Action::Send { reply, .. }) = engine.pop_action() else {
        panic!()
    };
    assert_eq!(reply.as_bytes(), &[0xd0, 0]);
    packet(&mut engine, connection, &[0xe0, 0]);
    let (_, effect, reply, reason) = close_action(&mut engine);
    assert!(reply.is_none());
    assert!(reason.is_none());
    assert_eq!(engine.closed(connection, effect).unwrap(), Outcome::Applied);
    let replacement = accept(&mut engine, 2);
    assert_ne!(connection.generation, replacement.generation);
    packet(
        &mut engine,
        replacement,
        &fixture::connect(0, b"client", &[], &[]),
    );
    let Some(Action::Send { reply, .. }) = engine.pop_action() else {
        panic!()
    };
    assert_eq!(reply.as_bytes()[2], 0);
    assert_eq!(engine.clean_start(replacement), Some(false));
    engine.assert_invariants();
}

#[test]
fn session_connect_first_duplicate_connect_and_invalid_ping() {
    let mut engine = engine(1, 1);
    let first = accept(&mut engine, 1);
    packet(&mut engine, first, &[0xc0, 0]);
    let (_, effect, reply, reason) = close_action(&mut engine);
    assert!(reply.is_none());
    assert_eq!(reason, Some(Reason::ProtocolError));
    engine.closed(first, effect).unwrap();
    let second = accept(&mut engine, 2);
    login(&mut engine, second, b"a");
    packet(&mut engine, second, &fixture::connect(2, b"a", &[], &[]));
    let (_, effect, reply, reason) = close_action(&mut engine);
    assert_eq!(reason, Some(Reason::ProtocolError));
    assert_eq!(reply.unwrap(), [0xe0, 2, 0x82, 0]);
    engine.closed(second, effect).unwrap();
    let third = accept(&mut engine, 3);
    login(&mut engine, third, b"a");
    packet(&mut engine, third, &[0xc0, 1, 0]);
    assert_eq!(close_action(&mut engine).3, Some(Reason::MalformedPacket));
}

#[test]
fn session_preconnect_timeout_is_exact_and_scan_resumes_under_pressure() {
    let limits = Limits {
        connections: 3,
        timer_expirations_per_turn: 1,
        ..Limits::default()
    };
    let mut engine = SessionCore::new(limits, 1).unwrap();
    let first = accept(&mut engine, 1);
    let second = accept(&mut engine, 2);
    let third = accept(&mut engine, 3);
    engine.tick(4999).unwrap();
    for _ in 0..3 {
        engine.poll_timeouts().unwrap();
    }
    assert_eq!(engine.pending_actions(), 0);
    engine.tick(5000).unwrap();
    assert_eq!(engine.poll_timeouts().unwrap(), Outcome::Applied);
    assert_eq!(engine.poll_timeouts().unwrap(), Outcome::Yield);
    assert_eq!(engine.phase(second), Some(Phase::AwaitConnect));
    for expected in [first, second, third] {
        let (connection, effect, reply, _) = close_action(&mut engine);
        assert_eq!(connection, expected);
        assert!(reply.is_none());
        engine.closed(connection, effect).unwrap();
        engine.poll_timeouts().unwrap();
    }
    assert_eq!(engine.live_connections(), 0);
    engine.assert_invariants();
}

#[test]
fn session_late_connect_cannot_bypass_deadline_and_active_connections_do_not_expire() {
    let mut engine = engine(2, 1);
    let active = accept(&mut engine, 1);
    login(&mut engine, active, b"a");
    let late = accept(&mut engine, 2);
    engine.tick(5000).unwrap();
    packet(&mut engine, late, &fixture::connect(2, b"b", &[], &[]));
    assert!(close_action(&mut engine).2.is_none());
    engine.poll_timeouts().unwrap();
    assert_eq!(engine.phase(active), Some(Phase::Active));
    assert!(engine.tick(4999).is_err());
}

#[test]
fn session_full_control_queue_yields_before_admission_and_connect_mutation() {
    let mut engine = engine(1, 1);
    engine.connected(1).unwrap();
    assert_eq!(engine.connected(2).unwrap(), Outcome::Yield);
    assert_eq!(engine.live_connections(), 1);
    let Some(Action::Admitted { connection, .. }) = engine.pop_action() else {
        panic!()
    };
    engine.connected(2).unwrap(); // Rejected admission fills the control queue.
    let wire = fixture::connect(2, b"", &[], &[]);
    assert_eq!(packet(&mut engine, connection, &wire), Outcome::Yield);
    assert_eq!(engine.phase(connection), Some(Phase::AwaitConnect));
    assert!(engine.client_id(connection).is_none());
    engine.pop_action();
    assert_eq!(packet(&mut engine, connection, &wire), Outcome::Applied);
    assert_eq!(engine.client_id(connection), Some("bm00000000000000000001"));
    engine.assert_invariants();
}

#[test]
fn session_stale_generations_and_wrong_close_ids_cannot_release_reused_slots() {
    let mut engine = engine(1, 1);
    let old = accept(&mut engine, 1);
    login(&mut engine, old, b"a");
    packet(&mut engine, old, &[0xe0, 0]);
    let (_, effect, _, _) = close_action(&mut engine);
    assert_eq!(engine.closed(old, effect + 1).unwrap(), Outcome::Ignored);
    assert_eq!(engine.live_connections(), 1);
    engine.closed(old, effect).unwrap();
    let current = accept(&mut engine, 2);
    login(&mut engine, current, b"a");
    assert_eq!(packet(&mut engine, old, &[0xc0, 0]), Outcome::Ignored);
    assert_eq!(engine.disconnected(old).unwrap(), Outcome::Ignored);
    assert_eq!(engine.closed(old, effect).unwrap(), Outcome::Ignored);
    assert_eq!(engine.phase(current), Some(Phase::Active));
    engine.assert_invariants();
}

#[test]
fn session_peer_packet_limit_applies_to_success_and_failure_connack() {
    for (maximum, enhanced_auth, expected_reply) in [
        (30, false, false),
        (31, false, true),
        (4, true, false),
        (5, true, true),
    ] {
        let mut engine = engine(1, 1);
        let connection = accept(&mut engine, 1);
        let mut properties = vec![0x27, 0, 0, 0, maximum];
        if enhanced_auth {
            properties.extend([0x15, 0, 1, b'm']);
        }
        packet(
            &mut engine,
            connection,
            &fixture::connect(2, b"a", &properties, &[]),
        );
        match engine.pop_action().unwrap() {
            Action::Send { reply, .. } => {
                assert!(!enhanced_auth);
                assert!(expected_reply);
                assert!(reply.as_bytes().len() <= usize::from(maximum));
            }
            Action::Close { reply, reason, .. } => {
                assert_eq!(reply.is_some(), expected_reply);
                assert_eq!(
                    reason,
                    Some(if enhanced_auth {
                        Reason::BadAuthenticationMethod
                    } else {
                        Reason::PacketTooLarge
                    })
                );
                if let Some(reply) = reply {
                    assert!(reply.as_bytes().len() <= usize::from(maximum));
                }
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}

#[test]
fn session_unsupported_version_closes_without_assuming_mqtt5_response_layout() {
    let mut engine = engine(1, 1);
    let connection = accept(&mut engine, 1);
    let mut wire = fixture::connect(2, b"a", &[], &[]);
    wire[8] = 4;
    packet(&mut engine, connection, &wire);
    let (_, _, reply, reason) = close_action(&mut engine);
    assert_eq!(reason, Some(Reason::UnsupportedVersion));
    assert!(reply.is_none());
    assert_eq!(
        packet(&mut engine, connection, &[0xc0, 0]),
        Outcome::Ignored
    );
}

#[test]
fn session_active_takeover_is_explicitly_pending_for_both_clean_start_values() {
    for flags in [0, 2] {
        let mut engine = engine(2, 1);
        let old = accept(&mut engine, 1);
        login(&mut engine, old, b"shared");
        let new = accept(&mut engine, 2);
        assert_eq!(
            packet(
                &mut engine,
                new,
                &fixture::connect(flags, b"shared", &[], &[])
            ),
            Outcome::Deferred(Deferred::Takeover)
        );
        assert_eq!(
            engine.pop_action(),
            Some(Action::TakeoverPending {
                incumbent: old,
                replacement: new
            })
        );
        assert_eq!(engine.phase(old), Some(Phase::Active));
        assert_eq!(engine.phase(new), Some(Phase::PendingTakeover));
        assert_eq!(engine.pending_incumbent(new), Some(old));
        assert_eq!(engine.clean_start(new), Some(flags == 2));
        assert_eq!(
            packet(&mut engine, new, &[0xc0, 0]),
            Outcome::Deferred(Deferred::Takeover)
        );
        engine.tick(5000).unwrap();
        engine.poll_timeouts().unwrap();
        let (connection, effect, reply, _) = close_action(&mut engine);
        assert_eq!(connection, new);
        assert!(reply.is_none());
        engine.closed(new, effect).unwrap();
        engine.assert_invariants();
        assert_eq!(engine.phase(old), Some(Phase::Active));
    }
}

#[test]
fn session_will_is_retained_charged_and_suppressed_only_on_normal_disconnect() {
    for reason in [0, 4, 0x80] {
        let mut engine = engine(1, 1);
        let connection = accept(&mut engine, 1);
        let will = fixture::will(&[0x18, 0, 0, 0, 5], b"status", b"offline");
        packet(
            &mut engine,
            connection,
            &fixture::connect(0x2e, b"a", &[], &will),
        );
        engine.pop_action();
        assert_eq!(
            engine.stored_will(connection),
            Some((will.as_slice(), 1, true))
        );
        assert!(engine.charged_will_bytes() >= will.len() as u64);
        packet(&mut engine, connection, &fixture::packet(0xe0, &[reason]));
        let (_, effect, _, _) = close_action(&mut engine);
        if reason == 0 {
            assert_eq!(engine.closed(connection, effect).unwrap(), Outcome::Applied);
            assert_eq!(engine.charged_will_bytes(), 0);
        } else {
            assert_eq!(
                engine.closed(connection, effect).unwrap(),
                Outcome::Deferred(Deferred::Will)
            );
            assert_eq!(engine.live_connections(), 1);
        }
        engine.assert_invariants();
    }
}

#[test]
fn session_disconnect_expiry_edge_is_not_silently_rewritten() {
    for requested in [0, 60] {
        let mut engine = engine(1, 1);
        let connection = accept(&mut engine, 1);
        packet(
            &mut engine,
            connection,
            &fixture::connect(2, b"a", &[0x11, 0, 0, 0, requested], &[]),
        );
        engine.pop_action();
        packet(&mut engine, connection, &[0xe0, 7, 0, 5, 0x11, 0, 0, 0, 5]);
        let (_, effect, reply, reason) = close_action(&mut engine);
        if requested == 0 {
            assert_eq!(reason, Some(Reason::ProtocolError));
            assert_eq!(reply.unwrap(), [0xe0, 2, 0x82, 0]);
            assert_eq!(engine.closed(connection, effect).unwrap(), Outcome::Applied);
        } else {
            assert!(reply.is_none());
            assert!(reason.is_none());
            assert_eq!(
                engine.closed(connection, effect).unwrap(),
                Outcome::Deferred(Deferred::DisconnectExpiry)
            );
            assert_eq!(engine.live_connections(), 1);
        }
    }
}

#[test]
fn session_connect_fragmentation_and_seeded_slot_reuse_use_the_same_logic() {
    let mut engine = engine(1, 2);
    for seed in 0..100_u64 {
        let connection = accept(&mut engine, seed);
        let wire = fixture::connect(2, b"client", &[], &[]);
        let mut decoder = Decoder::new(65536).unwrap();
        for fragment in wire.chunks(1 + seed as usize % wire.len()) {
            match decoder.decode(&mut &fragment[..]) {
                Decode::NeedMore => {}
                Decode::Packet(frame) => {
                    assert_eq!(engine.packet(connection, frame).unwrap(), Outcome::Applied)
                }
                Decode::Error(error) => panic!("{error}"),
            }
        }
        assert!(matches!(engine.pop_action(), Some(Action::Send { .. })));
        packet(&mut engine, connection, &[0xc0, 0]);
        engine.pop_action();
        engine.disconnected(connection).unwrap();
        assert_eq!(engine.live_connections(), 0);
        engine.assert_invariants();
    }
}

#[test]
fn session_will_budget_rejection_and_inbound_packet_limit() {
    let limits = Limits {
        connections: 1,
        payload_bytes_global: 8,
        retained_bytes: 8,
        ..Limits::default()
    };
    let mut limited = SessionCore::new(limits, 1).unwrap();
    let connection = accept(&mut limited, 1);
    let will = fixture::will(&[], b"status", b"offline");
    packet(
        &mut limited,
        connection,
        &fixture::connect(6, b"a", &[], &will),
    );
    let (_, effect, reply, reason) = close_action(&mut limited);
    assert_eq!(reason, Some(Reason::QuotaExceeded));
    assert_eq!(reply.unwrap(), [0x20, 3, 0, 0x97, 0]);
    assert_eq!(limited.charged_will_bytes(), 0);
    limited.closed(connection, effect).unwrap();
    limited.assert_invariants();

    let limits = Limits {
        connections: 1,
        packet_bytes: 64,
        topic_bytes: 32,
        ..Limits::default()
    };
    let mut limited = SessionCore::new(limits, 1).unwrap();
    let connection = accept(&mut limited, 1);
    packet(
        &mut limited,
        connection,
        &fixture::connect(2, &[b'a'; 70], &[], &[]),
    );
    let (_, _, reply, reason) = close_action(&mut limited);
    assert_eq!(reason, Some(Reason::PacketTooLarge));
    assert!(reply.is_none());
    let unknown = ConnectionId {
        slot: u32::MAX,
        generation: u64::MAX,
    };
    assert_eq!(packet(&mut limited, unknown, &[0xc0, 0]), Outcome::Ignored);
    assert_eq!(limited.disconnected(unknown).unwrap(), Outcome::Ignored);
    limited.assert_invariants();
}

#[test]
fn session_abrupt_close_preserves_will_until_lifecycle_finalization() {
    let mut engine = engine(1, 1);
    let connection = accept(&mut engine, 1);
    let will = fixture::will(&[], b"a", b"x");
    packet(
        &mut engine,
        connection,
        &fixture::connect(6, b"a", &[], &will),
    );
    engine.pop_action();
    for _ in 0..2 {
        assert_eq!(
            engine.disconnected(connection).unwrap(),
            Outcome::Deferred(Deferred::Will)
        );
    }
    assert_eq!(engine.phase(connection), Some(Phase::Closing));
    assert_eq!(
        packet(&mut engine, connection, &[0xc0, 0]),
        Outcome::Ignored
    );
    assert_eq!(engine.stored_will(connection).unwrap().0, will);
    engine.assert_invariants();
}
