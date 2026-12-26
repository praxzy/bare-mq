use bare_mq::codec::{Decode, Decoder};
use bare_mq::config::Limits;
use bare_mq::protocol::{self, ConnectProperties, Reason, Reply};

#[path = "support/protocol.rs"]
mod fixture;

fn parse(wire: &[u8]) -> Result<ConnectProperties, Reason> {
    let mut decoder = Decoder::new(65536).unwrap();
    let Decode::Packet(frame) = decoder.decode(&mut &wire[..]) else {
        panic!("fixture framing")
    };
    protocol::parse_connect(frame, &Limits::default())
        .map(|connect| connect.properties)
        .map_err(|error| error.reason)
}

#[test]
fn protocol_connect_valid_defaults_and_all_flags() {
    assert_eq!(
        parse(&fixture::connect(2, b"client", &[], &[])),
        Ok(ConnectProperties::default())
    );
    for flags in 0..=u8::MAX {
        let mut tail = Vec::new();
        if flags & 4 != 0 {
            tail.extend(fixture::will(&[], b"status", b"offline"));
        }
        if flags & 128 != 0 {
            tail.extend(fixture::field(b"user"));
        }
        if flags & 64 != 0 {
            tail.extend(fixture::field(&[0xff, 0, 0xff]));
        }
        let malformed =
            flags & 1 != 0 || (flags >> 3) & 3 == 3 || (flags & 4 == 0 && flags & 0x38 != 0);
        let result = parse(&fixture::connect(flags, b"client", &[], &tail));
        if malformed {
            assert_eq!(result, Err(Reason::MalformedPacket), "flags {flags:02x}");
        } else if (flags >> 3) & 3 == 2 {
            assert_eq!(result, Err(Reason::QosNotSupported));
        } else {
            assert!(result.is_ok(), "flags {flags:02x}: {result:?}");
        }
    }
}

#[test]
fn protocol_connect_properties_are_validated_and_preserved() {
    let properties = [
        0x11, 0, 0, 0, 60, 0x21, 0, 7, 0x27, 0, 0, 2, 0, 0x22, 0, 9, 0x19, 1, 0x17, 0, 0x26, 0, 1,
        b'a', 0, 1, b'b', 0x26, 0, 1, b'a', 0, 1, b'c',
    ];
    let result = parse(&fixture::connect(0, b"client", &properties, &[])).unwrap();
    assert_eq!(result.session_expiry_seconds, 60);
    assert_eq!(result.receive_maximum, 7);
    assert_eq!(result.maximum_packet_bytes, 512);
    assert_eq!(result.topic_alias_maximum, 9);
    assert!(result.request_response_information);
    assert!(!result.request_problem_information);
}

#[test]
fn protocol_duplicate_singletons_illegal_properties_and_ranges() {
    for single in [
        vec![0x11, 0, 0, 0, 0],
        vec![0x21, 0, 1],
        vec![0x27, 0, 0, 1, 0],
        vec![0x22, 0, 0],
        vec![0x19, 0],
        vec![0x17, 1],
        vec![0x15, 0, 1, b'm'],
        vec![0x16, 0, 0],
    ] {
        let mut properties = single.clone();
        properties.extend(single);
        assert_eq!(
            parse(&fixture::connect(2, b"a", &properties, &[])),
            Err(Reason::ProtocolError)
        );
    }
    for properties in [
        &[0x21, 0, 0][..],
        &[0x27, 0, 0, 0, 0],
        &[0x19, 2],
        &[0x17, 255],
        &[0x24, 1],
        &[0x18, 0, 0, 0, 0],
        &[0x16, 0, 0],
        &[0x7f],
        &[0xff, 1],
    ] {
        assert_eq!(
            parse(&fixture::connect(2, b"a", properties, &[])),
            Err(Reason::ProtocolError)
        );
    }
    for properties in [&[0x11, 0][..], &[0x26, 0, 1, 0xff, 0, 0], &[0x80, 0]] {
        assert_eq!(
            parse(&fixture::connect(2, b"a", properties, &[])),
            Err(Reason::MalformedPacket)
        );
    }
}

#[test]
fn protocol_enhanced_auth_is_rejected_after_peer_limit_is_known() {
    let properties = [0x16, 0, 1, 0xff, 0x15, 0, 1, b'm', 0x27, 0, 0, 0, 5];
    let wire = fixture::connect(2, b"a", &properties, &[]);
    let mut decoder = Decoder::new(65536).unwrap();
    let Decode::Packet(frame) = decoder.decode(&mut wire.as_slice()) else {
        panic!()
    };
    let error = protocol::parse_connect(frame, &Limits::default()).unwrap_err();
    assert_eq!(error.reason, Reason::BadAuthenticationMethod);
    assert!(error.connack_allowed);
    assert_eq!(error.peer_packet_bytes, Some(5));
}

#[test]
fn protocol_connect_version_name_client_ids_and_trailing_data() {
    let wire = fixture::connect(2, b"client", &[], &[]);
    let mut wrong_version = wire.clone();
    wrong_version[8] = 4;
    assert_eq!(parse(&wrong_version), Err(Reason::UnsupportedVersion));
    let mut wrong_name = wire.clone();
    wrong_name[4] = b'X';
    assert_eq!(parse(&wrong_name), Err(Reason::ProtocolError));
    assert!(parse(&fixture::connect(0, b"", &[], &[])).is_ok());
    assert!(parse(&fixture::connect(2, "客户".as_bytes(), &[], &[])).is_ok());
    assert_eq!(
        parse(&fixture::connect(2, &[b'a'; 257], &[], &[])),
        Err(Reason::ClientIdInvalid)
    );
    assert_eq!(
        parse(&fixture::connect(2, b"a\0b", &[], &[])),
        Err(Reason::MalformedPacket)
    );
    assert_eq!(
        parse(&fixture::connect(2, b"a", &[], &[0])),
        Err(Reason::MalformedPacket)
    );
    // Reframe each truncated body so the protocol parser, not just framing, sees the truncation.
    for end in 0..wire.len() - 2 {
        assert!(parse(&fixture::packet(0x10, &wire[2..2 + end])).is_err());
    }
}

#[test]
fn protocol_will_properties_payload_and_topic_checks() {
    let properties = [
        0x18, 0, 0, 0, 10, 0x01, 1, 0x02, 0, 0, 0, 30, 0x03, 0, 1, b't', 0x08, 0, 1, b'r', 0x09, 0,
        1, 255, 0x26, 0, 0, 0, 0, 0x26, 0, 0, 0, 0,
    ];
    let will = fixture::will(&properties, b"status", b"offline");
    let wire = fixture::connect(0x2e, b"a", &[], &will);
    let mut decoder = Decoder::new(65536).unwrap();
    let Decode::Packet(frame) = decoder.decode(&mut wire.as_slice()) else {
        panic!()
    };
    let parsed = protocol::parse_connect(frame, &Limits::default()).unwrap();
    let parsed_will = parsed.will.unwrap();
    assert_eq!(parsed_will.qos, 1);
    assert!(parsed_will.retain);
    assert_eq!(parsed_will.delay_seconds, 10);
    assert_eq!(parsed_will.encoded, will);
    for topic in [&b""[..], b"a/+", b"a/#"] {
        assert_eq!(
            parse(&fixture::connect(
                6,
                b"a",
                &[],
                &fixture::will(&[], topic, b"x")
            )),
            Err(Reason::TopicNameInvalid)
        );
    }
    assert_eq!(
        parse(&fixture::connect(
            6,
            b"a",
            &[],
            &fixture::will(&[1, 1], b"a", &[255])
        )),
        Err(Reason::PayloadFormatInvalid)
    );
    for props in [
        &[0x18, 0, 0, 0, 1, 0x18, 0, 0, 0, 2][..],
        &[0x21, 0, 1],
        &[1, 2],
    ] {
        assert_eq!(
            parse(&fixture::connect(
                6,
                b"a",
                &[],
                &fixture::will(props, b"a", b"x")
            )),
            Err(Reason::ProtocolError)
        );
    }
}

#[test]
fn protocol_connack_capabilities_have_exact_wire_encoding() {
    let limits = Limits::default();
    let reply = Reply::connack(&limits, None, false).unwrap();
    assert_eq!(
        reply.as_bytes(),
        &[
            0x20, 29, 0, 0, 26, 0x11, 0, 0, 0, 0, 0x21, 0, 32, 0x24, 1, 0x27, 0, 1, 0, 0, 0x22, 0,
            0, 0x25, 1, 0x28, 1, 0x29, 0, 0x2a, 0
        ]
    );
    let assigned = Reply::connack(&limits, Some("abc"), false).unwrap();
    assert_eq!(&assigned.as_bytes()[31..], &[0x12, 0, 3, b'a', b'b', b'c']);
    assert!(Reply::connack(&limits, Some("bad/id"), false).is_none());
    assert!(Reply::connack(&limits, Some(""), false).is_none());
    assert!(Reply::refusal(Reason::SessionTakenOver).is_none());
    assert!(Reply::disconnect(Reason::UnsupportedVersion).is_none());
    assert_eq!(
        Reply::refusal(Reason::BadAuthenticationMethod)
            .unwrap()
            .as_bytes(),
        &[0x20, 3, 0, 0x8c, 0]
    );
    assert_eq!(Reply::ping().as_bytes(), &[0xd0, 0]);
}

fn disconnect(body: &[u8], original: u32) -> Result<protocol::Disconnect, Reason> {
    let wire = fixture::packet(0xe0, body);
    let mut decoder = Decoder::new(65536).unwrap();
    let Decode::Packet(frame) = decoder.decode(&mut wire.as_slice()) else {
        panic!()
    };
    protocol::parse_disconnect(frame, original).map_err(|error| error.reason)
}

#[test]
fn protocol_disconnect_reasons_properties_and_expiry_edges() {
    for reason in 0..=255 {
        let valid = [
            0, 4, 0x80, 0x81, 0x82, 0x83, 0x90, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99,
        ]
        .contains(&reason);
        assert_eq!(
            disconnect(&[reason], 0).is_ok(),
            valid,
            "reason {reason:02x}"
        );
    }
    assert_eq!(disconnect(&[], 0).unwrap().reason, 0);
    let nonzero = [0, 5, 0x11, 0, 0, 0, 5];
    assert_eq!(disconnect(&nonzero, 0), Err(Reason::ProtocolError));
    assert_eq!(
        disconnect(&nonzero, 60).unwrap().session_expiry_seconds,
        Some(5)
    );
    assert_eq!(
        disconnect(&[0, 5, 0x11, 0, 0, 0, 0], 0)
            .unwrap()
            .session_expiry_seconds,
        Some(0)
    );
    assert_eq!(disconnect(&[0, 0, 0], 0), Err(Reason::MalformedPacket));
    assert_eq!(disconnect(&[0, 2, 0x24, 1], 0), Err(Reason::ProtocolError));
}

#[test]
fn protocol_ping_rejects_payload_and_connect_malformed_corpus_has_no_panics() {
    let mut decoder = Decoder::new(65536).unwrap();
    let Decode::Packet(frame) = decoder.decode(&mut &[0xc0, 1, 0][..]) else {
        panic!()
    };
    assert_eq!(
        protocol::parse_ping(frame).unwrap_err().reason,
        Reason::MalformedPacket
    );
    let base = fixture::connect(2, b"client", &[], &[]);
    for index in 0..base.len() - 2 {
        for byte in 0..=255 {
            let mut body = base[2..].to_vec();
            body[index] = byte;
            let _ = parse(&fixture::packet(0x10, &body));
        }
    }
}
