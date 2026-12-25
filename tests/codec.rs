use bare_mq::codec::{
    Decode, DecodeError, Decoder, MAX_PACKET_BYTES, PacketType, decode_utf8,
    decode_variable_integer,
};

#[path = "support/codec.rs"]
mod fixtures;

fn assert_packet(decoder: &mut Decoder, input: &mut &[u8], wire: &[u8]) {
    let Decode::Packet(frame) = decoder.decode(input) else {
        panic!("expected complete frame")
    };
    let header_bytes = usize::from(frame.header.encoded_bytes());
    assert_eq!(frame.header.packet_type() as u8, wire[0] >> 4);
    assert_eq!(frame.header.flags(), wire[0] & 15);
    assert_eq!(frame.header.packet_bytes() as usize, wire.len());
    assert_eq!(frame.body, &wire[header_bytes..]);
    assert_eq!(frame.header.remaining_bytes() as usize, frame.body.len());
}

#[test]
fn codec_every_fixture_split_and_one_byte_fragment() {
    for wire in fixtures::corpus() {
        for split in 0..wire.len() {
            let mut decoder = Decoder::new(65536).unwrap();
            let mut first = &wire[..split];
            assert_eq!(decoder.decode(&mut first), Decode::NeedMore);
            assert!(first.is_empty());
            let mut rest = &wire[split..];
            assert_packet(&mut decoder, &mut rest, &wire);
            assert!(rest.is_empty());
            assert_eq!(decoder.finish(), Ok(()));
        }
        let mut decoder = Decoder::new(65536).unwrap();
        for (index, byte) in wire.iter().enumerate() {
            let mut fragment = std::slice::from_ref(byte);
            if index + 1 == wire.len() {
                assert_packet(&mut decoder, &mut fragment, &wire);
            } else {
                assert_eq!(decoder.decode(&mut fragment), Decode::NeedMore);
            }
            assert!(fragment.is_empty());
        }
    }
}

#[test]
fn codec_coalesced_frames_preserve_unconsumed_suffix() {
    let corpus = fixtures::corpus();
    let bytes: Vec<_> = corpus.iter().flatten().copied().collect();
    let mut input = bytes.as_slice();
    let mut decoder = Decoder::new(65536).unwrap();
    for wire in &corpus {
        let before = input.len();
        assert_packet(&mut decoder, &mut input, wire);
        assert_eq!(input.len(), before - wire.len());
    }
    assert!(input.is_empty());
    assert_eq!(decoder.decode(&mut input), Decode::NeedMore);
    assert_eq!(decoder.finish(), Ok(()));
}

#[test]
fn codec_every_fixed_header_byte() {
    for first in 0..=u8::MAX {
        let packet_type = first >> 4;
        // Explicit list independent of the production bit tests.
        let valid_publish = [0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x3a, 0x3b, 0x3c, 0x3d];
        let valid_fixed = [
            0x10, 0x20, 0x40, 0x50, 0x62, 0x70, 0x82, 0x90, 0xa2, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0,
        ];
        let mut decoder = Decoder::new(16).unwrap();
        let bytes = [first, 0];
        let mut input = bytes.as_slice();
        if valid_publish.contains(&first) || valid_fixed.contains(&first) {
            assert_packet(&mut decoder, &mut input, &bytes);
        } else {
            let error = if packet_type == 0 {
                DecodeError::InvalidPacketType
            } else {
                DecodeError::InvalidFlags
            };
            assert_eq!(
                decoder.decode(&mut input),
                Decode::Error(error),
                "{first:02x}"
            );
            assert_eq!(input, &[0]);
            assert_eq!(decoder.allocated_bytes(), 0);
        }
    }
}

#[test]
fn codec_variable_integer_boundaries_and_minimality() {
    for value in [0, 1, 127, 128, 16383, 16384, 2097151, 2097152, 268435455] {
        let bytes = fixtures::variable_integer(value);
        for split in 0..bytes.len() {
            assert_eq!(decode_variable_integer(&bytes[..split]), Ok(None));
        }
        assert_eq!(
            decode_variable_integer(&bytes),
            Ok(Some((value, bytes.len())))
        );
        let mut suffix = bytes.clone();
        suffix.extend_from_slice(&[0xff; 8]);
        assert_eq!(
            decode_variable_integer(&suffix),
            Ok(Some((value, bytes.len())))
        );
    }
    for bytes in [
        &[0x80, 0][..],
        &[0xff, 0],
        &[0x80, 0x80, 0],
        &[0x80, 0x80, 0x80, 0],
        &[0xff, 0xff, 0xff, 0xff],
        &[0x80, 0x80, 0x80, 0x80, 0],
    ] {
        assert_eq!(
            decode_variable_integer(bytes),
            Err(DecodeError::MalformedVariableInteger)
        );
        let mut wire = vec![0x30];
        wire.extend_from_slice(bytes);
        let mut decoder = Decoder::new(MAX_PACKET_BYTES).unwrap();
        assert_eq!(
            decoder.decode(&mut wire.as_slice()),
            Decode::Error(DecodeError::MalformedVariableInteger)
        );
        assert_eq!(decoder.allocated_bytes(), 0);
    }
}

#[test]
fn codec_packet_limit_includes_header_and_rejects_before_allocation() {
    let wire = fixtures::packet(0x30, &vec![1; 65532]);
    assert_eq!(wire.len(), 65536);
    let mut exact = Decoder::new(65536).unwrap();
    assert_packet(&mut exact, &mut wire.as_slice(), &wire);
    let mut small = Decoder::new(65535).unwrap();
    let mut input = wire.as_slice();
    assert_eq!(
        small.decode(&mut input),
        Decode::Error(DecodeError::PacketTooLarge)
    );
    assert_eq!(input.len(), 65532);
    assert_eq!(small.allocated_bytes(), 0);
    let before = input;
    assert_eq!(
        small.decode(&mut input),
        Decode::Error(DecodeError::PacketTooLarge)
    );
    assert_eq!(input, before);
    assert_eq!(small.finish(), Err(DecodeError::PacketTooLarge));
    let mut huge = Decoder::new(65536).unwrap();
    assert_eq!(
        huge.decode(&mut &[0x30, 0xff, 0xff, 0xff, 0x7f][..]),
        Decode::Error(DecodeError::PacketTooLarge)
    );
    assert_eq!(huge.allocated_bytes(), 0);
}

#[test]
fn codec_malformed_and_oversized_headers_fail_across_every_split() {
    for (wire, error) in [
        (&[0x30, 0x80, 0][..], DecodeError::MalformedVariableInteger),
        (
            &[0x30, 0xff, 0xff, 0xff, 0xff][..],
            DecodeError::MalformedVariableInteger,
        ),
        (&[0x30, 0x80, 0x80, 4][..], DecodeError::PacketTooLarge),
    ] {
        for split in 0..wire.len() {
            let mut decoder = Decoder::new(65536).unwrap();
            assert_eq!(decoder.decode(&mut &wire[..split]), Decode::NeedMore);
            assert_eq!(decoder.decode(&mut &wire[split..]), Decode::Error(error));
            assert_eq!(decoder.allocated_bytes(), 0);
        }
    }
}

#[test]
fn codec_fragmented_and_coalesced_stream_at_every_split() {
    let corpus = fixtures::corpus();
    let bytes: Vec<_> = corpus.iter().flatten().copied().collect();
    for split in 0..=bytes.len() {
        let mut decoder = Decoder::new(65536).unwrap();
        let mut packets = Vec::new();
        for fragment in [&bytes[..split], &bytes[split..]] {
            let mut input = fragment;
            while !input.is_empty() {
                match decoder.decode(&mut input) {
                    Decode::Packet(frame) => {
                        packets.push(fixtures::packet(
                            ((frame.header.packet_type() as u8) << 4) | frame.header.flags(),
                            frame.body,
                        ));
                    }
                    Decode::NeedMore => assert!(input.is_empty()),
                    Decode::Error(error) => panic!("unexpected framing error: {error}"),
                }
            }
        }
        assert_eq!(packets, corpus);
        assert_eq!(decoder.finish(), Ok(()));
    }
}

#[test]
fn codec_idle_and_header_only_do_not_allocate_and_body_storage_is_reused() {
    let mut decoder = Decoder::new(65536).unwrap();
    assert_eq!(decoder.allocated_bytes(), 0);
    assert_eq!(decoder.decode(&mut &[][..]), Decode::NeedMore);
    let wire = fixtures::packet(0x30, &vec![7; 1000]);
    assert_eq!(decoder.decode(&mut &wire[..3]), Decode::NeedMore);
    assert_eq!(decoder.allocated_bytes(), 0);
    assert_eq!(decoder.buffered_bytes(), 3);
    let mut allocation_changes = 0;
    let mut previous = 0;
    for (index, byte) in wire[3..].iter().enumerate() {
        let mut input = std::slice::from_ref(byte);
        if index == 999 {
            assert_packet(&mut decoder, &mut input, &wire);
        } else {
            assert_eq!(decoder.decode(&mut input), Decode::NeedMore);
        }
        if decoder.allocated_bytes() != previous {
            allocation_changes += 1;
        }
        previous = decoder.allocated_bytes();
    }
    assert!(
        allocation_changes <= 3,
        "one-byte fragments must not reallocate per byte"
    );
    let capacity = decoder.allocated_bytes();
    assert_packet(&mut decoder, &mut &[0xc0, 0][..], &[0xc0, 0]);
    assert_eq!(decoder.allocated_bytes(), capacity);
}

#[test]
fn codec_eof_distinguishes_idle_complete_and_truncated_packets() {
    assert_eq!(Decoder::new(128).unwrap().finish(), Ok(()));
    let wire = fixtures::packet(0x30, &[0, 1, b'a', 0, b'x']);
    for split in 1..wire.len() {
        let mut decoder = Decoder::new(128).unwrap();
        assert_eq!(decoder.decode(&mut &wire[..split]), Decode::NeedMore);
        assert_eq!(decoder.finish(), Err(DecodeError::TruncatedPacket));
        let mut remainder = &wire[split..];
        assert_eq!(
            decoder.decode(&mut remainder),
            Decode::Error(DecodeError::TruncatedPacket)
        );
        assert_eq!(remainder, &wire[split..]);
    }
    let mut decoder = Decoder::new(128).unwrap();
    assert_packet(&mut decoder, &mut wire.as_slice(), &wire);
    assert_eq!(decoder.finish(), Ok(()));
}

#[test]
fn codec_utf8_boundaries_fragmentation_and_bom_preservation() {
    for value in [
        "",
        "topic/a",
        "温度/🌡",
        "\u{feff}name",
        "a\u{feff}b",
        "\u{1}\u{ffff}",
    ] {
        let wire = fixtures::utf8(value.as_bytes());
        for split in 0..wire.len() {
            assert_eq!(decode_utf8(&wire[..split], 65535), Ok(None));
        }
        assert_eq!(decode_utf8(&wire, 65535), Ok(Some((value, wire.len()))));
        let mut suffix = wire.clone();
        suffix.push(255);
        assert_eq!(decode_utf8(&suffix, 65535), Ok(Some((value, wire.len()))));
    }
    let largest = "x".repeat(65535);
    let wire = fixtures::utf8(largest.as_bytes());
    assert_eq!(
        decode_utf8(&wire, 65535),
        Ok(Some((largest.as_str(), 65537)))
    );
    assert_eq!(
        decode_utf8(&wire[..2], 65534),
        Err(DecodeError::FieldTooLarge)
    );
    assert_eq!(decode_utf8(&[0, 0], 0), Ok(Some(("", 2))));
}

#[test]
fn codec_utf8_rejects_null_overlong_surrogates_and_out_of_range_values() {
    assert_eq!(
        decode_utf8(&fixtures::utf8(b"a\0b"), 256),
        Err(DecodeError::NullCharacter)
    );
    for bytes in [
        &[0x80][..],
        &[0xc0, 0x80],
        &[0xed, 0xa0, 0x80],
        &[0xed, 0xbf, 0xbf],
        &[0xf4, 0x90, 0x80, 0x80],
        &[0xf5, 0x80, 0x80, 0x80],
        &[0xe2, 0x82],
        &[0xff],
    ] {
        assert_eq!(
            decode_utf8(&fixtures::utf8(bytes), 256),
            Err(DecodeError::InvalidUtf8)
        );
    }
}

#[test]
fn codec_configuration_and_wire_maximum() {
    for limit in [0, 1, MAX_PACKET_BYTES + 1] {
        assert!(Decoder::new(limit).is_err());
    }
    let mut decoder = Decoder::new(2).unwrap();
    assert_packet(&mut decoder, &mut &[0xc0, 0][..], &[0xc0, 0]);
    let mut largest = Decoder::new(MAX_PACKET_BYTES).unwrap();
    assert_eq!(
        largest.decode(&mut &[0x30, 0xff, 0xff, 0xff, 0x7f][..]),
        Decode::NeedMore
    );
    assert_eq!(largest.allocated_bytes(), 0);
    // Recognizing a packet type does not claim profile support for its protocol behavior.
    let mut qos2 = Decoder::new(16).unwrap();
    let Decode::Packet(frame) = qos2.decode(&mut &[0x62, 0][..]) else {
        panic!("framing failed")
    };
    assert_eq!(frame.header.packet_type(), PacketType::Pubrel);
}

#[test]
fn codec_arbitrary_byte_streams_remain_bounded_and_do_not_panic() {
    let mut random = 0x1234_5678_u32;
    for _ in 0..10_000 {
        let mut bytes = [0_u8; 256];
        for byte in &mut bytes {
            random ^= random << 13;
            random ^= random >> 17;
            random ^= random << 5;
            *byte = random as u8;
        }
        let mut decoder = Decoder::new(128).unwrap();
        for chunk in bytes.chunks(1 + usize::from(bytes[0] % 17)) {
            let mut input = chunk;
            // Each successful packet consumes >=2 bytes overall; one call may complete old input.
            for _ in 0..=chunk.len() {
                match decoder.decode(&mut input) {
                    Decode::Packet(frame) => assert!(frame.header.packet_bytes() <= 128),
                    Decode::NeedMore => {
                        assert!(input.is_empty());
                        break;
                    }
                    Decode::Error(_) => break,
                }
                if input.is_empty() {
                    break;
                }
            }
            assert!(decoder.buffered_bytes() <= 128);
        }
        let _ = decoder.finish();
        let _ = decode_variable_integer(&bytes);
        let _ = decode_utf8(&bytes, 128);
    }
}
