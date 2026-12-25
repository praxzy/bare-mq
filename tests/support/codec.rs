// Independent fixture construction; no production encoder/decoder helpers.
pub fn variable_integer(mut value: u32) -> Vec<u8> {
    assert!(value <= 268_435_455);
    let mut bytes = Vec::new();
    loop {
        let digit = (value % 128) as u8;
        value /= 128;
        bytes.push(digit | if value == 0 { 0 } else { 128 });
        if value == 0 {
            return bytes;
        }
    }
}

pub fn packet(first: u8, body: &[u8]) -> Vec<u8> {
    let mut result = vec![first];
    result.extend(variable_integer(u32::try_from(body.len()).unwrap()));
    result.extend_from_slice(body);
    result
}

pub fn utf8(bytes: &[u8]) -> Vec<u8> {
    let mut result = u16::try_from(bytes.len()).unwrap().to_be_bytes().to_vec();
    result.extend_from_slice(bytes);
    result
}

pub fn corpus() -> Vec<Vec<u8>> {
    vec![
        // MQTT 5 CONNECT, clean start, no properties, one-byte client ID.
        packet(
            0x10,
            &[0, 4, b'M', b'Q', b'T', b'T', 5, 2, 0, 30, 0, 0, 1, b'a'],
        ),
        packet(0x20, &[0, 0, 0]),
        packet(0x30, &[0, 1, b't', 0, b'x']),
        packet(0x32, &[0, 1, b't', 0, 1, 0, b'x']),
        packet(0x40, &[0, 1]),
        packet(0x82, &[0, 1, 0, 0, 1, b'#', 1]),
        packet(0xa2, &[0, 1, 0, 0, 1, b'#']),
        packet(0xc0, &[]),
        packet(0xd0, &[]),
        packet(0xe0, &[]),
        packet(0xf0, &[]),
        // Bodies are opaque to framing; these fixtures stress length boundaries.
        packet(0x30, &[0x55; 127]),
        packet(0x30, &[0x55; 128]),
        packet(0x30, &[0x55; 256]),
    ]
}
