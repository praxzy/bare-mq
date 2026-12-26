pub fn variable(mut value: usize) -> Vec<u8> {
    assert!(value <= 268_435_455);
    let mut output = Vec::new();
    loop {
        let digit = (value % 128) as u8;
        value /= 128;
        output.push(digit | if value == 0 { 0 } else { 128 });
        if value == 0 {
            return output;
        }
    }
}

pub fn packet(first: u8, body: &[u8]) -> Vec<u8> {
    let mut output = vec![first];
    output.extend(variable(body.len()));
    output.extend_from_slice(body);
    output
}

pub fn field(bytes: &[u8]) -> Vec<u8> {
    let mut output = u16::try_from(bytes.len()).unwrap().to_be_bytes().to_vec();
    output.extend_from_slice(bytes);
    output
}

pub fn connect(flags: u8, id: &[u8], properties: &[u8], tail: &[u8]) -> Vec<u8> {
    let mut body = vec![0, 4, b'M', b'Q', b'T', b'T', 5, flags, 0, 30];
    body.extend(variable(properties.len()));
    body.extend_from_slice(properties);
    body.extend(field(id));
    body.extend_from_slice(tail);
    packet(0x10, &body)
}

pub fn will(properties: &[u8], topic: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut output = variable(properties.len());
    output.extend_from_slice(properties);
    output.extend(field(topic));
    output.extend(field(payload));
    output
}
