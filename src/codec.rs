//! Incremental MQTT 5 framing, not packet/session validation.
//! One decoder belongs to one byte stream. Errors are terminal; discard the decoder.

use crate::config::ConfigError;
use std::fmt;

pub const MAX_REMAINING_LENGTH: u32 = 268_435_455;
pub const MAX_PACKET_BYTES: u32 = MAX_REMAINING_LENGTH + 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PacketType {
    Connect = 1,
    Connack = 2,
    Publish = 3,
    Puback = 4,
    Pubrec = 5,
    Pubrel = 6,
    Pubcomp = 7,
    Subscribe = 8,
    Suback = 9,
    Unsubscribe = 10,
    Unsuback = 11,
    Pingreq = 12,
    Pingresp = 13,
    Disconnect = 14,
    Auth = 15,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    InvalidPacketType,
    InvalidFlags,
    MalformedVariableInteger,
    PacketTooLarge,
    FieldTooLarge,
    InvalidUtf8,
    NullCharacter,
    AllocationFailed,
    TruncatedPacket,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidPacketType => "reserved MQTT packet type",
            Self::InvalidFlags => "invalid MQTT fixed-header flags",
            Self::MalformedVariableInteger => "malformed or non-minimal variable byte integer",
            Self::PacketTooLarge => "packet exceeds configured byte limit",
            Self::FieldTooLarge => "UTF-8 field exceeds configured byte limit",
            Self::InvalidUtf8 => "invalid UTF-8 encoding",
            Self::NullCharacter => "MQTT UTF-8 field contains U+0000",
            Self::AllocationFailed => "cannot reserve packet body storage",
            Self::TruncatedPacket => "stream ended inside an MQTT packet",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for DecodeError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FixedHeader {
    packet_type: PacketType,
    flags: u8,
    remaining_bytes: u32,
    encoded_bytes: u8,
}

impl FixedHeader {
    pub fn packet_bytes(self) -> u32 {
        // Construction validates this sum before exposing the header.
        u32::from(self.encoded_bytes) + self.remaining_bytes
    }

    pub fn packet_type(self) -> PacketType {
        self.packet_type
    }
    pub fn flags(self) -> u8 {
        self.flags
    }
    pub fn remaining_bytes(self) -> u32 {
        self.remaining_bytes
    }
    pub fn encoded_bytes(self) -> u8 {
        self.encoded_bytes
    }
}

/// Borrow lasts until the next mutable decoder operation. Body is still unvalidated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frame<'a> {
    pub header: FixedHeader,
    pub body: &'a [u8],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decode<'a> {
    NeedMore,
    Packet(Frame<'a>),
    Error(DecodeError),
}

pub struct Decoder {
    max_packet_bytes: u32,
    header_bytes: [u8; 5],
    header_len: u8,
    header: Option<FixedHeader>,
    body: Vec<u8>,
    complete: bool,
    failed: Option<DecodeError>,
}

impl Decoder {
    /// The limit covers fixed header plus body. Construction performs no heap allocation.
    pub fn new(max_packet_bytes: u32) -> Result<Self, ConfigError> {
        if !(2..=MAX_PACKET_BYTES).contains(&max_packet_bytes) {
            return Err(ConfigError("packet byte limit outside MQTT framing range"));
        }
        usize::try_from(max_packet_bytes)
            .map_err(|_| ConfigError("packet byte limit does not fit platform"))?;
        Ok(Self {
            max_packet_bytes,
            header_bytes: [0; 5],
            header_len: 0,
            header: None,
            body: Vec::new(),
            complete: false,
            failed: None,
        })
    }

    /// Consumes at most one packet, advancing input only over bytes consumed.
    /// NeedMore consumes the supplied fragment. A complete frame never consumes its successor.
    /// On error, stop processing this stream; subsequent calls return the same error untouched.
    pub fn decode(&mut self, input: &mut &[u8]) -> Decode<'_> {
        if let Some(error) = self.failed {
            return Decode::Error(error);
        }
        if self.complete {
            self.header_len = 0;
            self.header = None;
            self.body.clear();
            self.complete = false;
        }
        match self.read_header(input) {
            Ok(false) => return Decode::NeedMore,
            Err(error) => {
                self.failed = Some(error);
                return Decode::Error(error);
            }
            Ok(true) => {}
        }
        let Some(header) = self.header else {
            unreachable!("header was validated")
        };
        if let Err(error) = self.read_body(input, header.remaining_bytes as usize) {
            self.failed = Some(error);
            return Decode::Error(error);
        }
        if self.body.len() < header.remaining_bytes as usize {
            return Decode::NeedMore;
        }
        assert_eq!(self.body.len(), header.remaining_bytes as usize);
        assert!(header.packet_bytes() <= self.max_packet_bytes);
        self.complete = true;
        Decode::Packet(Frame {
            header,
            body: &self.body,
        })
    }

    /// Call when the adapter observes EOF. No missing bytes are interpreted as an empty packet.
    pub fn finish(&mut self) -> Result<(), DecodeError> {
        if let Some(error) = self.failed {
            return Err(error);
        }
        if !self.complete && self.header_len != 0 {
            self.failed = Some(DecodeError::TruncatedPacket);
            return Err(DecodeError::TruncatedPacket);
        }
        Ok(())
    }

    /// Actual reserved body storage for future global accounting, including retained capacity.
    pub fn allocated_bytes(&self) -> usize {
        self.body.capacity()
    }

    pub fn buffered_bytes(&self) -> usize {
        usize::from(self.header_len) + self.body.len()
    }

    fn read_header(&mut self, input: &mut &[u8]) -> Result<bool, DecodeError> {
        if self.header.is_some() {
            return Ok(true);
        }
        // Five fixed-header bytes maximum; a fourth continuation bit always errors below.
        for _ in 0..5 {
            let Some((&byte, rest)) = input.split_first() else {
                return Ok(false);
            };
            assert!(self.header_len < 5);
            self.header_bytes[usize::from(self.header_len)] = byte;
            self.header_len += 1;
            *input = rest;
            let packet_type = validate_first_byte(self.header_bytes[0])?;
            if let Some((remaining_bytes, length_bytes)) =
                decode_variable_integer(&self.header_bytes[1..usize::from(self.header_len)])?
            {
                let encoded_bytes = 1 + length_bytes as u8;
                let total = remaining_bytes
                    .checked_add(u32::from(encoded_bytes))
                    .ok_or(DecodeError::PacketTooLarge)?;
                if total > self.max_packet_bytes {
                    return Err(DecodeError::PacketTooLarge);
                }
                self.header = Some(FixedHeader {
                    packet_type,
                    flags: self.header_bytes[0] & 0x0f,
                    remaining_bytes,
                    encoded_bytes,
                });
                return Ok(true);
            }
        }
        unreachable!("variable integer decoder rejects headers exceeding five bytes")
    }

    fn read_body(&mut self, input: &mut &[u8], remaining_bytes: usize) -> Result<(), DecodeError> {
        assert!(self.body.len() <= remaining_bytes);
        let count = input.len().min(remaining_bytes - self.body.len());
        // Grow only for received bytes; a large advertised length alone allocates nothing.
        let required = self
            .body
            .len()
            .checked_add(count)
            .ok_or(DecodeError::PacketTooLarge)?;
        if required > self.body.capacity() {
            // Geometric, capped growth avoids quadratic reallocations for one-byte fragments.
            let target = required
                .max(self.body.capacity().saturating_mul(2).max(256))
                .min(remaining_bytes);
            self.body
                .try_reserve_exact(target - self.body.len())
                .map_err(|_| DecodeError::AllocationFailed)?;
        }
        self.body.extend_from_slice(&input[..count]);
        *input = &input[count..];
        assert!(self.body.len() <= remaining_bytes);
        Ok(())
    }
}

fn validate_first_byte(byte: u8) -> Result<PacketType, DecodeError> {
    let packet_type = match byte >> 4 {
        1 => PacketType::Connect,
        2 => PacketType::Connack,
        3 => PacketType::Publish,
        4 => PacketType::Puback,
        5 => PacketType::Pubrec,
        6 => PacketType::Pubrel,
        7 => PacketType::Pubcomp,
        8 => PacketType::Subscribe,
        9 => PacketType::Suback,
        10 => PacketType::Unsubscribe,
        11 => PacketType::Unsuback,
        12 => PacketType::Pingreq,
        13 => PacketType::Pingresp,
        14 => PacketType::Disconnect,
        15 => PacketType::Auth,
        _ => return Err(DecodeError::InvalidPacketType),
    };
    let flags = byte & 0x0f;
    let valid = match packet_type {
        PacketType::Publish => {
            let qos = (flags >> 1) & 3;
            qos != 3 && (qos != 0 || flags & 8 == 0)
        }
        PacketType::Pubrel | PacketType::Subscribe | PacketType::Unsubscribe => flags == 2,
        _ => flags == 0,
    };
    if !valid {
        return Err(DecodeError::InvalidFlags);
    }
    Ok(packet_type)
}

/// Returns (value, consumed bytes), None for incomplete input, or a terminal malformed error.
/// MQTT 5 requires minimal encodings; at most four bytes are inspected.
pub fn decode_variable_integer(input: &[u8]) -> Result<Option<(u32, usize)>, DecodeError> {
    let mut value = 0_u32;
    for index in 0..4 {
        let Some(&byte) = input.get(index) else {
            return Ok(None);
        };
        value |= u32::from(byte & 0x7f) << (7 * index);
        if byte & 0x80 == 0 {
            if index != 0 && byte == 0 {
                return Err(DecodeError::MalformedVariableInteger);
            }
            assert!(value <= MAX_REMAINING_LENGTH);
            return Ok(Some((value, index + 1)));
        }
    }
    Err(DecodeError::MalformedVariableInteger)
}

/// Decode a two-byte-length-prefixed MQTT UTF-8 field without allocating.
/// Enforces well-formed UTF-8 and no U+0000; preserves BOM and accepts optional
/// SHOULD-NOT control/noncharacter code points. Field-specific rules belong to protocol code.
pub fn decode_utf8(input: &[u8], max_bytes: u16) -> Result<Option<(&str, usize)>, DecodeError> {
    let Some(prefix) = input.get(..2) else {
        return Ok(None);
    };
    let length = u16::from_be_bytes([prefix[0], prefix[1]]);
    if length > max_bytes {
        return Err(DecodeError::FieldTooLarge);
    }
    let end = 2_usize
        .checked_add(usize::from(length))
        .ok_or(DecodeError::FieldTooLarge)?;
    let Some(bytes) = input.get(2..end) else {
        return Ok(None);
    };
    let value = std::str::from_utf8(bytes).map_err(|_| DecodeError::InvalidUtf8)?;
    if bytes.contains(&0) {
        return Err(DecodeError::NullCharacter);
    }
    Ok(Some((value, end)))
}
