//! MQTT 5 connection packets. Parsing is bounded by the configured packet cap.
mod properties;
mod wire;

use crate::codec::{Frame, MAX_PACKET_BYTES, PacketType};
use crate::config::Limits;
use properties::{connect_properties, disconnect_properties, will_properties};
use wire::Reader;
pub use wire::Reply;

pub const MAX_CLIENT_ID_BYTES: u16 = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Reason {
    Success = 0,
    MalformedPacket = 0x81,
    ProtocolError = 0x82,
    ImplementationSpecific = 0x83,
    UnsupportedVersion = 0x84,
    ClientIdInvalid = 0x85,
    ServerBusy = 0x89,
    BadAuthenticationMethod = 0x8c,
    SessionTakenOver = 0x8e,
    TopicNameInvalid = 0x90,
    PacketTooLarge = 0x95,
    QuotaExceeded = 0x97,
    PayloadFormatInvalid = 0x99,
    QosNotSupported = 0x9b,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProtocolError {
    pub reason: Reason,
    /// Only true once a syntactically valid protocol name and version have been read.
    pub connack_allowed: bool,
    /// None means the peer's limit could not safely be established: close without a reply.
    pub peer_packet_bytes: Option<u32>,
}

impl ProtocolError {
    fn new(reason: Reason) -> Self {
        Self {
            reason,
            connack_allowed: false,
            peer_packet_bytes: None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectProperties {
    pub session_expiry_seconds: u32,
    pub receive_maximum: u16,
    pub maximum_packet_bytes: u32,
    pub topic_alias_maximum: u16,
    pub request_response_information: bool,
    pub request_problem_information: bool,
    pub enhanced_auth: bool,
}

impl Default for ConnectProperties {
    fn default() -> Self {
        Self {
            session_expiry_seconds: 0,
            receive_maximum: u16::MAX,
            maximum_packet_bytes: MAX_PACKET_BYTES,
            topic_alias_maximum: 0,
            request_response_information: false,
            request_problem_information: true,
            enhanced_auth: false,
        }
    }
}

/// Original encoded Will fields preserve application property order for later routing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Will<'a> {
    pub qos: u8,
    pub retain: bool,
    pub delay_seconds: u32,
    pub topic: &'a str,
    pub payload: &'a [u8],
    pub encoded: &'a [u8],
}

/// Credentials are validated but deliberately not retained: authentication is out of scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Connect<'a> {
    pub client_id: &'a str,
    pub clean_start: bool,
    pub keep_alive_seconds: u16,
    pub properties: ConnectProperties,
    pub will: Option<Will<'a>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Disconnect {
    pub reason: u8,
    pub session_expiry_seconds: Option<u32>,
}

pub fn parse_connect<'a>(frame: Frame<'a>, limits: &Limits) -> Result<Connect<'a>, ProtocolError> {
    if frame.header.packet_type() != PacketType::Connect {
        return Err(ProtocolError::new(Reason::ProtocolError));
    }
    check_frame(frame, limits.packet_bytes)?;
    let mut reader = Reader::new(frame.body);
    if reader.binary()? != b"MQTT" {
        return Err(ProtocolError::new(Reason::ProtocolError));
    }
    if reader.byte()? != 5 {
        return Err(ProtocolError::new(Reason::UnsupportedVersion));
    }
    let flags = reader.byte()?;
    validate_connect_flags(flags)?;
    let keep_alive_seconds = reader.u16()?;
    let properties = connect_properties(reader.section()?)?;
    let result = connect_payload(&mut reader, flags, keep_alive_seconds, properties, limits);
    result.map_err(|mut error| {
        error.connack_allowed = true;
        error.peer_packet_bytes = Some(properties.maximum_packet_bytes);
        error
    })
}

fn validate_connect_flags(flags: u8) -> Result<(), ProtocolError> {
    let will = flags & 4 != 0;
    let qos = (flags >> 3) & 3;
    if flags & 1 != 0 || qos == 3 || (!will && flags & 0x38 != 0) {
        return Err(ProtocolError::new(Reason::MalformedPacket));
    }
    Ok(())
}

fn connect_payload<'a>(
    reader: &mut Reader<'a>,
    flags: u8,
    keep_alive_seconds: u16,
    properties: ConnectProperties,
    limits: &Limits,
) -> Result<Connect<'a>, ProtocolError> {
    let client_id = reader.utf8()?;
    if client_id.len() > usize::from(MAX_CLIENT_ID_BYTES) {
        return Err(ProtocolError::new(Reason::ClientIdInvalid));
    }
    let will = if flags & 4 != 0 {
        Some(parse_will(reader, flags, limits)?)
    } else {
        None
    };
    if flags & 0x80 != 0 {
        reader.utf8()?;
    }
    if flags & 0x40 != 0 {
        reader.binary()?;
    }
    reader.end()?;
    if properties.enhanced_auth {
        return Err(ProtocolError::new(Reason::BadAuthenticationMethod));
    }
    if will.is_some_and(|will| will.qos > 1) {
        return Err(ProtocolError::new(Reason::QosNotSupported));
    }
    Ok(Connect {
        client_id,
        clean_start: flags & 2 != 0,
        keep_alive_seconds,
        properties,
        will,
    })
}

fn parse_will<'a>(
    reader: &mut Reader<'a>,
    flags: u8,
    limits: &Limits,
) -> Result<Will<'a>, ProtocolError> {
    let start = reader.remaining();
    let (delay_seconds, utf8_payload) = will_properties(reader.section()?, limits)?;
    let topic = reader.utf8()?;
    validate_topic(topic, limits)?;
    let payload = reader.binary()?;
    if utf8_payload && std::str::from_utf8(payload).is_err() {
        return Err(ProtocolError::new(Reason::PayloadFormatInvalid));
    }
    let consumed = start.len() - reader.remaining().len();
    Ok(Will {
        qos: (flags >> 3) & 3,
        retain: flags & 0x20 != 0,
        delay_seconds,
        topic,
        payload,
        encoded: &start[..consumed],
    })
}

fn validate_topic(topic: &str, limits: &Limits) -> Result<(), ProtocolError> {
    if topic.is_empty()
        || topic.len() > usize::from(limits.topic_bytes)
        || topic.contains(['+', '#'])
        || topic.bytes().filter(|&byte| byte == b'/').count() + 1 > usize::from(limits.topic_levels)
    {
        return Err(ProtocolError::new(Reason::TopicNameInvalid));
    }
    Ok(())
}

pub fn parse_ping(frame: Frame<'_>) -> Result<(), ProtocolError> {
    if frame.header.packet_type() != PacketType::Pingreq
        || !frame.body.is_empty()
        || frame.header.remaining_bytes() != 0
    {
        return Err(ProtocolError::new(Reason::MalformedPacket));
    }
    Ok(())
}

pub fn parse_disconnect(
    frame: Frame<'_>,
    original_expiry: u32,
) -> Result<Disconnect, ProtocolError> {
    if frame.header.packet_type() != PacketType::Disconnect {
        return Err(ProtocolError::new(Reason::ProtocolError));
    }
    check_frame(frame, MAX_PACKET_BYTES)?;
    let mut reader = Reader::new(frame.body);
    let reason = if reader.remaining().is_empty() {
        0
    } else {
        reader.byte()?
    };
    // OASIS table 3-10, client-to-server column only.
    if ![
        0, 4, 0x80, 0x81, 0x82, 0x83, 0x90, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99,
    ]
    .contains(&reason)
    {
        return Err(ProtocolError::new(Reason::ProtocolError));
    }
    let expiry = if reader.remaining().is_empty() {
        None
    } else {
        disconnect_properties(reader.section()?)?
    };
    reader.end()?;
    if original_expiry == 0 && expiry.is_some_and(|seconds| seconds != 0) {
        return Err(ProtocolError::new(Reason::ProtocolError));
    }
    Ok(Disconnect {
        reason,
        session_expiry_seconds: expiry,
    })
}

pub(crate) fn check_frame(frame: Frame<'_>, max_bytes: u32) -> Result<(), ProtocolError> {
    if frame.header.packet_bytes() > max_bytes {
        return Err(ProtocolError::new(Reason::PacketTooLarge));
    }
    if frame.body.len() != frame.header.remaining_bytes() as usize {
        return Err(ProtocolError::new(Reason::MalformedPacket));
    }
    Ok(())
}
