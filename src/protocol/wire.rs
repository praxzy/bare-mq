use super::{ProtocolError, Reason};
use crate::codec::{decode_utf8, decode_variable_integer};
use crate::config::Limits;

pub(super) struct Reader<'a> {
    input: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(super) fn new(input: &'a [u8]) -> Self {
        Self { input }
    }
    pub(super) fn remaining(&self) -> &'a [u8] {
        self.input
    }
    pub(super) fn take(&mut self, count: usize) -> Result<&'a [u8], ProtocolError> {
        let Some(value) = self.input.get(..count) else {
            return Err(ProtocolError::new(Reason::MalformedPacket));
        };
        self.input = &self.input[count..];
        Ok(value)
    }
    pub(super) fn byte(&mut self) -> Result<u8, ProtocolError> {
        Ok(self.take(1)?[0])
    }
    pub(super) fn u16(&mut self) -> Result<u16, ProtocolError> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }
    pub(super) fn u32(&mut self) -> Result<u32, ProtocolError> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }
    pub(super) fn variable(&mut self) -> Result<u32, ProtocolError> {
        let (value, consumed) = decode_variable_integer(self.input)
            .map_err(|_| ProtocolError::new(Reason::MalformedPacket))?
            .ok_or(ProtocolError::new(Reason::MalformedPacket))?;
        self.take(consumed)?;
        Ok(value)
    }
    pub(super) fn section(&mut self) -> Result<Reader<'a>, ProtocolError> {
        let length = usize::try_from(self.variable()?)
            .map_err(|_| ProtocolError::new(Reason::MalformedPacket))?;
        Ok(Self::new(self.take(length)?))
    }
    pub(super) fn binary(&mut self) -> Result<&'a [u8], ProtocolError> {
        let length = usize::from(self.u16()?);
        self.take(length)
    }
    pub(super) fn utf8(&mut self) -> Result<&'a str, ProtocolError> {
        let (value, consumed) = decode_utf8(self.input, u16::MAX)
            .map_err(|_| ProtocolError::new(Reason::MalformedPacket))?
            .ok_or(ProtocolError::new(Reason::MalformedPacket))?;
        self.take(consumed)?;
        Ok(value)
    }
    pub(super) fn boolean(&mut self) -> Result<bool, ProtocolError> {
        match self.byte()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(ProtocolError::new(Reason::ProtocolError)),
        }
    }
    pub(super) fn end(&self) -> Result<(), ProtocolError> {
        if self.input.is_empty() {
            Ok(())
        } else {
            Err(ProtocolError::new(Reason::MalformedPacket))
        }
    }
}

/// Inline bounded control response; no payloads or credentials in diagnostics.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    bytes: [u8; 96],
    length: u8,
}

impl Reply {
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.length)]
    }
    fn from_slice(bytes: &[u8]) -> Self {
        assert!(bytes.len() <= 96);
        let mut reply = Self {
            bytes: [0; 96],
            length: bytes.len() as u8,
        };
        reply.bytes[..bytes.len()].copy_from_slice(bytes);
        reply
    }
    pub fn ping() -> Self {
        Self::from_slice(&[0xd0, 0])
    }
    pub fn disconnect(reason: Reason) -> Option<Self> {
        if !matches!(
            reason,
            Reason::Success
                | Reason::MalformedPacket
                | Reason::ProtocolError
                | Reason::ImplementationSpecific
                | Reason::ServerBusy
                | Reason::SessionTakenOver
                | Reason::TopicNameInvalid
                | Reason::PacketTooLarge
                | Reason::QuotaExceeded
                | Reason::PayloadFormatInvalid
                | Reason::QosNotSupported
        ) {
            return None;
        }
        Some(Self::from_slice(&[0xe0, 2, reason as u8, 0]))
    }
    pub fn refusal(reason: Reason) -> Option<Self> {
        if !matches!(
            reason,
            Reason::MalformedPacket
                | Reason::ProtocolError
                | Reason::ImplementationSpecific
                | Reason::UnsupportedVersion
                | Reason::ClientIdInvalid
                | Reason::ServerBusy
                | Reason::BadAuthenticationMethod
                | Reason::TopicNameInvalid
                | Reason::PacketTooLarge
                | Reason::QuotaExceeded
                | Reason::PayloadFormatInvalid
                | Reason::QosNotSupported
        ) {
            return None;
        }
        Some(Self::from_slice(&[0x20, 3, 0, reason as u8, 0]))
    }
    pub fn connack(
        limits: &Limits,
        assigned_id: Option<&str>,
        session_present: bool,
    ) -> Option<Self> {
        // Assigned IDs use 22 ASCII bytes. Never truncate a required property to fit a peer limit.
        if limits.validate().is_err()
            || assigned_id.is_some_and(|id| {
                id.is_empty() || id.len() > 23 || !id.bytes().all(|b| b.is_ascii_alphanumeric())
            })
        {
            return None;
        }
        let mut reply = Self::from_slice(&[0x20, 0, u8::from(session_present), 0, 0]);
        reply.append(&[0x11, 0, 0, 0, 0]); // Session Expiry = 0.
        reply.append(&[0x21]);
        reply.append(&limits.inflight_per_session.to_be_bytes());
        reply.append(&[0x24, 1]); // Maximum QoS.
        reply.append(&[0x27]);
        reply.append(&limits.packet_bytes.to_be_bytes());
        reply.append(&[0x22, 0, 0]); // No inbound aliases.
        reply.append(&[0x25, 1, 0x28, 1, 0x29, 0, 0x2a, 0]);
        if let Some(id) = assigned_id {
            reply.append(&[0x12, 0, id.len() as u8]);
            reply.append(id.as_bytes());
        }
        reply.bytes[1] = reply.length - 2;
        reply.bytes[4] = reply.length - 5;
        Some(reply)
    }
    fn append(&mut self, bytes: &[u8]) {
        let end = usize::from(self.length) + bytes.len();
        assert!(end <= self.bytes.len());
        self.bytes[usize::from(self.length)..end].copy_from_slice(bytes);
        self.length = end as u8;
    }
    pub fn fits(&self, maximum: u32) -> bool {
        u32::from(self.length) <= maximum
    }
}
