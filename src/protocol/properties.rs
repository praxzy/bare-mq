use super::wire::Reader;
use super::{ConnectProperties, ProtocolError, Reason, validate_topic};
use crate::config::Limits;

fn property(reader: &mut Reader<'_>, seen: &mut u64) -> Result<u32, ProtocolError> {
    let id = reader.variable()?;
    if id >= 64 {
        return Err(ProtocolError::new(Reason::ProtocolError));
    }
    if id != 0x26 {
        let bit = 1_u64 << id;
        if *seen & bit != 0 {
            return Err(ProtocolError::new(Reason::ProtocolError));
        }
        *seen |= bit;
    }
    Ok(id)
}

fn user_property(reader: &mut Reader<'_>) -> Result<(), ProtocolError> {
    reader.utf8()?;
    reader.utf8()?;
    Ok(())
}

pub(super) fn connect_properties(
    mut reader: Reader<'_>,
) -> Result<ConnectProperties, ProtocolError> {
    let mut result = ConnectProperties::default();
    let mut seen = 0;
    // Each property consumes at least one byte; total work is bounded by the packet cap.
    while !reader.remaining().is_empty() {
        match property(&mut reader, &mut seen)? {
            0x11 => result.session_expiry_seconds = reader.u32()?,
            0x21 => {
                result.receive_maximum = reader.u16()?;
                if result.receive_maximum == 0 {
                    return Err(ProtocolError::new(Reason::ProtocolError));
                }
            }
            0x27 => {
                result.maximum_packet_bytes = reader.u32()?;
                if result.maximum_packet_bytes == 0 {
                    return Err(ProtocolError::new(Reason::ProtocolError));
                }
            }
            0x22 => result.topic_alias_maximum = reader.u16()?,
            0x19 => result.request_response_information = reader.boolean()?,
            0x17 => result.request_problem_information = reader.boolean()?,
            0x26 => user_property(&mut reader)?,
            0x15 => {
                reader.utf8()?;
                result.enhanced_auth = true;
            }
            0x16 => {
                reader.binary()?;
            }
            _ => return Err(ProtocolError::new(Reason::ProtocolError)),
        }
    }
    if seen & (1 << 0x16) != 0 && !result.enhanced_auth {
        return Err(ProtocolError::new(Reason::ProtocolError));
    }
    Ok(result)
}

pub(super) fn will_properties(
    mut reader: Reader<'_>,
    limits: &Limits,
) -> Result<(u32, bool), ProtocolError> {
    let mut seen = 0;
    let mut delay = 0;
    let mut utf8_payload = false;
    while !reader.remaining().is_empty() {
        match property(&mut reader, &mut seen)? {
            0x18 => delay = reader.u32()?,
            0x01 => utf8_payload = reader.boolean()?,
            0x02 => {
                reader.u32()?;
            }
            0x03 => {
                reader.utf8()?;
            }
            0x08 => validate_topic(reader.utf8()?, limits)?,
            0x09 => {
                reader.binary()?;
            }
            0x26 => user_property(&mut reader)?,
            _ => return Err(ProtocolError::new(Reason::ProtocolError)),
        }
    }
    Ok((delay, utf8_payload))
}

pub(super) fn disconnect_properties(mut reader: Reader<'_>) -> Result<Option<u32>, ProtocolError> {
    let mut seen = 0;
    let mut expiry = None;
    while !reader.remaining().is_empty() {
        match property(&mut reader, &mut seen)? {
            0x11 => expiry = Some(reader.u32()?),
            0x1f => {
                reader.utf8()?;
            }
            0x26 => user_property(&mut reader)?,
            _ => return Err(ProtocolError::new(Reason::ProtocolError)),
        }
    }
    Ok(expiry)
}
