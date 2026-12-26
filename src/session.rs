//! Single-owner connection negotiation built on the generation-fenced lifecycle core.
//! Deferred lifecycle cases are explicit; this checkpoint is not a releasable MQTT broker.

use crate::codec::{Frame, PacketType};
use crate::config::{ConfigError, Limits};
use crate::core::{ConnectionId, Core, Effect, Effects, Event, StepError};
use crate::protocol::{self, Connect, ConnectProperties, Reason, Reply};
use std::collections::{BTreeMap, VecDeque};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Admitted {
        request_id: u64,
        connection: ConnectionId,
    },
    Rejected {
        request_id: u64,
    },
    Send {
        connection: ConnectionId,
        reply: Reply,
    },
    /// Write the optional reply before closing, then return this exact completion ID.
    Close {
        connection: ConnectionId,
        effect_id: u64,
        reply: Option<Reply>,
        reason: Option<Reason>,
    },
    /// No successful CONNACK or ownership transfer until the Day-9 lifecycle work.
    TakeoverPending {
        incumbent: ConnectionId,
        replacement: ConnectionId,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Applied,
    Ignored,
    Yield,
    Deferred(Deferred),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Deferred {
    Takeover,
    Will,
    DisconnectExpiry,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    AwaitConnect,
    Active,
    PendingTakeover,
    Closing,
}

struct StoredConnect {
    client_id: String,
    clean_start: bool,
    properties: ConnectProperties,
    keep_alive_seconds: u16,
    will: Vec<u8>,
    will_qos: u8,
    will_retain: bool,
}

struct Entry {
    connection: ConnectionId,
    since_ms: u64,
    phase: Phase,
    session: Option<StoredConnect>,
    close_effect: Option<u64>,
    publish_will: bool,
    disconnect_expiry: u32,
    incumbent: Option<ConnectionId>,
}

/// This owns both slot lifecycle and MQTT session state. No socket or wall-clock access.
pub struct SessionCore {
    lifecycle: Core,
    bridge: Effects,
    entries: Vec<Option<Entry>>,
    owners: BTreeMap<String, ConnectionId>,
    actions: VecDeque<Action>,
    action_capacity: usize,
    limits: Limits,
    assigned_sequence: u64,
    scan_cursor: usize,
    will_bytes: u64,
}

impl SessionCore {
    pub fn new(limits: Limits, control_capacity: u16) -> Result<Self, ConfigError> {
        limits.validate()?;
        if control_capacity == 0 {
            return Err(ConfigError("control capacity must be nonzero"));
        }
        let lifecycle = Core::new(limits.connections)?;
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(limits.connections as usize)
            .map_err(|_| ConfigError("cannot reserve session slots"))?;
        entries.resize_with(limits.connections as usize, || None);
        let mut actions = VecDeque::new();
        actions
            .try_reserve_exact(usize::from(control_capacity))
            .map_err(|_| ConfigError("cannot reserve control actions"))?;
        Ok(Self {
            lifecycle,
            bridge: Effects::new(1)?,
            entries,
            owners: BTreeMap::new(),
            actions,
            action_capacity: usize::from(control_capacity),
            limits,
            assigned_sequence: 0,
            scan_cursor: 0,
            will_bytes: 0,
        })
    }

    pub fn pop_action(&mut self) -> Option<Action> {
        self.actions.pop_front()
    }
    pub fn pending_actions(&self) -> usize {
        self.actions.len()
    }
    pub fn live_connections(&self) -> u32 {
        self.lifecycle.counts().live
    }
    pub fn charged_will_bytes(&self) -> u64 {
        self.will_bytes
    }
    pub fn phase(&self, connection: ConnectionId) -> Option<Phase> {
        self.entry(connection).map(|entry| entry.phase)
    }
    pub fn client_id(&self, connection: ConnectionId) -> Option<&str> {
        self.entry(connection)?
            .session
            .as_ref()
            .map(|session| session.client_id.as_str())
    }
    pub fn peer_properties(&self, connection: ConnectionId) -> Option<ConnectProperties> {
        self.entry(connection)?
            .session
            .as_ref()
            .map(|session| session.properties)
    }
    pub fn keep_alive_seconds(&self, connection: ConnectionId) -> Option<u16> {
        self.entry(connection)?
            .session
            .as_ref()
            .map(|session| session.keep_alive_seconds)
    }
    pub fn pending_incumbent(&self, connection: ConnectionId) -> Option<ConnectionId> {
        self.entry(connection)?.incumbent
    }
    pub fn clean_start(&self, connection: ConnectionId) -> Option<bool> {
        self.entry(connection)?
            .session
            .as_ref()
            .map(|session| session.clean_start)
    }
    pub fn stored_will(&self, connection: ConnectionId) -> Option<(&[u8], u8, bool)> {
        let session = self.entry(connection)?.session.as_ref()?;
        if session.will.is_empty() {
            None
        } else {
            Some((&session.will, session.will_qos, session.will_retain))
        }
    }

    fn entry(&self, connection: ConnectionId) -> Option<&Entry> {
        self.entries
            .get(connection.slot as usize)?
            .as_ref()
            .filter(|entry| entry.connection == connection)
    }
    fn full(&self) -> bool {
        self.actions.len() == self.action_capacity
    }
    fn emit(&mut self, action: Action) {
        assert!(!self.full());
        self.actions.push_back(action);
        assert!(self.actions.len() <= self.action_capacity);
    }

    pub fn connected(&mut self, request_id: u64) -> Result<Outcome, StepError> {
        if self.full() {
            return Ok(Outcome::Yield);
        }
        self.lifecycle
            .step(Event::Connected { request_id }, &mut self.bridge)?;
        match self.bridge.pop() {
            Some(Effect::Admitted { connection, .. }) => {
                assert!(self.entries[connection.slot as usize].is_none());
                self.entries[connection.slot as usize] = Some(Entry {
                    connection,
                    since_ms: self.lifecycle.now_ms(),
                    phase: Phase::AwaitConnect,
                    session: None,
                    close_effect: None,
                    publish_will: false,
                    disconnect_expiry: 0,
                    incumbent: None,
                });
                self.emit(Action::Admitted {
                    request_id,
                    connection,
                });
            }
            Some(Effect::Rejected { .. }) => self.emit(Action::Rejected { request_id }),
            _ => unreachable!("lifecycle admission produces exactly one decision"),
        }
        Ok(Outcome::Applied)
    }

    /// Advances time only. Call poll_timeouts repeatedly to finish bounded deadline work.
    pub fn tick(&mut self, now_ms: u64) -> Result<(), StepError> {
        self.lifecycle
            .step(Event::Tick { now_ms }, &mut self.bridge)?;
        Ok(())
    }

    /// Scan at most the configured timer work budget. Repeated calls continue round-robin.
    pub fn poll_timeouts(&mut self) -> Result<Outcome, StepError> {
        let budget = self
            .entries
            .len()
            .min(usize::from(self.limits.timer_expirations_per_turn));
        for _ in 0..budget {
            let index = self.scan_cursor;
            let expired = self.entries[index]
                .as_ref()
                .filter(|entry| {
                    matches!(entry.phase, Phase::AwaitConnect | Phase::PendingTakeover)
                        && self.lifecycle.now_ms() - entry.since_ms
                            >= self.limits.connect_timeout_ms
                })
                .map(|entry| entry.connection);
            if let Some(connection) = expired {
                if self.full() {
                    return Ok(Outcome::Yield);
                }
                self.close(connection, None, None, false, 0)?;
            }
            self.scan_cursor = (index + 1) % self.entries.len();
        }
        Ok(Outcome::Applied)
    }

    pub fn packet(
        &mut self,
        connection: ConnectionId,
        frame: Frame<'_>,
    ) -> Result<Outcome, StepError> {
        let Some(entry) = self.entry(connection) else {
            return Ok(Outcome::Ignored);
        };
        let phase = entry.phase;
        if phase == Phase::Closing {
            return Ok(Outcome::Ignored);
        }
        if phase == Phase::PendingTakeover {
            return Ok(Outcome::Deferred(Deferred::Takeover));
        }
        if self.full() {
            return Ok(Outcome::Yield);
        }
        if phase == Phase::AwaitConnect
            && self.lifecycle.now_ms() - entry.since_ms >= self.limits.connect_timeout_ms
        {
            return self.close(connection, None, None, false, 0);
        }
        if let Err(error) = protocol::check_frame(frame, self.limits.packet_bytes) {
            return self.reject_packet(connection, error.reason);
        }
        if phase == Phase::AwaitConnect {
            return self.connect_packet(connection, frame);
        }
        match frame.header.packet_type() {
            PacketType::Pingreq => match protocol::parse_ping(frame) {
                Ok(()) => {
                    self.emit(Action::Send {
                        connection,
                        reply: Reply::ping(),
                    });
                    Ok(Outcome::Applied)
                }
                Err(error) => self.reject_packet(connection, error.reason),
            },
            PacketType::Disconnect => self.disconnect_packet(connection, frame),
            PacketType::Publish
            | PacketType::Subscribe
            | PacketType::Unsubscribe
            | PacketType::Puback => self.reject_packet(connection, Reason::ImplementationSpecific),
            _ => self.reject_packet(connection, Reason::ProtocolError),
        }
    }

    fn connect_packet(
        &mut self,
        connection: ConnectionId,
        frame: Frame<'_>,
    ) -> Result<Outcome, StepError> {
        let connect = match protocol::parse_connect(frame, &self.limits) {
            Ok(connect) => connect,
            Err(error) => {
                let reply = if error.connack_allowed {
                    Reply::refusal(error.reason).filter(|reply| {
                        error
                            .peer_packet_bytes
                            .is_some_and(|maximum| reply.fits(maximum))
                    })
                } else {
                    None
                };
                return self.close(connection, reply, Some(error.reason), false, 0);
            }
        };
        let assigned = connect.client_id.is_empty();
        let id = if assigned {
            self.assign_id()
        } else {
            Ok(connect.client_id.to_owned())
        };
        let id = match id {
            Ok(id) => id,
            Err(reason) => {
                return self.refuse_connect(
                    connection,
                    reason,
                    connect.properties.maximum_packet_bytes,
                );
            }
        };
        let reply = Reply::connack(&self.limits, assigned.then_some(id.as_str()), false);
        let Some(reply) = reply.filter(|reply| reply.fits(connect.properties.maximum_packet_bytes))
        else {
            return self.close(connection, None, Some(Reason::PacketTooLarge), false, 0);
        };
        let stored = match self.store_connect(connect, id) {
            Ok(stored) => stored,
            Err(reason) => {
                return self.refuse_connect(
                    connection,
                    reason,
                    connect.properties.maximum_packet_bytes,
                );
            }
        };
        Ok(self.commit_connect(connection, stored, reply))
    }

    fn commit_connect(
        &mut self,
        connection: ConnectionId,
        stored: StoredConnect,
        reply: Reply,
    ) -> Outcome {
        let incumbent = self.owners.get(&stored.client_id).copied();
        self.will_bytes += stored.will.capacity() as u64;
        let entry = self.entries[connection.slot as usize]
            .as_mut()
            .expect("checked generation");
        entry.incumbent = incumbent;
        entry.session = Some(stored);
        if let Some(incumbent) = incumbent {
            entry.phase = Phase::PendingTakeover;
            self.emit(Action::TakeoverPending {
                incumbent,
                replacement: connection,
            });
            return Outcome::Deferred(Deferred::Takeover);
        }
        entry.phase = Phase::Active;
        let id = entry
            .session
            .as_ref()
            .expect("session installed")
            .client_id
            .clone();
        self.owners.insert(id, connection);
        self.emit(Action::Send { connection, reply });
        Outcome::Applied
    }

    fn assign_id(&mut self) -> Result<String, Reason> {
        // Bound collision work even when clients deliberately use our generated names.
        for _ in 0..8 {
            self.assigned_sequence = self
                .assigned_sequence
                .checked_add(1)
                .ok_or(Reason::ServerBusy)?;
            let id = format!("bm{:020}", self.assigned_sequence);
            if !self.owners.contains_key(&id) {
                return Ok(id);
            }
        }
        Err(Reason::ServerBusy)
    }

    fn store_connect(
        &self,
        connect: Connect<'_>,
        client_id: String,
    ) -> Result<StoredConnect, Reason> {
        let encoded = connect.will.map_or(&[][..], |will| will.encoded);
        let available = self.limits.payload_bytes_global - self.will_bytes;
        if encoded.len() as u64 > available {
            return Err(Reason::QuotaExceeded);
        }
        let mut will = Vec::new();
        will.try_reserve_exact(encoded.len())
            .map_err(|_| Reason::QuotaExceeded)?;
        if will.capacity() as u64 > available {
            return Err(Reason::QuotaExceeded);
        }
        will.extend_from_slice(encoded);
        Ok(StoredConnect {
            client_id,
            clean_start: connect.clean_start,
            properties: connect.properties,
            keep_alive_seconds: connect.keep_alive_seconds,
            will,
            will_qos: connect.will.map_or(0, |will| will.qos),
            will_retain: connect.will.is_some_and(|will| will.retain),
        })
    }

    fn refuse_connect(
        &mut self,
        connection: ConnectionId,
        reason: Reason,
        max_bytes: u32,
    ) -> Result<Outcome, StepError> {
        let reply = Reply::refusal(reason).filter(|reply| reply.fits(max_bytes));
        self.close(connection, reply, Some(reason), false, 0)
    }

    fn reject_packet(
        &mut self,
        connection: ConnectionId,
        reason: Reason,
    ) -> Result<Outcome, StepError> {
        let reply = self
            .peer_properties(connection)
            .and_then(|properties| {
                Reply::disconnect(reason).map(|reply| (reply, properties.maximum_packet_bytes))
            })
            .filter(|(reply, maximum)| reply.fits(*maximum))
            .map(|(reply, _)| reply);
        self.close(connection, reply, Some(reason), true, 0)
    }

    fn disconnect_packet(
        &mut self,
        connection: ConnectionId,
        frame: Frame<'_>,
    ) -> Result<Outcome, StepError> {
        let properties = self
            .peer_properties(connection)
            .expect("active session has properties");
        match protocol::parse_disconnect(frame, properties.session_expiry_seconds) {
            Ok(disconnect) => self.close(
                connection,
                None,
                None,
                disconnect.reason != 0,
                disconnect.session_expiry_seconds.unwrap_or(0),
            ),
            Err(error) => self.reject_packet(connection, error.reason),
        }
    }

    fn close(
        &mut self,
        connection: ConnectionId,
        reply: Option<Reply>,
        reason: Option<Reason>,
        publish_will: bool,
        disconnect_expiry: u32,
    ) -> Result<Outcome, StepError> {
        self.lifecycle
            .step(Event::Close { connection }, &mut self.bridge)?;
        let Some(Effect::Close { effect_id, .. }) = self.bridge.pop() else {
            return Ok(Outcome::Ignored);
        };
        let entry = self.entries[connection.slot as usize]
            .as_mut()
            .expect("live session entry");
        entry.phase = Phase::Closing;
        entry.close_effect = Some(effect_id);
        entry.publish_will = publish_will;
        entry.disconnect_expiry = disconnect_expiry;
        self.emit(Action::Close {
            connection,
            effect_id,
            reply,
            reason,
        });
        Ok(Outcome::Applied)
    }

    /// Complete a requested close. Pending Will/expiry work deliberately retains the slot.
    pub fn closed(
        &mut self,
        connection: ConnectionId,
        effect_id: u64,
    ) -> Result<Outcome, StepError> {
        let Some(entry) = self.entry(connection) else {
            return Ok(Outcome::Ignored);
        };
        if entry.close_effect != Some(effect_id) {
            return Ok(Outcome::Ignored);
        }
        if let Some(deferred) = Self::deferred_close(entry) {
            return Ok(Outcome::Deferred(deferred));
        }
        self.lifecycle.step(
            Event::Closed {
                connection,
                effect_id,
            },
            &mut self.bridge,
        )?;
        self.remove(connection);
        Ok(Outcome::Applied)
    }

    pub fn disconnected(&mut self, connection: ConnectionId) -> Result<Outcome, StepError> {
        let Some(entry) = self.entry(connection) else {
            return Ok(Outcome::Ignored);
        };
        let was_closing = entry.phase == Phase::Closing;
        if was_closing {
            if let Some(deferred) = Self::deferred_close(entry) {
                return Ok(Outcome::Deferred(deferred));
            }
        } else if entry.phase == Phase::Active
            && entry.session.as_ref().is_some_and(|s| !s.will.is_empty())
        {
            let entry = self.entries[connection.slot as usize]
                .as_mut()
                .expect("checked entry");
            entry.phase = Phase::Closing;
            entry.publish_will = true;
            return Ok(Outcome::Deferred(Deferred::Will));
        }
        self.lifecycle
            .step(Event::Disconnected { connection }, &mut self.bridge)?;
        self.remove(connection);
        Ok(Outcome::Applied)
    }

    fn deferred_close(entry: &Entry) -> Option<Deferred> {
        if entry.disconnect_expiry != 0 {
            return Some(Deferred::DisconnectExpiry);
        }
        if entry.publish_will && entry.session.as_ref().is_some_and(|s| !s.will.is_empty()) {
            return Some(Deferred::Will);
        }
        None
    }

    fn remove(&mut self, connection: ConnectionId) {
        let entry = self.entries[connection.slot as usize]
            .take()
            .expect("entry exists until release");
        assert_eq!(entry.connection, connection);
        if let Some(session) = entry.session {
            self.will_bytes -= session.will.capacity() as u64;
            if self.owners.get(&session.client_id) == Some(&connection) {
                self.owners.remove(&session.client_id);
            }
        }
    }

    pub fn assert_invariants(&self) {
        self.lifecycle.assert_invariants();
        let mut live = 0;
        let mut bytes = 0;
        for entry in self.entries.iter().flatten() {
            live += 1;
            assert!(self.lifecycle.is_live(entry.connection));
            if let Some(session) = &entry.session {
                bytes += session.will.capacity() as u64;
            }
            if entry.phase == Phase::Active {
                let session = entry.session.as_ref().expect("active session installed");
                assert_eq!(self.owners.get(&session.client_id), Some(&entry.connection));
            }
        }
        assert_eq!(live, self.live_connections());
        assert_eq!(bytes, self.will_bytes);
        assert!(bytes <= self.limits.payload_bytes_global);
        for (id, connection) in &self.owners {
            assert_eq!(self.client_id(*connection), Some(id.as_str()));
        }
    }
}
