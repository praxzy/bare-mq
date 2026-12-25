//! Synchronous connection lifecycle. This module has no MQTT or transport behavior yet.

use crate::config::{ConfigError, MAX_CONNECTIONS};
use crate::digest::Digest;
use std::collections::VecDeque;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectionId {
    pub slot: u32,
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// The adapter supplies a unique request ID for each accepted socket.
    Connected {
        request_id: u64,
    },
    Close {
        connection: ConnectionId,
    },
    /// Completion of a specific Close effect, not an unsolicited socket EOF.
    Closed {
        connection: ConnectionId,
        effect_id: u64,
    },
    Disconnected {
        connection: ConnectionId,
    },
    Tick {
        now_ms: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Effect {
    Admitted {
        request_id: u64,
        connection: ConnectionId,
    },
    Rejected {
        request_id: u64,
    },
    Close {
        connection: ConnectionId,
        effect_id: u64,
    },
}

/// Fixed logical capacity even if the allocator reserves additional storage.
pub struct Effects {
    queue: VecDeque<Effect>,
    capacity: usize,
}

impl Effects {
    pub fn new(capacity: u16) -> Result<Self, ConfigError> {
        if capacity == 0 {
            return Err(ConfigError("effect capacity must be nonzero"));
        }
        let mut queue = VecDeque::new();
        queue
            .try_reserve_exact(usize::from(capacity))
            .map_err(|_| ConfigError("cannot reserve effects"))?;
        Ok(Self {
            queue,
            capacity: usize::from(capacity),
        })
    }

    pub fn pop(&mut self) -> Option<Effect> {
        self.queue.pop_front()
    }

    pub fn len(&self) -> usize {
        self.queue.len()
    }

    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &Effect> {
        self.queue.iter()
    }

    fn push(&mut self, effect: Effect) {
        assert!(self.queue.len() < self.capacity);
        self.queue.push_back(effect);
        assert!(self.queue.len() <= self.capacity);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepResult {
    Applied {
        sequence: u64,
    },
    Ignored {
        sequence: u64,
    },
    /// Caller retains and retries the exact event after consuming effects.
    Yield,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepError {
    TimeWentBackwards,
    SequenceExhausted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Free,
    Open,
    Closing { effect_id: u64 },
    Retired,
}

#[derive(Clone, Copy, Debug)]
struct Slot {
    generation: u64,
    state: State,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Counts {
    pub free: u32,
    pub live: u32,
    pub retired: u32,
}

pub struct Core {
    slots: Vec<Slot>,
    free: Vec<u32>,
    live: u32,
    retired: u32,
    now_ms: u64,
    sequence: u64,
}

impl Core {
    pub fn new(connections: u32) -> Result<Self, ConfigError> {
        if connections == 0 || connections > MAX_CONNECTIONS {
            return Err(ConfigError("connection capacity outside supported range"));
        }
        let capacity = usize::try_from(connections)
            .map_err(|_| ConfigError("connection capacity does not fit platform"))?;
        let mut slots = Vec::new();
        slots
            .try_reserve_exact(capacity)
            .map_err(|_| ConfigError("cannot reserve connection slots"))?;
        slots.resize(
            capacity,
            Slot {
                generation: 0,
                state: State::Free,
            },
        );
        let mut free = Vec::new();
        free.try_reserve_exact(capacity)
            .map_err(|_| ConfigError("cannot reserve free slots"))?;
        free.extend((0..connections).rev());
        Ok(Self {
            slots,
            free,
            live: 0,
            retired: 0,
            now_ms: 0,
            sequence: 0,
        })
    }

    pub fn counts(&self) -> Counts {
        Counts {
            free: self.free.len() as u32,
            live: self.live,
            retired: self.retired,
        }
    }

    pub fn now_ms(&self) -> u64 {
        self.now_ms
    }

    pub fn is_live(&self, connection: ConnectionId) -> bool {
        self.slot(connection).is_some()
    }

    fn slot(&self, connection: ConnectionId) -> Option<&Slot> {
        let index = usize::try_from(connection.slot).ok()?;
        self.slots.get(index).filter(|slot| {
            slot.generation == connection.generation
                && matches!(slot.state, State::Open | State::Closing { .. })
        })
    }

    /// One bounded transition. Yield and errors leave core and effect queue unchanged.
    pub fn step(&mut self, event: Event, effects: &mut Effects) -> Result<StepResult, StepError> {
        if let Event::Tick { now_ms } = event
            && now_ms < self.now_ms
        {
            return Err(StepError::TimeWentBackwards);
        }
        let emits = match event {
            Event::Connected { .. } => true,
            Event::Close { connection } => self
                .slot(connection)
                .is_some_and(|slot| slot.state == State::Open),
            _ => false,
        };
        if emits && effects.len() == effects.capacity {
            return Ok(StepResult::Yield);
        }
        let sequence = self
            .sequence
            .checked_add(1)
            .ok_or(StepError::SequenceExhausted)?;
        let applied = self.apply(event, effects, emits, sequence);
        self.sequence = sequence;
        self.assert_counts();
        Ok(if applied {
            StepResult::Applied { sequence }
        } else {
            StepResult::Ignored { sequence }
        })
    }

    fn apply(&mut self, event: Event, effects: &mut Effects, emits: bool, sequence: u64) -> bool {
        match event {
            Event::Connected { request_id } => {
                self.connect(request_id, effects);
                true
            }
            Event::Close { connection } if emits => {
                self.slots[connection.slot as usize].state = State::Closing {
                    effect_id: sequence,
                };
                effects.push(Effect::Close {
                    connection,
                    effect_id: sequence,
                });
                true
            }
            Event::Closed {
                connection,
                effect_id,
            } => {
                let matches = self
                    .slot(connection)
                    .is_some_and(|slot| slot.state == State::Closing { effect_id });
                if matches {
                    self.release(connection);
                }
                matches
            }
            Event::Disconnected { connection } => {
                let live = self.is_live(connection);
                if live {
                    self.release(connection);
                }
                live
            }
            Event::Tick { now_ms } => {
                self.now_ms = now_ms;
                true
            }
            Event::Close { .. } => false,
        }
    }

    fn connect(&mut self, request_id: u64, effects: &mut Effects) {
        let Some(index) = self.free.pop() else {
            effects.push(Effect::Rejected { request_id });
            return;
        };
        let slot = &mut self.slots[index as usize];
        assert_eq!(slot.state, State::Free);
        assert!(slot.generation < u64::MAX);
        slot.generation += 1;
        slot.state = State::Open;
        self.live += 1;
        let connection = ConnectionId {
            slot: index,
            generation: slot.generation,
        };
        effects.push(Effect::Admitted {
            request_id,
            connection,
        });
    }

    fn release(&mut self, connection: ConnectionId) {
        assert!(self.is_live(connection));
        let slot = &mut self.slots[connection.slot as usize];
        self.live -= 1;
        if slot.generation == u64::MAX {
            slot.state = State::Retired;
            self.retired += 1;
        } else {
            slot.state = State::Free;
            assert!(self.free.len() < self.slots.len());
            self.free.push(connection.slot);
        }
    }

    fn assert_counts(&self) {
        assert_eq!(
            self.free.len() as u64 + u64::from(self.live) + u64::from(self.retired),
            self.slots.len() as u64
        );
        assert!(self.live as usize <= self.slots.len());
    }

    /// Full audit for simulation/tests; deliberately not part of the hot transition path.
    pub fn assert_invariants(&self) {
        self.assert_counts();
        let mut seen = vec![false; self.slots.len()];
        for &index in &self.free {
            assert!(!seen[index as usize]);
            seen[index as usize] = true;
            assert_eq!(self.slots[index as usize].state, State::Free);
        }
        let mut live = 0;
        let mut retired = 0;
        for (index, slot) in self.slots.iter().enumerate() {
            match slot.state {
                State::Free => {
                    assert!(seen[index]);
                    assert!(slot.generation < u64::MAX);
                }
                State::Open | State::Closing { .. } => {
                    live += 1;
                    assert_ne!(slot.generation, 0);
                    assert!(!seen[index]);
                }
                State::Retired => {
                    retired += 1;
                    assert_eq!(slot.generation, u64::MAX);
                }
            }
        }
        assert_eq!(live, self.live);
        assert_eq!(retired, self.retired);
    }

    /// Versioned by the simulator; includes free-list order because it affects future admission.
    pub fn state_digest(&self) -> u64 {
        let mut digest = Digest::new();
        for word in [
            self.now_ms,
            self.sequence,
            u64::from(self.live),
            u64::from(self.retired),
            self.slots.len() as u64,
        ] {
            digest.word(word);
        }
        for slot in &self.slots {
            digest.word(slot.generation);
            let (tag, effect_id) = match slot.state {
                State::Free => (0, 0),
                State::Open => (1, 0),
                State::Closing { effect_id } => (2, effect_id),
                State::Retired => (3, 0),
            };
            digest.word(tag);
            digest.word(effect_id);
        }
        for &index in &self.free {
            digest.word(u64::from(index));
        }
        digest.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generation_exhaustion_retires_slot() {
        let mut core = Core::new(1).unwrap();
        let mut effects = Effects::new(1).unwrap();
        core.slots[0].generation = u64::MAX - 1;
        core.step(Event::Connected { request_id: 1 }, &mut effects)
            .unwrap();
        let connection = ConnectionId {
            slot: 0,
            generation: u64::MAX,
        };
        assert!(core.is_live(connection));
        core.step(Event::Disconnected { connection }, &mut effects)
            .unwrap();
        core.assert_invariants();
        assert_eq!(
            core.counts(),
            Counts {
                free: 0,
                live: 0,
                retired: 1
            }
        );
    }

    #[test]
    fn sequence_exhaustion_is_atomic() {
        let mut core = Core::new(1).unwrap();
        let mut effects = Effects::new(1).unwrap();
        core.sequence = u64::MAX;
        let before = core.state_digest();
        assert_eq!(
            core.step(Event::Connected { request_id: 1 }, &mut effects),
            Err(StepError::SequenceExhausted)
        );
        assert_eq!(before, core.state_digest());
        assert!(effects.is_empty());
    }
}
