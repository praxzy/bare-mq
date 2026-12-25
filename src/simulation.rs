//! Version 1 lifecycle simulator. No byte-stream faults until the codec exists.
//! Queue ordering is (logical deadline, insertion ordinal); all traversal is stable.

use crate::core::{ConnectionId, Core, Effect, Effects, Event, StepResult};
use crate::digest::Digest;
use std::collections::BTreeMap;
use std::io::{self, Write};

pub const VERSION: u32 = 1;
pub const PRNG: &str = "splitmix64-v1";

#[derive(Clone, Copy, Debug)]
pub struct Config {
    pub seed: u64,
    pub steps: u32,
    pub connections: u32,
    pub effects: u16,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            seed: 1,
            steps: 1000,
            connections: 8,
            effects: 2,
        }
    }
}

impl Config {
    pub fn validate(self) -> io::Result<()> {
        if self.steps == 0
            || self.steps > 1_000_000
            || self.connections == 0
            || self.connections > 1024
            || self.effects == 0
            || self.effects > 256
        {
            return Err(io::Error::other(
                "simulation bounds: steps 1..=1000000, connections 1..=1024, effects 1..=256",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Report {
    pub events: u64,
    pub yields: u64,
    pub ignored: u64,
    pub rejected: u64,
    pub trace_digest: u64,
    pub state_digest: u64,
}

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut value = self.0;
        value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        value ^ (value >> 31)
    }
}

/// Tracks ownership independently of the core's slot table and free list.
struct Model {
    live: BTreeMap<u32, (ConnectionId, Option<u64>)>,
    generations: Vec<u64>,
}

impl Model {
    fn apply(&mut self, event: Event, result: StepResult, emitted: Option<Effect>) {
        match event {
            Event::Connected { request_id } => {
                assert!(matches!(result, StepResult::Applied { .. }));
                self.admission(request_id, emitted);
            }
            Event::Close { connection } => {
                let entry = self
                    .live
                    .get_mut(&connection.slot)
                    .filter(|(id, _)| *id == connection);
                if let Some((_, pending)) = entry.filter(|(_, pending)| pending.is_none()) {
                    let StepResult::Applied { sequence } = result else {
                        panic!("close ignored")
                    };
                    assert_eq!(
                        emitted,
                        Some(Effect::Close {
                            connection,
                            effect_id: sequence
                        })
                    );
                    *pending = Some(sequence);
                } else {
                    assert!(matches!(result, StepResult::Ignored { .. }));
                }
            }
            Event::Closed {
                connection,
                effect_id,
            } => {
                let matches = self
                    .live
                    .get(&connection.slot)
                    .is_some_and(|entry| *entry == (connection, Some(effect_id)));
                assert_eq!(matches, matches!(result, StepResult::Applied { .. }));
                if matches {
                    self.live.remove(&connection.slot);
                }
            }
            Event::Disconnected { connection } => {
                let matches = self
                    .live
                    .get(&connection.slot)
                    .is_some_and(|(id, _)| *id == connection);
                assert_eq!(matches, matches!(result, StepResult::Applied { .. }));
                if matches {
                    self.live.remove(&connection.slot);
                }
            }
            Event::Tick { .. } => assert!(matches!(result, StepResult::Applied { .. })),
        }
    }

    fn admission(&mut self, request_id: u64, emitted: Option<Effect>) {
        match emitted {
            Some(Effect::Admitted {
                request_id: actual,
                connection,
            }) => {
                assert_eq!(request_id, actual);
                assert!(self.live.len() < self.generations.len());
                let previous = &mut self.generations[connection.slot as usize];
                assert!(connection.generation > *previous);
                *previous = connection.generation;
                assert!(
                    self.live
                        .insert(connection.slot, (connection, None))
                        .is_none()
                );
            }
            Some(Effect::Rejected { request_id: actual }) => {
                assert_eq!(request_id, actual);
                assert_eq!(self.live.len(), self.generations.len());
            }
            _ => panic!("missing admission decision"),
        }
    }
}

struct Harness<'a> {
    core: Core,
    effects: Effects,
    model: Model,
    pending: BTreeMap<(u64, u64), Event>,
    pending_capacity: usize,
    ordinal: u64,
    random: Random,
    digest: Digest,
    report: Report,
    trace: &'a mut dyn Write,
}

impl Harness<'_> {
    fn apply(&mut self, event: Event) -> io::Result<bool> {
        let before = self.core.state_digest();
        let effects_before = self.effects.len();
        // Write the input before execution so an invariant failure leaves a useful trace.
        writeln!(
            self.trace,
            "event {} {event:?} before={before:016x}",
            self.report.events
        )?;
        let result = self
            .core
            .step(event, &mut self.effects)
            .map_err(|error| io::Error::other(format!("core error: {error:?}")))?;
        self.report.events += 1;
        self.record_event(event);
        if result == StepResult::Yield {
            self.report.yields += 1;
            assert_eq!(before, self.core.state_digest());
            assert_eq!(effects_before, self.effects.len());
            self.digest.word(0);
            writeln!(self.trace, "yield")?;
            return Ok(false);
        }
        let emitted = self.effects.iter().nth(effects_before).copied();
        match result {
            StepResult::Applied { sequence } | StepResult::Ignored { sequence } => {
                assert_eq!(sequence, self.report.events - self.report.yields);
            }
            StepResult::Yield => unreachable!(),
        }
        if !matches!(event, Event::Connected { .. } | Event::Close { .. })
            || matches!(result, StepResult::Ignored { .. })
        {
            assert!(emitted.is_none());
        }
        self.model.apply(event, result, emitted);
        self.core.assert_invariants();
        assert_eq!(self.core.counts().live as usize, self.model.live.len());
        for &(connection, _) in self.model.live.values() {
            assert!(self.core.is_live(connection));
        }
        if matches!(result, StepResult::Ignored { .. }) {
            self.report.ignored += 1;
        }
        if matches!(emitted, Some(Effect::Rejected { .. })) {
            self.report.rejected += 1;
        }
        self.digest
            .word(if matches!(result, StepResult::Applied { .. }) {
                1
            } else {
                2
            });
        self.digest.word(self.core.state_digest());
        writeln!(
            self.trace,
            "result {result:?} effect={emitted:?} after={:016x}",
            self.core.state_digest()
        )?;
        Ok(true)
    }

    fn record_event(&mut self, event: Event) {
        let (tag, connection, extra) = match event {
            Event::Connected { request_id } => (0, None, request_id),
            Event::Close { connection } => (1, Some(connection), 0),
            Event::Closed {
                connection,
                effect_id,
            } => (2, Some(connection), effect_id),
            Event::Disconnected { connection } => (3, Some(connection), 0),
            Event::Tick { now_ms } => (4, None, now_ms),
        };
        self.digest.word(tag);
        self.digest
            .word(connection.map_or(0, |id| u64::from(id.slot)));
        self.digest.word(connection.map_or(0, |id| id.generation));
        self.digest.word(extra);
    }

    fn deliver_effects(&mut self) -> io::Result<()> {
        while let Some(effect) = self.effects.pop() {
            writeln!(self.trace, "deliver {effect:?}")?;
            self.digest.word(10);
            match effect {
                Effect::Admitted {
                    request_id,
                    connection,
                } => {
                    for word in [
                        0,
                        request_id,
                        u64::from(connection.slot),
                        connection.generation,
                    ] {
                        self.digest.word(word);
                    }
                }
                Effect::Rejected { request_id } => {
                    self.digest.word(1);
                    self.digest.word(request_id);
                }
                Effect::Close {
                    connection,
                    effect_id,
                } => {
                    for word in [
                        2,
                        u64::from(connection.slot),
                        connection.generation,
                        effect_id,
                    ] {
                        self.digest.word(word);
                    }
                    if self.pending.len() == self.pending_capacity {
                        self.complete_next()?;
                    }
                    let deadline = self.core.now_ms() + self.random.next() % 20;
                    self.ordinal += 1;
                    let previous = self.pending.insert(
                        (deadline, self.ordinal),
                        Event::Closed {
                            connection,
                            effect_id,
                        },
                    );
                    assert!(previous.is_none());
                    assert!(self.pending.len() <= self.pending_capacity);
                }
            }
        }
        Ok(())
    }

    fn complete_next(&mut self) -> io::Result<()> {
        if let Some(((deadline, _), event)) = self.pending.pop_first() {
            assert!(self.apply(Event::Tick {
                now_ms: deadline.max(self.core.now_ms())
            })?);
            assert!(self.apply(event)?);
        }
        Ok(())
    }

    fn choose_event(&mut self, request_id: u64) -> Event {
        let slot = (self.random.next() % self.model.generations.len() as u64) as u32;
        let generation = self.model.generations[slot as usize];
        let connection = ConnectionId { slot, generation };
        match self.random.next() % 6 {
            0 | 1 => Event::Connected { request_id },
            2 => Event::Close { connection },
            3 => Event::Disconnected { connection },
            4 => Event::Closed {
                connection: ConnectionId {
                    slot,
                    generation: generation.saturating_sub(1),
                },
                effect_id: self.random.next(),
            },
            _ => {
                let next_ms = self.core.now_ms() + self.random.next() % 10;
                let now_ms = self
                    .pending
                    .first_key_value()
                    .map_or(next_ms, |((deadline, _), _)| next_ms.min(*deadline));
                Event::Tick {
                    now_ms: now_ms.max(self.core.now_ms()),
                }
            }
        }
    }

    fn finish(&mut self) -> io::Result<()> {
        self.deliver_effects()?;
        while !self.pending.is_empty() {
            self.complete_next()?;
        }
        while let Some((&_, &(connection, _))) = self.model.live.first_key_value() {
            assert!(self.apply(Event::Disconnected { connection })?);
        }
        assert_eq!(self.core.counts().live, 0);
        assert_eq!(
            self.core.counts().free as usize,
            self.model.generations.len()
        );
        assert!(self.effects.is_empty());
        Ok(())
    }
}

/// Stream the full trace to the caller; memory use depends on capacities, not step count.
pub fn run(config: Config, trace: &mut dyn Write) -> io::Result<Report> {
    config.validate()?;
    writeln!(
        trace,
        "bare-mq-simulation {VERSION} {PRNG} {} {} {} {}",
        config.seed, config.steps, config.connections, config.effects
    )?;
    let mut harness = Harness {
        core: Core::new(config.connections).map_err(io::Error::other)?,
        effects: Effects::new(config.effects).map_err(io::Error::other)?,
        model: Model {
            live: BTreeMap::new(),
            generations: vec![0; config.connections as usize],
        },
        pending: BTreeMap::new(),
        pending_capacity: config.connections as usize * 2,
        ordinal: 0,
        random: Random(config.seed),
        digest: Digest::new(),
        report: Report {
            events: 0,
            yields: 0,
            ignored: 0,
            rejected: 0,
            trace_digest: 0,
            state_digest: 0,
        },
        trace,
    };
    for step in 0..config.steps {
        if harness
            .pending
            .first_key_value()
            .is_some_and(|((deadline, _), _)| *deadline <= harness.core.now_ms())
        {
            harness.complete_next()?;
        }
        let event = harness.choose_event(u64::from(step));
        if !harness.apply(event)? {
            harness.deliver_effects()?;
            assert!(harness.apply(event)?);
        }
        if harness.random.next().is_multiple_of(3) {
            harness.deliver_effects()?;
        }
    }
    harness.finish()?;
    harness.report.state_digest = harness.core.state_digest();
    harness.report.trace_digest = harness.digest.finish();
    writeln!(harness.trace, "report {:?}", harness.report)?;
    Ok(harness.report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simulation_prng_known_vector() {
        let mut random = Random(0);
        assert_eq!(random.next(), 0xe220_a839_7b1d_cdaf);
        assert_eq!(random.next(), 0x6e78_9e6a_a1b9_65f4);
    }
}
