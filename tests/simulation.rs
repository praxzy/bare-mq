use bare_mq::core::{ConnectionId, Core, Counts, Effect, Effects, Event, StepError, StepResult};
use bare_mq::simulation::{self, Config};

fn connect(core: &mut Core, effects: &mut Effects, request_id: u64) -> ConnectionId {
    assert!(matches!(
        core.step(Event::Connected { request_id }, effects).unwrap(),
        StepResult::Applied { .. }
    ));
    let Some(Effect::Admitted { connection, .. }) = effects.pop() else {
        panic!("not admitted")
    };
    connection
}

#[test]
fn simulation_full_effect_queue_yields_without_mutation() {
    let mut core = Core::new(2).unwrap();
    let mut effects = Effects::new(1).unwrap();
    core.step(Event::Connected { request_id: 1 }, &mut effects)
        .unwrap();
    let before = core.state_digest();
    let pending: Vec<_> = effects.iter().copied().collect();
    let event = Event::Connected { request_id: 2 };
    assert_eq!(core.step(event, &mut effects), Ok(StepResult::Yield));
    assert_eq!(core.state_digest(), before);
    assert_eq!(effects.iter().copied().collect::<Vec<_>>(), pending);
    effects.pop();
    assert_eq!(
        core.step(event, &mut effects),
        Ok(StepResult::Applied { sequence: 2 })
    );
    assert_eq!(core.counts().live, 2);
    core.assert_invariants();
}

#[test]
fn simulation_close_completion_requires_generation_and_effect_id() {
    let mut core = Core::new(1).unwrap();
    let mut effects = Effects::new(1).unwrap();
    let old = connect(&mut core, &mut effects, 1);
    core.step(Event::Close { connection: old }, &mut effects)
        .unwrap();
    let Some(Effect::Close { effect_id, .. }) = effects.pop() else {
        panic!("missing close")
    };
    assert!(matches!(
        core.step(
            Event::Closed {
                connection: old,
                effect_id: effect_id + 1
            },
            &mut effects
        )
        .unwrap(),
        StepResult::Ignored { .. }
    ));
    assert!(core.is_live(old));
    core.step(Event::Disconnected { connection: old }, &mut effects)
        .unwrap();
    let new = connect(&mut core, &mut effects, 2);
    assert_eq!(old.slot, new.slot);
    assert_ne!(old.generation, new.generation);
    for event in [
        Event::Closed {
            connection: old,
            effect_id,
        },
        Event::Disconnected { connection: old },
        Event::Close { connection: old },
    ] {
        assert!(matches!(
            core.step(event, &mut effects).unwrap(),
            StepResult::Ignored { .. }
        ));
        assert!(core.is_live(new));
    }
    core.assert_invariants();
}

#[test]
fn simulation_control_completion_progresses_with_full_output() {
    let mut core = Core::new(1).unwrap();
    let mut effects = Effects::new(1).unwrap();
    let connection = connect(&mut core, &mut effects, 1);
    core.step(Event::Close { connection }, &mut effects)
        .unwrap();
    let Some(Effect::Close { effect_id, .. }) = effects.pop() else {
        panic!("missing close")
    };
    core.step(Event::Connected { request_id: 2 }, &mut effects)
        .unwrap();
    assert_eq!(effects.len(), 1);
    core.step(
        Event::Closed {
            connection,
            effect_id,
        },
        &mut effects,
    )
    .unwrap();
    assert_eq!(
        core.counts(),
        Counts {
            free: 1,
            live: 0,
            retired: 0
        }
    );
    assert_eq!(effects.pop(), Some(Effect::Rejected { request_id: 2 }));
    assert!(matches!(
        core.step(
            Event::Closed {
                connection,
                effect_id
            },
            &mut effects
        )
        .unwrap(),
        StepResult::Ignored { .. }
    ));
    core.assert_invariants();
}

#[test]
fn simulation_clock_rollback_is_rejected_atomically() {
    let mut core = Core::new(1).unwrap();
    let mut effects = Effects::new(1).unwrap();
    core.step(Event::Tick { now_ms: 20 }, &mut effects).unwrap();
    let before = core.state_digest();
    assert_eq!(
        core.step(Event::Tick { now_ms: 19 }, &mut effects),
        Err(StepError::TimeWentBackwards)
    );
    assert_eq!(core.state_digest(), before);
    assert_eq!(core.now_ms(), 20);
}

#[test]
fn simulation_close_yields_then_completes_once() {
    let mut core = Core::new(1).unwrap();
    let mut effects = Effects::new(1).unwrap();
    let connection = connect(&mut core, &mut effects, 1);
    core.step(Event::Connected { request_id: 2 }, &mut effects)
        .unwrap();
    let before = core.state_digest();
    assert_eq!(
        core.step(Event::Close { connection }, &mut effects),
        Ok(StepResult::Yield)
    );
    assert_eq!(core.state_digest(), before);
    assert_eq!(effects.pop(), Some(Effect::Rejected { request_id: 2 }));
    core.step(Event::Close { connection }, &mut effects)
        .unwrap();
    assert!(matches!(
        core.step(Event::Close { connection }, &mut effects)
            .unwrap(),
        StepResult::Ignored { .. }
    ));
    assert_eq!(effects.len(), 1);
    let Some(Effect::Close { effect_id, .. }) = effects.pop() else {
        panic!("missing close")
    };
    core.step(
        Event::Closed {
            connection,
            effect_id,
        },
        &mut effects,
    )
    .unwrap();
    assert_eq!(
        core.counts(),
        Counts {
            free: 1,
            live: 0,
            retired: 0
        }
    );
    core.assert_invariants();
}

#[test]
fn simulation_version_one_golden_replay() {
    let report = simulation::run(Config::default(), &mut std::io::sink()).unwrap();
    assert_eq!(simulation::VERSION, 1);
    assert_eq!(report.events, 1256);
    assert_eq!(report.trace_digest, 7_906_501_338_435_169_095);
    assert_eq!(report.state_digest, 7_659_125_818_521_567_808);
}

#[test]
fn simulation_same_seed_replays_exact_trace() {
    let config = Config {
        connections: 1,
        effects: 1,
        ..Config::default()
    };
    let mut first = Vec::new();
    let mut second = Vec::new();
    let report = simulation::run(config, &mut first).unwrap();
    assert_eq!(report, simulation::run(config, &mut second).unwrap());
    assert_eq!(first, second);
    assert!(report.yields > 0);
    assert!(report.ignored > 0);
    assert!(report.rejected > 0);
}

#[test]
fn simulation_seed_sweep() {
    for seed in 0..100 {
        let config = Config {
            seed,
            connections: 1 + (seed % 8) as u32,
            effects: 1 + (seed % 3) as u16,
            ..Config::default()
        };
        simulation::run(config, &mut std::io::sink()).unwrap();
    }
}

#[test]
fn simulation_rejects_invalid_capacities_and_unknown_slots() {
    assert!(Core::new(0).is_err());
    assert!(Effects::new(0).is_err());
    assert!(
        simulation::run(
            Config {
                steps: 0,
                ..Config::default()
            },
            &mut std::io::sink()
        )
        .is_err()
    );
    let mut core = Core::new(1).unwrap();
    let mut effects = Effects::new(1).unwrap();
    let connection = ConnectionId {
        slot: u32::MAX,
        generation: u64::MAX,
    };
    assert!(matches!(
        core.step(Event::Disconnected { connection }, &mut effects)
            .unwrap(),
        StepResult::Ignored { .. }
    ));
    core.assert_invariants();
}
