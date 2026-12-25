use std::fmt;

const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;
pub const MAX_CONNECTIONS: u32 = 1_000_000;

#[derive(Clone, Debug)]
pub struct Limits {
    pub connections: u32,
    pub packet_bytes: u32,
    pub topic_bytes: u16,
    pub topic_levels: u16,
    pub subscriptions_per_session: u16,
    pub subscriptions_global: u32,
    pub queued_messages_per_session: u16,
    pub queued_bytes_per_session: u64,
    pub inflight_per_session: u16,
    pub payload_bytes_global: u64,
    pub queued_bytes_global: u64,
    pub retained_entries: u32,
    pub retained_bytes: u64,
    pub packets_per_read: u16,
    pub events_per_batch: u16,
    pub delivery_steps_per_turn: u16,
    pub timer_expirations_per_turn: u16,
    pub connect_timeout_ms: u64,
    pub stalled_write_timeout_ms: u64,
    pub timer_granularity_ms: u64,
    pub batch_delay_us: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            connections: 100_000,
            packet_bytes: 64 * 1024,
            topic_bytes: 256,
            topic_levels: 32,
            subscriptions_per_session: 32,
            subscriptions_global: 1_000_000,
            queued_messages_per_session: 64,
            queued_bytes_per_session: 64 * KIB,
            inflight_per_session: 32,
            payload_bytes_global: 256 * MIB,
            queued_bytes_global: 256 * MIB,
            retained_entries: 100_000,
            retained_bytes: 128 * MIB,
            packets_per_read: 64,
            events_per_batch: 256,
            delivery_steps_per_turn: 1024,
            timer_expirations_per_turn: 1024,
            connect_timeout_ms: 5000,
            stalled_write_timeout_ms: 10_000,
            timer_granularity_ms: 10,
            batch_delay_us: 50,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConfigError(pub &'static str);

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for ConfigError {}

impl Limits {
    /// Validate arithmetic and relationships before future pool allocation.
    /// Global budgets may be smaller than the sum of per-session ceilings.
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.validate_nonzero()?;
        if self.connections > MAX_CONNECTIONS {
            return Err(ConfigError("connections exceed the supported ceiling"));
        }
        if !(2..=268_435_460).contains(&self.packet_bytes) {
            return Err(ConfigError("packet bytes outside MQTT framing range"));
        }
        if u32::from(self.topic_bytes) > self.packet_bytes {
            return Err(ConfigError("topic bytes exceed packet budget"));
        }
        if self.retained_bytes > self.payload_bytes_global {
            return Err(ConfigError("retained bytes exceed shared payload budget"));
        }
        if self.queued_bytes_per_session > self.queued_bytes_global {
            return Err(ConfigError("session queue exceeds global queue budget"));
        }
        if self.timer_granularity_ms > self.connect_timeout_ms
            || self.timer_granularity_ms > self.stalled_write_timeout_ms
        {
            return Err(ConfigError(
                "timer granularity exceeds a connection deadline",
            ));
        }
        u64::from(self.connections)
            .checked_mul(self.queued_bytes_per_session)
            .ok_or(ConfigError("aggregate queue ceiling overflows"))?;
        u64::from(self.connections)
            .checked_mul(u64::from(self.subscriptions_per_session))
            .ok_or(ConfigError("aggregate subscription ceiling overflows"))?;
        self.payload_bytes_global
            .checked_add(self.queued_bytes_global)
            .ok_or(ConfigError("combined accounting ceilings overflow"))?;
        Ok(())
    }

    fn validate_nonzero(&self) -> Result<(), ConfigError> {
        let budgets = [
            u64::from(self.connections),
            u64::from(self.packet_bytes),
            u64::from(self.topic_bytes),
            u64::from(self.topic_levels),
            u64::from(self.subscriptions_per_session),
            u64::from(self.subscriptions_global),
            u64::from(self.queued_messages_per_session),
            self.queued_bytes_per_session,
            u64::from(self.inflight_per_session),
            self.payload_bytes_global,
            self.queued_bytes_global,
            u64::from(self.retained_entries),
            self.retained_bytes,
            u64::from(self.packets_per_read),
            u64::from(self.events_per_batch),
            u64::from(self.delivery_steps_per_turn),
            u64::from(self.timer_expirations_per_turn),
            self.connect_timeout_ms,
            self.stalled_write_timeout_ms,
            self.timer_granularity_ms,
            self.batch_delay_us,
        ];
        if budgets.contains(&0) {
            return Err(ConfigError("all starting budgets must be nonzero"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_allow_oversubscription_of_global_queues() {
        let limits = Limits::default();
        assert!(
            u64::from(limits.connections) * limits.queued_bytes_per_session
                > limits.queued_bytes_global
        );
        assert_eq!(limits.validate(), Ok(()));
    }

    #[test]
    fn rejects_invalid_capacity_relationships() {
        let cases = [
            Limits {
                connections: MAX_CONNECTIONS + 1,
                ..Limits::default()
            },
            Limits {
                events_per_batch: 0,
                ..Limits::default()
            },
            Limits {
                retained_bytes: 257 * MIB,
                ..Limits::default()
            },
            Limits {
                packet_bytes: 268_435_461,
                ..Limits::default()
            },
            Limits {
                packet_bytes: 1,
                topic_bytes: 1,
                ..Limits::default()
            },
            Limits {
                timer_granularity_ms: 5001,
                ..Limits::default()
            },
        ];
        for limits in cases {
            assert!(
                limits.validate().is_err(),
                "accepted invalid limits: {limits:?}"
            );
        }
    }

    #[test]
    fn rejects_overflow_without_panicking() {
        let limits = Limits {
            queued_bytes_per_session: u64::MAX / 2,
            queued_bytes_global: u64::MAX / 2,
            ..Limits::default()
        };
        assert_eq!(
            limits.validate(),
            Err(ConfigError("aggregate queue ceiling overflows"))
        );
    }
}
