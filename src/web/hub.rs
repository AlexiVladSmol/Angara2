//! Shared event ring, snapshot cache and SSE fanout state.
//!
//! The web service keeps exactly one upstream writer subscription. This module
//! stores its bounded event ring and the last snapshot so every browser session
//! follows its own cursor without multiplying writer requests.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};
use std::time::{Duration, Instant};

/// Cached snapshots older than this are refreshed on the next read.
const SNAPSHOT_TTL: Duration = Duration::from_secs(5);

use serde_json::Value;
use tokio::sync::broadcast;

use crate::control_protocol::Event;

/// One message delivered to SSE sessions.
#[derive(Clone, Debug)]
pub enum HubMessage {
    /// A new event after the subscriber's cursor.
    Event(Event),
    /// The cursor is no longer usable; the client must fetch a snapshot.
    Resync {
        /// Latest cursor known to the hub.
        cursor: u64,
        /// Safe reason string.
        reason: &'static str,
    },
}

/// Shared safe status for the overview screen.
#[derive(Clone, Debug)]
pub struct HubStatus {
    /// Whether the upstream writer subscription is currently connected.
    pub connected: bool,
    /// Whether the cached snapshot may be older than the writer state.
    pub stale: bool,
    /// Safe connection error class, if any.
    pub last_error: Option<&'static str>,
    /// Age of the last received event in milliseconds.
    pub last_event_age_ms: Option<u64>,
    /// Latest event cursor known to the hub.
    pub latest_cursor: u64,
    /// Writer instance identifier, if a snapshot has been received.
    pub instance_id: Option<String>,
}

/// Bounded hub shared by all web sessions.
pub struct EventHub {
    ring: Mutex<VecDeque<Event>>,
    capacity: usize,
    latest: AtomicU64,
    sender: broadcast::Sender<HubMessage>,
    snapshot: RwLock<Option<Value>>,
    snapshot_at: Mutex<Option<Instant>>,
    instance_id: RwLock<Option<String>>,
    stale: AtomicBool,
    connected: AtomicBool,
    last_error: RwLock<Option<&'static str>>,
    last_event: Mutex<Option<Instant>>,
}

impl EventHub {
    /// Creates a hub with the configured event-ring capacity.
    pub fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        let (sender, _) = broadcast::channel(capacity);
        Self {
            ring: Mutex::new(VecDeque::new()),
            capacity,
            latest: AtomicU64::new(0),
            sender,
            snapshot: RwLock::new(None),
            snapshot_at: Mutex::new(None),
            instance_id: RwLock::new(None),
            stale: AtomicBool::new(true),
            connected: AtomicBool::new(false),
            last_error: RwLock::new(None),
            last_event: Mutex::new(None),
        }
    }

    /// Creates a receiver before reading the ring so no live event is lost.
    pub fn subscribe(&self) -> broadcast::Receiver<HubMessage> {
        self.sender.subscribe()
    }

    /// Latest event cursor.
    pub fn latest(&self) -> u64 {
        self.latest.load(Ordering::Acquire)
    }

    /// Cursor for replaying the newest `limit` retained events. An empty ring
    /// starts at the latest cursor so the client does not receive a spurious
    /// resync before the first event.
    pub fn replay_cursor(&self, limit: usize) -> u64 {
        let latest = self.latest();
        let Ok(ring) = self.ring.lock() else {
            return latest;
        };
        let Some(oldest) = ring.front().map(|event| event.cursor) else {
            return latest;
        };
        latest
            .saturating_sub(limit as u64)
            .max(oldest.saturating_sub(1))
    }

    /// Publishes one event to the ring and live subscribers.
    pub fn publish(&self, event: Event) {
        let cursor = event.cursor;
        {
            let Ok(mut ring) = self.ring.lock() else {
                return;
            };
            ring.push_back(event.clone());
            while ring.len() > self.capacity {
                ring.pop_front();
            }
        }
        self.latest.fetch_max(cursor, Ordering::AcqRel);
        self.stale.store(true, Ordering::Release);
        if let Ok(mut last) = self.last_event.lock() {
            *last = Some(Instant::now());
        }
        let _ = self.sender.send(HubMessage::Event(event));
    }

    /// Publishes a resync notice to every session.
    pub fn resync(&self, cursor: u64, reason: &'static str) {
        self.latest.store(cursor, Ordering::Release);
        self.stale.store(true, Ordering::Release);
        let _ = self.sender.send(HubMessage::Resync { cursor, reason });
    }

    /// Installs a snapshot. Returns true when the writer instance changed or
    /// the cursor moved backwards, which requires a resync for all sessions.
    pub fn install_snapshot(&self, value: Value) -> bool {
        let cursor = value
            .get("event_cursor")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| self.latest());
        let instance = value
            .get("instance_id")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let mut changed = false;
        {
            let Ok(mut stored) = self.instance_id.write() else {
                return false;
            };
            match (stored.as_deref(), instance.as_deref()) {
                (Some(old), Some(new)) if old != new => {
                    changed = true;
                    *stored = Some(new.to_owned());
                }
                (None, Some(new)) => *stored = Some(new.to_owned()),
                _ => {}
            }
        }
        if !changed && cursor < self.latest() {
            changed = true;
        }
        if changed {
            if let Ok(mut ring) = self.ring.lock() {
                ring.clear();
            }
            self.latest.store(cursor, Ordering::Release);
        } else {
            self.latest.fetch_max(cursor, Ordering::AcqRel);
        }
        if let Ok(mut snapshot) = self.snapshot.write() {
            *snapshot = Some(value);
        }
        if let Ok(mut at) = self.snapshot_at.lock() {
            *at = Some(Instant::now());
        }
        if let Ok(mut error) = self.last_error.write() {
            *error = None;
        }
        if changed {
            self.resync(cursor, "writer_restarted");
        }
        self.stale.store(false, Ordering::Release);
        changed
    }

    /// Returns the cached snapshot and whether it is stale.
    pub fn snapshot(&self) -> Option<(Value, bool)> {
        self.snapshot
            .read()
            .ok()
            .and_then(|snapshot| snapshot.clone())
            .map(|value| {
                (
                    value,
                    self.stale.load(Ordering::Acquire) || self.snapshot_expired(),
                )
            })
    }

    /// Marks the cached snapshot stale without dropping it.
    pub fn mark_stale(&self) {
        self.stale.store(true, Ordering::Release);
    }

    /// Returns events after `cursor`, or the latest cursor when a resync is
    /// required because the cursor is outside the retained ring.
    pub fn events_since(&self, cursor: u64) -> Result<Vec<Event>, u64> {
        let latest = self.latest();
        if cursor > latest {
            return Err(latest);
        }
        let Ok(ring) = self.ring.lock() else {
            return Err(latest);
        };
        if ring.is_empty() {
            return if cursor < latest {
                Err(latest)
            } else {
                Ok(Vec::new())
            };
        }
        let oldest = ring.front().map(|event| event.cursor).unwrap_or(latest);
        if cursor.saturating_add(1) < oldest {
            return Err(latest);
        }
        Ok(ring
            .iter()
            .filter(|event| event.cursor > cursor)
            .cloned()
            .collect())
    }

    fn snapshot_expired(&self) -> bool {
        self.snapshot_at
            .lock()
            .ok()
            .and_then(|at| *at)
            .is_some_and(|at| at.elapsed() >= SNAPSHOT_TTL)
    }

    /// Updates upstream connection state.
    pub fn set_connected(&self, connected: bool, error: Option<&'static str>) {
        self.connected.store(connected, Ordering::Release);
        if let Ok(mut stored) = self.last_error.write() {
            *stored = error;
        }
        if !connected {
            self.stale.store(true, Ordering::Release);
        }
    }

    /// Safe current status.
    pub fn status(&self) -> HubStatus {
        let last_event_age_ms = self
            .last_event
            .lock()
            .ok()
            .and_then(|last| *last)
            .map(|last| last.elapsed().as_millis() as u64);
        HubStatus {
            connected: self.connected.load(Ordering::Acquire),
            stale: self.stale.load(Ordering::Acquire) || self.snapshot_expired(),
            last_error: self.last_error.read().ok().and_then(|error| *error),
            last_event_age_ms,
            latest_cursor: self.latest(),
            instance_id: self
                .instance_id
                .read()
                .ok()
                .and_then(|instance| instance.clone()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control_protocol::EventKind;
    use serde_json::json;

    fn event(cursor: u64) -> Event {
        Event {
            cursor,
            kind: EventKind::ConfigApplied,
            at: "2026-11-29T10:00:00Z".to_owned(),
            generation: 42,
            config_version: None,
            users_version: None,
            username: None,
            detail: None,
        }
    }

    #[test]
    fn ring_resync_and_instance_change_are_bounded() {
        let hub = EventHub::new(2);
        let mut receiver = hub.subscribe();
        assert!(!hub.install_snapshot(json!({"event_cursor": 4, "instance_id": "a"})));
        assert_eq!(hub.replay_cursor(32), 4);
        for cursor in 5..=6 {
            hub.publish(event(cursor));
        }
        assert!(matches!(receiver.try_recv(), Ok(HubMessage::Event(_))));
        assert_eq!(hub.replay_cursor(32), 4);
        assert!(hub.events_since(6).expect("live cursor").is_empty());
        assert_eq!(hub.events_since(5).expect("one event").len(), 1);
        assert_eq!(hub.events_since(1).unwrap_err(), 6);
        assert!(hub.status().stale);

        assert!(!hub.install_snapshot(json!({"event_cursor": 6, "instance_id": "a"})));
        assert!(!hub.status().stale);
        assert!(hub.install_snapshot(json!({"event_cursor": 1, "instance_id": "b"})));
        assert_eq!(hub.latest(), 1);
        assert!(hub.events_since(0).is_err());
        assert_eq!(hub.events_since(1).expect("new cursor").len(), 0);
    }
}
