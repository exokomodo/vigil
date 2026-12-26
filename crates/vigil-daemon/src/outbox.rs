//! Events and counters that the server has not acknowledged yet.

use std::collections::BTreeMap;

use crate::send_order::{SendOrder, take_out};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use vigil_core::{TamperEventKind, TelemetryCounters, TelemetryEvent, TelemetrySeverity};

/// Most events that are kept. With `MAX_EVENT_BYTES` this keeps the saved queue below 8 MiB.
pub const MAX_QUEUED_EVENTS: usize = 2_000;

/// Largest event, as JSON, that is kept with its metadata.
const MAX_EVENT_BYTES: usize = 4_096;

/// Most queued events in one request. The server refuses a body over 2 MiB.
const MAX_BATCH_EVENTS: usize = 250;

/// What is known about events of one kind that a full queue could not keep.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct DroppedEvents {
    /// ID of the event that reports them. It changes with the count, so a server that already has an
    /// earlier count does not take this one for a repeat.
    event_id: String,
    kind: TamperEventKind,
    severity: TelemetrySeverity,
    count: u64,
    first_ts: u64,
    last_ts: u64,
}

impl DroppedEvents {
    fn to_event(&self) -> TelemetryEvent {
        TelemetryEvent {
            event_id: self.event_id.clone(),
            ts: self.last_ts,
            severity: self.severity,
            kind: self.kind,
            metadata: serde_json::json!({
                "reason": "events_dropped_from_full_queue",
                "dropped_events": self.count,
                "first_ts": self.first_ts,
                "last_ts": self.last_ts,
            }),
        }
    }
}

/// Queue of unacknowledged events, in the order they happened, and the counters that go with them.
///
/// It is bounded. When it is full, an event of the lowest severity in it makes room, and the number
/// dropped is reported in an event of the same kind.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outbox {
    events: Vec<TelemetryEvent>,
    counters: TelemetryCounters,
    dropped: BTreeMap<String, DroppedEvents>,
    /// Events queued since they were last written to the journal, even those the queue has dropped
    /// since. Files from before the journal do not have it.
    #[serde(default)]
    unjournaled: Vec<TelemetryEvent>,
    /// How far the events went out. Not saved: a restart begins with the oldest again.
    #[serde(skip)]
    order: SendOrder,
    /// Set while the clock refused the time of the last answer: which of the counters went out by then.
    /// Not saved, so after a restart they go out again.
    #[serde(skip)]
    counters_gone: Option<TelemetryCounters>,
}

/// Part of an [`Outbox`] that fits in one request.
#[derive(Debug, Clone)]
pub struct Batch {
    /// The events to send, those about dropped events first.
    pub events: Vec<TelemetryEvent>,
    /// Where the others are in the queue.
    places: Vec<usize>,
}

impl Outbox {
    /// Queue `event`.
    pub fn push(&mut self, mut event: TelemetryEvent) {
        let size = serde_json::to_vec(&event).map_or(usize::MAX, |json| json.len());
        if size > MAX_EVENT_BYTES {
            event.metadata = serde_json::json!({ "reason": "metadata_too_large", "bytes": size });
        }
        self.unjournaled.push(event.clone());
        self.events.push(event);
        if self.events.len() > MAX_QUEUED_EVENTS {
            self.drop_least_important();
        }
    }

    /// Queue several events.
    pub fn extend(&mut self, events: impl IntoIterator<Item = TelemetryEvent>) {
        for event in events {
            self.push(event);
        }
    }

    /// Add `counters` to those not acknowledged yet.
    pub fn add_counters(&mut self, counters: &TelemetryCounters) {
        self.counters = combine(&self.counters, counters, u64::saturating_add);
    }

    /// Counters that no acknowledged heartbeat carried.
    #[must_use]
    pub const fn counters(&self) -> &TelemetryCounters {
        &self.counters
    }

    /// The counters for the next heartbeat. After a refused answer only what was counted since the last heartbeat,
    /// because the server adds them up and may have the others.
    #[must_use]
    pub fn counters_to_send(&self) -> TelemetryCounters {
        match &self.counters_gone {
            Some(gone) => combine(&self.counters, gone, u64::saturating_sub),
            None => self.counters.clone(),
        }
    }

    /// Forget the counters after a heartbeat with [`Self::counters_to_send`] was acknowledged. Those that
    /// went out before it without an answer that counts stay, and go out with the next one.
    pub fn acknowledge_counters(&mut self) {
        self.counters = self.counters_gone.take().unwrap_or_default();
    }

    /// The clock refused the time of the answer to a heartbeat with [`Self::next_batch`] and
    /// [`Self::counters_to_send`]. Everything stays. The next heartbeat begins with the events that never
    /// went out. Nothing may be queued between [`Self::next_batch`] and this call.
    pub fn keep_after_refusal(&mut self) {
        self.order.keep(self.events.len(), MAX_BATCH_EVENTS);
        self.counters_gone = Some(self.counters.clone());
    }

    /// Whether some event never went out.
    #[must_use]
    pub const fn has_never_sent(&self) -> bool {
        self.order.has_never_sent(self.events.len())
    }

    /// Events queued since [`Self::mark_journaled`] last ran, oldest first.
    #[must_use]
    pub fn unjournaled(&self) -> &[TelemetryEvent] {
        &self.unjournaled
    }

    /// Forget the first `count` of [`Self::unjournaled`], which are in the journal now.
    pub fn mark_journaled(&mut self, count: usize) {
        self.unjournaled.drain(..count.min(self.unjournaled.len()));
    }

    /// Whether every event was acknowledged.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.events.is_empty() && self.dropped.is_empty()
    }

    /// The oldest events, as many as one request may carry. After a refused answer, those that never went out
    /// come before the others, which take turns.
    #[must_use]
    pub fn next_batch(&self) -> Batch {
        let places = self.order.next(self.events.len(), MAX_BATCH_EVENTS);
        let dropped = self.dropped.values().map(DroppedEvents::to_event);
        Batch {
            events: dropped
                .chain(places.iter().map(|&place| self.events[place].clone()))
                .collect(),
            places,
        }
    }

    /// Forget what `batch` carried after the server acknowledged it, and nothing else. Nothing may be queued between
    /// [`Self::next_batch`] and this call.
    pub fn acknowledge(&mut self, batch: &Batch) {
        take_out(&mut self.events, &mut self.order, &batch.places);
        self.dropped.clear();
    }

    /// Drop the oldest event of the kind that takes up the most room at the lowest severity, so that a
    /// flood of one kind cannot push out the others.
    fn drop_least_important(&mut self) {
        let Some(lowest) = self.events.iter().map(importance).min() else {
            return;
        };
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        for event in self.events.iter().filter(|e| importance(e) == lowest) {
            *counts.entry(event.kind.as_str()).or_default() += 1;
        }
        let Some((kind, _)) = counts.into_iter().max_by_key(|(_, count)| *count) else {
            return;
        };
        let Some(index) = self
            .events
            .iter()
            .position(|e| importance(e) == lowest && e.kind.as_str() == kind)
        else {
            return;
        };
        let event = self.events.remove(index);
        self.order.remove(index);
        let entry = self
            .dropped
            .entry(event.kind.as_str().to_owned())
            .or_insert_with(|| DroppedEvents {
                event_id: String::new(),
                kind: event.kind,
                severity: event.severity,
                count: 0,
                first_ts: event.ts,
                last_ts: event.ts,
            });
        entry.event_id = format!("evt_{}", Uuid::new_v4().simple());
        entry.severity = entry.severity.max(event.severity);
        entry.count = entry.count.saturating_add(1);
        entry.first_ts = entry.first_ts.min(event.ts);
        entry.last_ts = entry.last_ts.max(event.ts);
    }
}

/// Each counter of `a` and `b` put together by `with`.
fn combine(
    a: &TelemetryCounters,
    b: &TelemetryCounters,
    with: fn(u64, u64) -> u64,
) -> TelemetryCounters {
    TelemetryCounters {
        dns_queries_total: with(a.dns_queries_total, b.dns_queries_total),
        dns_blocked: with(a.dns_blocked, b.dns_blocked),
        sni_blocked: with(a.sni_blocked, b.sni_blocked),
        bypass_attempts_blocked: with(a.bypass_attempts_blocked, b.bypass_attempts_blocked),
    }
}

/// How much an event matters when the queue is full. The server needs both reports of a release to
/// recognize it, so they rank with tampering although their severity is low.
fn importance(event: &TelemetryEvent) -> TelemetrySeverity {
    match event.kind {
        TamperEventKind::CleanUnenroll | TamperEventKind::OfflineUnlockUsed => {
            event.severity.max(TelemetrySeverity::HighTamper)
        }
        _ => event.severity,
    }
}

#[cfg(test)]
mod tests {
    use vigil_core::ContentReport;

    use super::*;

    fn event(kind: TamperEventKind, severity: TelemetrySeverity, ts: u64) -> TelemetryEvent {
        TelemetryEvent {
            event_id: format!("evt_{ts}"),
            ts,
            severity,
            kind,
            metadata: serde_json::json!({}),
        }
    }

    fn doh(ts: u64) -> TelemetryEvent {
        event(
            TamperEventKind::BypassDohAttempt,
            TelemetrySeverity::Warn,
            ts,
        )
    }

    fn tamper(ts: u64) -> TelemetryEvent {
        event(
            TamperEventKind::FirewallRuleTamper,
            TelemetrySeverity::HighTamper,
            ts,
        )
    }

    const LIMIT: u64 = MAX_QUEUED_EVENTS as u64;

    #[test]
    fn a_report_of_dropped_findings_follows_the_content_contract() {
        let mut outbox = Outbox::default();
        for ts in 0..=2_000 {
            outbox.push(event(
                TamperEventKind::LocalAiFlagged,
                TelemetrySeverity::Warn,
                ts,
            ));
        }
        let report = &outbox.next_batch().events[0];
        assert!(matches!(
            ContentReport::from_event(report),
            Ok(ContentReport::Dropped(dropped)) if dropped.dropped_events == 1
        ));
    }

    #[test]
    fn events_leave_the_queue_only_when_acknowledged() {
        let mut outbox = Outbox::default();
        let sent: Vec<_> = (0..MAX_BATCH_EVENTS as u64 + 5).map(doh).collect();
        outbox.extend(sent.clone());

        assert_eq!(outbox.next_batch().events, outbox.next_batch().events);
        let mut received = Vec::new();
        while !outbox.is_empty() {
            let batch = outbox.next_batch();
            outbox.acknowledge(&batch);
            assert!(batch.events.len() <= MAX_BATCH_EVENTS);
            received.extend(batch.events);
        }
        assert_eq!(received, sent);
    }

    #[test]
    fn a_full_queue_drops_the_least_severe_events_and_counts_them() {
        let mut outbox = Outbox::default();
        outbox.push(tamper(0));
        outbox.push(event(
            TamperEventKind::CleanUnenroll,
            TelemetrySeverity::Info,
            1,
        ));
        outbox.extend((2..LIMIT + 10).map(doh));

        assert_eq!(outbox.events.len(), MAX_QUEUED_EVENTS);
        assert_eq!(outbox.events[0].ts, 0);
        assert_eq!(outbox.events[1].ts, 1);
        assert_eq!(outbox.events[2].ts, 12);

        let report = &outbox.next_batch().events[0];
        assert_eq!(report.kind, TamperEventKind::BypassDohAttempt);
        assert_eq!(report.metadata["dropped_events"], 10);
        assert_eq!(report.metadata["first_ts"], 2);
        assert_eq!(report.metadata["last_ts"], 11);
    }

    #[test]
    fn a_minor_event_never_displaces_a_severe_one() {
        let mut outbox = Outbox::default();
        outbox.extend((0..LIMIT).map(tamper));
        outbox.push(doh(LIMIT));

        assert_eq!(outbox.events.len(), MAX_QUEUED_EVENTS);
        assert!(outbox.events.iter().all(|e| *e == tamper(e.ts)));
        assert_eq!(outbox.next_batch().events[0].metadata["dropped_events"], 1);
    }

    #[test]
    fn a_flood_of_one_kind_does_not_push_out_another_of_the_same_severity() {
        let mut outbox = Outbox::default();
        let rare = event(
            TamperEventKind::ClockTamper,
            TelemetrySeverity::HighTamper,
            0,
        );
        outbox.push(rare.clone());
        outbox.extend((1..LIMIT + 100).map(tamper));
        assert_eq!(outbox.events[0], rare);
    }

    #[test]
    fn a_new_count_of_dropped_events_is_a_new_event() {
        let mut outbox = Outbox::default();
        outbox.extend((0..=LIMIT).map(doh));
        let first = outbox.next_batch().events[0].clone();
        assert_eq!(outbox.next_batch().events[0], first);
        outbox.push(doh(LIMIT + 1));
        let second = outbox.next_batch().events[0].clone();
        assert_eq!(second.metadata["dropped_events"], 2);
        assert_ne!(first.event_id, second.event_id);
    }

    #[test]
    fn oversized_metadata_is_replaced_by_its_size() {
        let mut outbox = Outbox::default();
        let mut large = tamper(1);
        large.metadata = serde_json::json!({ "text": "x".repeat(MAX_EVENT_BYTES) });
        outbox.push(large);
        let kept = &outbox.next_batch().events[0];
        assert_eq!(kept.metadata["reason"], "metadata_too_large");
        assert_eq!(kept.kind, TamperEventKind::FirewallRuleTamper);
    }

    #[test]
    fn every_event_waits_for_the_journal_even_after_the_queue_drops_it() {
        let mut outbox = Outbox::default();
        outbox.push(tamper(0));
        outbox.extend((1..=LIMIT).map(doh));
        let batch = outbox.next_batch();
        outbox.acknowledge(&batch);
        assert_eq!(outbox.unjournaled().len(), MAX_QUEUED_EVENTS + 1);
        assert_eq!(outbox.unjournaled()[1], doh(1));
        outbox.mark_journaled(MAX_QUEUED_EVENTS);
        assert_eq!(outbox.unjournaled(), [doh(LIMIT)]);
    }

    #[test]
    fn counters_add_up_until_acknowledged() {
        let mut outbox = Outbox::default();
        let counters = TelemetryCounters {
            dns_queries_total: 5,
            dns_blocked: 3,
            sni_blocked: 2,
            bypass_attempts_blocked: 1,
        };
        outbox.add_counters(&counters);
        outbox.add_counters(&counters);
        assert_eq!(
            *outbox.counters(),
            TelemetryCounters {
                dns_queries_total: 10,
                dns_blocked: 6,
                sni_blocked: 4,
                bypass_attempts_blocked: 2,
            }
        );
        outbox.acknowledge_counters();
        assert_eq!(*outbox.counters(), TelemetryCounters::default());
    }

    #[test]
    fn after_a_refused_answer_counters_go_out_twice_at_most() {
        let lookups = |count| TelemetryCounters {
            dns_queries_total: count,
            ..TelemetryCounters::default()
        };
        let mut outbox = Outbox::default();
        outbox.add_counters(&lookups(5));
        assert_eq!(outbox.counters_to_send(), lookups(5));
        outbox.keep_after_refusal();
        for _ in 0..3 {
            // The server compares the lookups of an hour with the use of the device, so new ones do not wait.
            outbox.add_counters(&lookups(2));
            assert_eq!(outbox.counters_to_send(), lookups(2));
            outbox.keep_after_refusal();
        }
        let saved = serde_json::to_string(&outbox).expect("json");
        let restarted: Outbox = serde_json::from_str(&saved).expect("outbox");
        assert_eq!(restarted.counters_to_send(), lookups(11));

        outbox.add_counters(&lookups(1));
        assert_eq!(outbox.counters_to_send(), lookups(1));
        outbox.acknowledge_counters();
        assert_eq!(outbox.counters_to_send(), lookups(11));
        outbox.acknowledge_counters();
        assert_eq!(outbox.counters_to_send(), lookups(0));
    }

    #[test]
    fn after_a_refused_answer_every_event_goes_out_and_none_is_forgotten() {
        let mut outbox = Outbox::default();
        let waiting = MAX_BATCH_EVENTS as u64 + 50;
        outbox.extend((0..waiting).map(doh));
        let times = |batch: &Batch| batch.events.iter().map(|e| e.ts).collect::<Vec<_>>();
        assert_eq!(times(&outbox.next_batch()), (0..250).collect::<Vec<_>>());
        outbox.keep_after_refusal();
        assert!(outbox.has_never_sent());
        outbox.push(tamper(waiting));
        let second = outbox.next_batch();
        assert_eq!(second.events.len(), MAX_BATCH_EVENTS);
        assert!(times(&second).ends_with(&(250..=waiting).collect::<Vec<_>>()));
        outbox.keep_after_refusal();
        assert!(!outbox.has_never_sent());
        assert_eq!(outbox.events.len() as u64, waiting + 1);

        // This batch is not at the front. Its answer counts, and only what it carried is forgotten.
        let third = outbox.next_batch();
        outbox.acknowledge(&third);
        let left: Vec<u64> = outbox.events.iter().map(|e| e.ts).collect();
        assert_eq!(left.len(), 51);
        assert!(left.iter().all(|ts| !times(&third).contains(ts)));
        let fourth = outbox.next_batch();
        assert_eq!(times(&fourth), left);
        outbox.acknowledge(&fourth);
        assert!(outbox.is_empty());
    }
}
