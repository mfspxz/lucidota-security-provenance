//! sec-006 Provenance chain.
//!
//! Append-only, hash-chained record of every artifact: who made it, from
//! what inputs, when. Chain link = BLAKE3(prev_hash || event_bytes).
//! `verify()` replays the chain; any edit, deletion, or reorder is detected.
//! Events carry artifact hashes (BLAKE3 of content), not content.


mod organelle;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Error, Debug, PartialEq, Eq)]
pub enum ProvenanceError {
    #[error("chain verification failed at seq {0}")]
    ChainBroken(u64),
    #[error("artifact {0} has no provenance record")]
    Untraced(String),
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Event {
    pub seq: u64,
    pub ts_unix: u64,
    pub actor: String,
    /// What happened: created | transformed | imported | sealed | deployed ...
    pub kind: String,
    pub artifact_id: String,
    /// BLAKE3 hex of the artifact content at this event.
    pub artifact_hash: String,
    /// Artifact ids this one derives from (empty = origin).
    pub inputs: Vec<String>,
    pub prev_hash: String,
    pub hash: String,
}

impl Event {
    fn compute_hash(seq: u64, ts: u64, actor: &str, kind: &str, artifact_id: &str,
                    artifact_hash: &str, inputs: &[String], prev_hash: &str) -> String {
        let body = format!("{}|{}|{}|{}|{}|{}|{}|{}",
            seq, ts, actor, kind, artifact_id, artifact_hash,
            inputs.join(","), prev_hash);
        blake3::hash(body.as_bytes()).to_hex().to_string()
    }
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The provenance chain. Append-only by construction: no removal API exists.
pub struct Chain {
    events: Vec<Event>,
    /// artifact_id -> latest seq (lineage queries)
    latest: std::collections::HashMap<String, u64>,
}

impl Chain {
    pub fn new() -> Self {
        Self { events: Vec::new(), latest: std::collections::HashMap::new() }
    }

    /// Record an event. Returns the event's hash (its receipt).
    pub fn record(&mut self, actor: &str, kind: &str, artifact_id: &str,
                 artifact_hash: &str, inputs: &[String]) -> String {
        let seq = self.events.len() as u64;
        let prev_hash = self.events.last()
            .map(|e| e.hash.clone())
            .unwrap_or_else(|| "GENESIS".to_string());
        let ts = now_unix();
        let hash = Event::compute_hash(seq, ts, actor, kind, artifact_id,
                                       artifact_hash, inputs, &prev_hash);
        self.events.push(Event {
            seq, ts_unix: ts, actor: actor.into(), kind: kind.into(),
            artifact_id: artifact_id.into(), artifact_hash: artifact_hash.into(),
            inputs: inputs.to_vec(), prev_hash, hash: hash.clone(),
        });
        self.latest.insert(artifact_id.to_string(), seq);
        hash
    }

    pub fn events(&self) -> &[Event] {
        &self.events
    }

    /// Full lineage of an artifact: its event plus recursive input events.
    pub fn lineage(&self, artifact_id: &str) -> Result<Vec<&Event>, ProvenanceError> {
        let mut out = Vec::new();
        let mut stack = vec![artifact_id.to_string()];
        let mut seen = std::collections::HashSet::new();
        while let Some(id) = stack.pop() {
            if !seen.insert(id.clone()) { continue; }
            let seq = *self.latest.get(&id).ok_or_else(|| ProvenanceError::Untraced(id.clone()))?;
            let ev = &self.events[seq as usize];
            out.push(ev);
            for inp in &ev.inputs { stack.push(inp.clone()); }
        }
        out.sort_by_key(|e| e.seq);
        Ok(out)
    }

    /// Verify every link. Fails closed on any tampering.
    pub fn verify(&self) -> Result<(), ProvenanceError> {
        for (i, e) in self.events.iter().enumerate() {
            let expected_prev = if i == 0 { "GENESIS".to_string() }
                else { self.events[i-1].hash.clone() };
            if e.prev_hash != expected_prev { return Err(ProvenanceError::ChainBroken(e.seq)); }
            let recomputed = Event::compute_hash(e.seq, e.ts_unix, &e.actor, &e.kind,
                &e.artifact_id, &e.artifact_hash, &e.inputs, &e.prev_hash);
            if recomputed != e.hash { return Err(ProvenanceError::ChainBroken(e.seq)); }
        }
        Ok(())
    }

    pub fn to_json(&self) -> String {
        // audit-allow: panic-path to_string_pretty is infallible for derived Serialize types
        serde_json::to_string_pretty(&self.events).unwrap()
    }

    pub fn from_json(s: &str) -> Result<Self, ProvenanceError> {
        let events: Vec<Event> = serde_json::from_str(s)
            .map_err(|_| ProvenanceError::ChainBroken(0))?;
        let mut c = Chain::new();
        for e in events {
            c.latest.insert(e.artifact_id.clone(), e.seq);
            c.events.push(e);
        }
        c.verify()?;
        Ok(c)
    }
}

impl Default for Chain {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> String { blake3::hash(s.as_bytes()).to_hex().to_string() }

    #[test]
    fn record_and_verify() {
        let mut c = Chain::new();
        c.record("alice", "created", "report.pdf", &h("v1"), &[]);
        c.record("bob", "transformed", "report-v2.pdf", &h("v2"), &["report.pdf".into()]);
        assert!(c.verify().is_ok());
        assert_eq!(c.events().len(), 2);
    }

    #[test]
    fn lineage_walks_inputs() {
        let mut c = Chain::new();
        c.record("a", "created", "raw", &h("r"), &[]);
        c.record("b", "transformed", "mid", &h("m"), &["raw".into()]);
        c.record("c", "transformed", "final", &h("f"), &["mid".into()]);
        let lin = c.lineage("final").unwrap();
        assert_eq!(lin.len(), 3);
        assert_eq!(lin[0].artifact_id, "raw");
        assert_eq!(lin[2].artifact_id, "final");
    }

    #[test]
    fn untraced_artifact_errors() {
        let c = Chain::new();
        assert_eq!(c.lineage("ghost").unwrap_err(),
                   ProvenanceError::Untraced("ghost".into()));
    }

    #[test]
    fn tampered_event_detected() {
        let mut c = Chain::new();
        c.record("a", "created", "x", &h("x"), &[]);
        c.record("b", "created", "y", &h("y"), &[]);
        let mut forged = c.events().to_vec();
        forged[0].artifact_hash = h("forged");
        let mut c2 = Chain::new();
        c2.events = forged;
        assert_eq!(c2.verify().unwrap_err(), ProvenanceError::ChainBroken(0));
    }

    #[test]
    fn reordered_events_detected() {
        let mut c = Chain::new();
        c.record("a", "created", "x", &h("x"), &[]);
        c.record("b", "created", "y", &h("y"), &[]);
        let mut swapped = c.events().to_vec();
        swapped.swap(0, 1);
        let mut c2 = Chain::new();
        c2.events = swapped;
        assert!(c2.verify().is_err());
    }

    #[test]
    fn json_roundtrip_preserves_chain() {
        let mut c = Chain::new();
        c.record("a", "created", "x", &h("x"), &[]);
        let j = c.to_json();
        let c2 = Chain::from_json(&j).unwrap();
        assert_eq!(c2.events().len(), 1);
    }

    #[test]
    fn forged_json_rejected() {
        let mut c = Chain::new();
        c.record("a", "created", "x", &h("x"), &[]);
        let mut j: serde_json::Value = serde_json::from_str(&c.to_json()).unwrap();
        j[0]["actor"] = serde_json::json!("mallory");
        assert!(Chain::from_json(&j.to_string()).is_err());
    }

    #[test]
    fn genesis_link_correct() {
        let mut c = Chain::new();
        c.record("a", "created", "x", &h("x"), &[]);
        assert_eq!(c.events()[0].prev_hash, "GENESIS");
    }
}
