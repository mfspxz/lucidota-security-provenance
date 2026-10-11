//! sec-006 Provenance chain.
//!
//! Append-only, hash-chained record of every artifact: who made it, from
//! what inputs, when. Chain link = BLAKE3(prev_hash || event_bytes).
//! Every event is additionally Ed25519-signed by the chain's keypair, so a
//! forged event cannot be spliced in even by someone who can recompute the
//! hash links — they would also need the signing key.
//!
//! `verify()` replays the chain AND checks every signature; any edit,
//! deletion, reorder, or signature forgery is detected.
//! Events carry artifact hashes (BLAKE3 of content), not content.
//!
//! HONEST BOUND (R-2/R-3): the chain is process-scoped. Tamper-evidence
//! across restarts or against the machine owner requires an out-of-band
//! head copy (see BOUNDS.md); this crate does not claim it by itself.

mod organelle;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroize;

#[derive(Error, Debug, PartialEq, Eq)]
pub enum ProvenanceError {
    #[error("chain verification failed at seq {0}")]
    ChainBroken(u64),
    #[error("signature verification failed at seq {0}")]
    BadSignature(u64),
    #[error("artifact {0} has no provenance record")]
    Untraced(String),
    #[error("chain loaded from JSON is verify-only; cannot record")]
    ReadOnly,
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
    /// Ed25519 signature (hex) over `hash`, by the chain key.
    pub signature: String,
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

fn hex_encode(b: &[u8]) -> String {
    // Lookup table: no unwrap, infallible by construction.
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for byte in b {
        s.push(HEX[(byte >> 4) as usize] as char);
        s.push(HEX[(byte & 0xf) as usize] as char);
    }
    s
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 { return None; }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = (bytes[i] as char).to_digit(16)?;
        let lo = (bytes[i + 1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
        i += 2;
    }
    Some(out)
}

fn random_seed32() -> [u8; 32] {
    let mut seed = [0u8; 32];
    // /dev/urandom read: same minimal-getrandom pattern as the ipc crate.
    use std::io::Read;
    let mut f = std::fs::File::open("/dev/urandom")
        // audit-allow: panic-path entropy exhaustion is unrecoverable; abort is the fail-closed action
        .expect("provenance: /dev/urandom unavailable");
    // audit-allow: panic-path entropy exhaustion is unrecoverable; abort is the fail-closed action
    f.read_exact(&mut seed).expect("provenance: /dev/urandom short read");
    seed
}

/// The provenance chain. Append-only by construction: no removal API exists.
///
/// A fresh `Chain` generates its own Ed25519 keypair and signs every event.
/// A chain loaded via `from_json` is verify-only (`signing` is `None`):
/// `record()` on it fails closed with `ProvenanceError::ReadOnly` instead of
/// silently signing with a wrong key.
pub struct Chain {
    events: Vec<Event>,
    /// artifact_id -> latest seq (lineage queries)
    latest: std::collections::HashMap<String, u64>,
    signing: Option<SigningKey>,
    verifying: VerifyingKey,
}

impl std::fmt::Debug for Chain {
    // Never print the signing key: metadata only.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Chain")
            .field("events", &self.events.len())
            .field("verifying_key", &self.verifying_key_hex())
            .field("read_only", &self.is_read_only())
            .finish()
    }
}

impl Chain {
    pub fn new() -> Self {
        let mut seed = random_seed32();
        let signing = SigningKey::from_bytes(&seed);
        seed.zeroize();
        let verifying = signing.verifying_key();
        Self { events: Vec::new(), latest: std::collections::HashMap::new(),
               signing: Some(signing), verifying }
    }

    /// The chain's public key (hex). Anyone holding this can verify the
    /// chain but cannot forge events.
    pub fn verifying_key_hex(&self) -> String {
        hex_encode(self.verifying.as_bytes())
    }

    /// True when this chain was loaded from JSON and cannot record.
    pub fn is_read_only(&self) -> bool {
        self.signing.is_none()
    }

    /// Record an event. Returns the event's hash (its receipt).
    /// Fails closed with `ReadOnly` on a JSON-loaded chain.
    pub fn record(&mut self, actor: &str, kind: &str, artifact_id: &str,
                 artifact_hash: &str, inputs: &[String]) -> Result<String, ProvenanceError> {
        let signing = self.signing.as_ref().ok_or(ProvenanceError::ReadOnly)?;
        let seq = self.events.len() as u64;
        let prev_hash = self.events.last()
            .map(|e| e.hash.clone())
            .unwrap_or_else(|| "GENESIS".to_string());
        let ts = now_unix();
        let hash = Event::compute_hash(seq, ts, actor, kind, artifact_id,
                                       artifact_hash, inputs, &prev_hash);
        let signature = hex_encode(&signing.sign(hash.as_bytes()).to_bytes());
        self.events.push(Event {
            seq, ts_unix: ts, actor: actor.into(), kind: kind.into(),
            artifact_id: artifact_id.into(), artifact_hash: artifact_hash.into(),
            inputs: inputs.to_vec(), prev_hash, hash: hash.clone(), signature,
        });
        self.latest.insert(artifact_id.to_string(), seq);
        Ok(hash)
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

    fn check_signature(&self, e: &Event) -> Result<(), ProvenanceError> {
        let raw = hex_decode(&e.signature).ok_or(ProvenanceError::BadSignature(e.seq))?;
        let sig = Signature::from_slice(&raw).map_err(|_| ProvenanceError::BadSignature(e.seq))?;
        self.verifying
            .verify(e.hash.as_bytes(), &sig)
            .map_err(|_| ProvenanceError::BadSignature(e.seq))
    }

    /// Verify every link and every signature. Fails closed on any tampering.
    pub fn verify(&self) -> Result<(), ProvenanceError> {
        for (i, e) in self.events.iter().enumerate() {
            let expected_prev = if i == 0 { "GENESIS".to_string() }
                else { self.events[i-1].hash.clone() };
            if e.prev_hash != expected_prev { return Err(ProvenanceError::ChainBroken(e.seq)); }
            let recomputed = Event::compute_hash(e.seq, e.ts_unix, &e.actor, &e.kind,
                &e.artifact_id, &e.artifact_hash, &e.inputs, &e.prev_hash);
            if recomputed != e.hash { return Err(ProvenanceError::ChainBroken(e.seq)); }
            self.check_signature(e)?;
        }
        Ok(())
    }

    pub fn to_json(&self) -> String {
        let v = serde_json::json!({
            "verifying_key": self.verifying_key_hex(),
            "events": self.events,
        });
        // audit-allow: panic-path to_string_pretty is infallible for derived Serialize types
        serde_json::to_string_pretty(&v).unwrap()
    }

    /// Load a chain from JSON. The result is verify-only: it carries the
    /// embedded verifying key and rejects `record()` with `ReadOnly`.
    pub fn from_json(s: &str) -> Result<Self, ProvenanceError> {
        let v: serde_json::Value = serde_json::from_str(s)
            .map_err(|_| ProvenanceError::ChainBroken(0))?;
        let key_hex = v.get("verifying_key").and_then(|k| k.as_str())
            .ok_or(ProvenanceError::ChainBroken(0))?;
        let key_bytes = hex_decode(key_hex).ok_or(ProvenanceError::ChainBroken(0))?;
        if key_bytes.len() != 32 { return Err(ProvenanceError::ChainBroken(0)); }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&key_bytes);
        let verifying = VerifyingKey::from_bytes(&arr)
            .map_err(|_| ProvenanceError::ChainBroken(0))?;
        let events: Vec<Event> = serde_json::from_value(
            v.get("events").cloned().unwrap_or(serde_json::Value::Null))
            .map_err(|_| ProvenanceError::ChainBroken(0))?;
        let mut c = Chain { events: Vec::new(), latest: std::collections::HashMap::new(),
                            signing: None, verifying };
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
        c.record("alice", "created", "report.pdf", &h("v1"), &[]).unwrap();
        c.record("bob", "transformed", "report-v2.pdf", &h("v2"), &["report.pdf".into()]).unwrap();
        assert!(c.verify().is_ok());
        assert_eq!(c.events().len(), 2);
    }

    // PROPERTY: every recorded event carries a signature that verifies under
    // the chain's published key — the R-8 signing guarantee.
    #[test]
    fn events_are_signed_by_chain_key() {
        let mut c = Chain::new();
        c.record("a", "created", "x", &h("x"), &[]).unwrap();
        let e = &c.events()[0];
        assert_eq!(e.signature.len(), 128, "ed25519 sig must be 64 bytes hex");
        assert!(c.verify().is_ok());
    }

    // PROPERTY: a verifying key exported from the chain verifies a
    // JSON-round-tripped chain without ever seeing the signing key.
    #[test]
    fn json_roundtrip_preserves_chain_and_key() {
        let mut c = Chain::new();
        let key_before = c.verifying_key_hex();
        c.record("a", "created", "x", &h("x"), &[]).unwrap();
        let j = c.to_json();
        let c2 = Chain::from_json(&j).unwrap();
        assert_eq!(c2.events().len(), 1);
        assert_eq!(c2.verifying_key_hex(), key_before);
        assert!(c2.is_read_only());
        assert!(c2.verify().is_ok());
    }

    // PROPERTY: a JSON-loaded chain cannot silently record with a wrong key —
    // record() fails closed instead of forging.
    #[test]
    fn loaded_chain_is_read_only() {
        let mut c = Chain::new();
        c.record("a", "created", "x", &h("x"), &[]).unwrap();
        let mut c2 = Chain::from_json(&c.to_json()).unwrap();
        assert_eq!(c2.record("m", "created", "evil", &h("e"), &[]).unwrap_err(),
                   ProvenanceError::ReadOnly);
        assert!(c2.verify().is_ok(), "failed record must not corrupt the chain");
    }

    // PROPERTY: forging a signature (re-signing a tampered event is
    // impossible without the key; flipping signature bytes) is detected.
    #[test]
    fn forged_signature_detected() {
        let mut c = Chain::new();
        c.record("a", "created", "x", &h("x"), &[]).unwrap();
        let mut v: serde_json::Value = serde_json::from_str(&c.to_json()).unwrap();
        let sig = v["events"][0]["signature"].as_str().unwrap().to_string();
        let mut flipped = sig.clone();
        flipped.replace_range(0..2, if &sig[0..2] == "00" { "ff" } else { "00" });
        v["events"][0]["signature"] = serde_json::json!(flipped);
        assert_eq!(Chain::from_json(&v.to_string()).unwrap_err(),
                   ProvenanceError::BadSignature(0));
    }

    // PROPERTY: tampering with the signed hash is caught even if the
    // signature field is left alone (signature binds the hash).
    #[test]
    fn tampered_hash_breaks_signature_binding() {
        let mut c = Chain::new();
        c.record("a", "created", "x", &h("x"), &[]).unwrap();
        let mut v: serde_json::Value = serde_json::from_str(&c.to_json()).unwrap();
        v["events"][0]["artifact_hash"] = serde_json::json!(h("forged"));
        // hash link check fires first; either way verification fails.
        assert!(Chain::from_json(&v.to_string()).is_err());
    }

    #[test]
    fn lineage_walks_inputs() {
        let mut c = Chain::new();
        c.record("a", "created", "raw", &h("r"), &[]).unwrap();
        c.record("b", "transformed", "mid", &h("m"), &["raw".into()]).unwrap();
        c.record("c", "transformed", "final", &h("f"), &["mid".into()]).unwrap();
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
        c.record("a", "created", "x", &h("x"), &[]).unwrap();
        c.record("b", "created", "y", &h("y"), &[]).unwrap();
        let mut forged = c.events().to_vec();
        forged[0].artifact_hash = h("forged");
        let mut c2 = Chain::new();
        c2.events = forged;
        assert_eq!(c2.verify().unwrap_err(), ProvenanceError::ChainBroken(0));
    }

    #[test]
    fn reordered_events_detected() {
        let mut c = Chain::new();
        c.record("a", "created", "x", &h("x"), &[]).unwrap();
        c.record("b", "created", "y", &h("y"), &[]).unwrap();
        let mut swapped = c.events().to_vec();
        swapped.swap(0, 1);
        let mut c2 = Chain::new();
        c2.events = swapped;
        assert!(c2.verify().is_err());
    }

    #[test]
    fn forged_json_rejected() {
        let mut c = Chain::new();
        c.record("a", "created", "x", &h("x"), &[]).unwrap();
        let mut j: serde_json::Value = serde_json::from_str(&c.to_json()).unwrap();
        j["events"][0]["actor"] = serde_json::json!("mallory");
        assert!(Chain::from_json(&j.to_string()).is_err());
    }

    #[test]
    fn genesis_link_correct() {
        let mut c = Chain::new();
        c.record("a", "created", "x", &h("x"), &[]).unwrap();
        assert_eq!(c.events()[0].prev_hash, "GENESIS");
    }
}
