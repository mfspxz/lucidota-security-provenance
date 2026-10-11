//! provenance as an organelle (Tier A native migration).
//!
//! Append-only provenance chain through the host:
//!   record {actor, kind, artifact_id, artifact_hash, inputs?}
//!       -> {hash, seq}                       (Write: appends a chained event)
//!   lineage {artifact_id} -> [event...]      (ReadOnly)
//!   verify {}             -> {ok, events}    (ReadOnly)
//!
//! Execution personality: pure in-memory computation, no fs, no network, no
//! secrets. Stateful: the event chain lives in a Mutex; a suspend checkpoints
//! it via `lineage`/`events`-style export, kill drops it (declared ephemeral
//! across host restarts). Resource envelope: 1 cpu, 128 MB, 10 s.
//!
//! Private module by design: the host registers the organelle; the crate's
//! own API is unchanged (no behavior change to existing callers).
#![allow(dead_code)]

use crate::{Chain, Event};
use organelle_host::{CallContext, HostRef, Organelle, OrganelleError};
use organelle_manifest::{
    Authority, Contract, MutationClass, OrganelleManifest, ReceiptPolicy, Transport, Valence,
    MANIFEST_SCHEMA_VERSION, RECEIPT_ALGORITHM,
};
use serde_json::Value;
use std::sync::{Arc, Mutex};

fn event_json(e: &Event) -> Value {
    serde_json::json!({
        "seq": e.seq,
        "ts_unix": e.ts_unix,
        "actor": e.actor,
        "kind": e.kind,
        "artifact_id": e.artifact_id,
        "artifact_hash": e.artifact_hash,
        "inputs": e.inputs,
        "prev_hash": e.prev_hash,
        "hash": e.hash,
    })
}

fn manifest() -> OrganelleManifest {
    let str_schema = serde_json::json!({"type": "string"});
    let record_schema = serde_json::json!({
        "type": "object",
        "required": ["actor", "kind", "artifact_id", "artifact_hash"],
        "properties": {
            "actor": str_schema, "kind": str_schema,
            "artifact_id": str_schema, "artifact_hash": str_schema,
            "inputs": {"type": "array", "items": str_schema}
        }
    });
    let lineage_schema = serde_json::json!({
        "type": "object",
        "required": ["artifact_id"],
        "properties": {"artifact_id": str_schema}
    });
    let empty_schema = serde_json::json!({"type": "object"});
    OrganelleManifest {
        schema_version: MANIFEST_SCHEMA_VERSION.to_string(),
        name: "provenance".to_string(),
        codon: "pv".to_string(),
        version: "0.1.0".to_string(),
        description: "append-only provenance chain with lineage queries (organelle)"
            .to_string(),
        contracts: vec![
            Contract {
                op: "record".to_string(),
                description: "record an event; returns the event hash (its receipt)".to_string(),
                input_schema: record_schema,
                mutation_class: Some(MutationClass::Write),
                required_capability: Some("pv.write".to_string()),
            },
            Contract {
                op: "lineage".to_string(),
                description: "full lineage of an artifact: its event plus recursive inputs"
                    .to_string(),
                input_schema: lineage_schema,
                mutation_class: None,
                required_capability: None,
            },
            Contract {
                op: "verify".to_string(),
                description: "verify every link of the chain".to_string(),
                input_schema: empty_schema,
                mutation_class: None,
                required_capability: None,
            },
        ],
        authority: Authority {
            mutation_class: MutationClass::Write,
            declared_valence: Valence::Proven, // deterministic hash chain, verifiable
            required_capability: Some("pv.write".to_string()),
            granted_capabilities: vec!["pv.write".to_string()],
        },
        transports: Transport::all().to_vec(),
        receipt_policy: ReceiptPolicy {
            content_addressed: true,
            algorithm: RECEIPT_ALGORITHM.to_string(),
            chain: true,
        },
    }
}

pub struct Provenance {
    manifest: OrganelleManifest,
    chain: Mutex<Chain>,
}

pub fn organelle() -> Arc<dyn Organelle> {
    Arc::new(Provenance {
        manifest: manifest(),
        chain: Mutex::new(Chain::new()),
    })
}

fn get_str(input: &Value, k: &str) -> Result<String, OrganelleError> {
    input
        .get(k)
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| OrganelleError::failed(format!("missing required input: {k}")))
}

impl Organelle for Provenance {
    fn manifest(&self) -> OrganelleManifest {
        self.manifest.clone()
    }

    fn handle(
        &self,
        _ctx: &CallContext,
        _host: &dyn HostRef,
        op: &str,
        input: Value,
    ) -> Result<Value, OrganelleError> {
        match op {
            "record" => {
                let actor = get_str(&input, "actor")?;
                let kind = get_str(&input, "kind")?;
                let artifact_id = get_str(&input, "artifact_id")?;
                let artifact_hash = get_str(&input, "artifact_hash")?;
                let inputs: Vec<String> = input
                    .get("inputs")
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str().map(|s| s.to_string()))
                            .collect()
                    })
                    .unwrap_or_default();
                let mut chain = self
                    .chain
                    .lock()
                    .map_err(|_| OrganelleError::failed("chain lock poisoned"))?;
                let hash = chain.record(&actor, &kind, &artifact_id, &artifact_hash, &inputs)
                    .map_err(|e| OrganelleError::failed(&e.to_string()))?;
                let seq = chain.events().len() as u64 - 1;
                Ok(serde_json::json!({"hash": hash, "seq": seq}))
            }
            "lineage" => {
                let artifact_id = get_str(&input, "artifact_id")?;
                let chain = self
                    .chain
                    .lock()
                    .map_err(|_| OrganelleError::failed("chain lock poisoned"))?;
                match chain.lineage(&artifact_id) {
                    Ok(events) => Ok(Value::Array(events.iter().map(|e| event_json(e)).collect())),
                    Err(e) => Err(OrganelleError::not_found(e.to_string())),
                }
            }
            "verify" => {
                let chain = self
                    .chain
                    .lock()
                    .map_err(|_| OrganelleError::failed("chain lock poisoned"))?;
                match chain.verify() {
                    Ok(()) => Ok(serde_json::json!({
                        "ok": true,
                        "events": chain.events().len()
                    })),
                    Err(e) => Err(OrganelleError::failed(format!(
                        "provenance chain broken: {e}"
                    ))),
                }
            }
            _ => Err(OrganelleError::not_found(format!("unknown op {op}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use organelle_host::Host;
    use organelle_manifest::validate_manifest_json;

    fn manifest_json() -> Value {
        let txt = include_str!("../organelles/provenance.manifest.json");
        serde_json::from_str(txt).expect("manifest JSON parses")
    }

    #[test]
    fn static_manifest_validates() {
        let v = manifest_json();
        let m = validate_manifest_json(&v).expect("static manifest must validate");
        assert_eq!(m.name, "provenance");
        assert_eq!(m.codon, "pv");
    }

    #[test]
    fn rust_manifest_matches_static_json() {
        let from_rust = serde_json::to_value(manifest()).unwrap();
        let from_file = manifest_json();
        assert_eq!(from_rust, from_file, "Rust manifest() and organelles/*.json must agree");
    }

    #[test]
    fn registers_and_serves_through_host_with_receipts() {
        let host = Host::new();
        host.register(organelle()).expect("registration must succeed");
        let ctx = CallContext::new("pv-test", vec!["pv.write".to_string()]);

        let h1 = host
            .call(
                &ctx,
                "pv",
                "record",
                serde_json::json!({"actor": "builder", "kind": "created",
                    "artifact_id": "a1", "artifact_hash": "deadbeef", "inputs": []}),
            )
            .expect("record a1");
        let h2 = host
            .call(
                &ctx,
                "pv",
                "record",
                serde_json::json!({"actor": "builder", "kind": "transformed",
                    "artifact_id": "a2", "artifact_hash": "cafef00d", "inputs": ["a1"]}),
            )
            .expect("record a2");
        assert_ne!(h1.output["hash"], h2.output["hash"]);
        assert_eq!(h2.output["seq"], 1);

        // lineage of a2 walks back to a1
        let lin = host
            .call(&ctx, "pv", "lineage", serde_json::json!({"artifact_id": "a2"}))
            .expect("lineage");
        assert_eq!(lin.output.as_array().unwrap().len(), 2);

        // chain verifies
        let v = host
            .call(&ctx, "pv", "verify", serde_json::json!({}))
            .expect("verify");
        assert_eq!(v.output["ok"], true);
        assert_eq!(v.output["events"], 2);

        // untraced artifact -> clean failure
        assert!(host
            .call(&ctx, "pv", "lineage", serde_json::json!({"artifact_id": "nope"}))
            .is_err());

        // missing capability -> fail-closed at the host gate
        let ctx_nocap = CallContext::new("pv-test-nocap", vec![]);
        assert!(host
            .call(&ctx_nocap, "pv", "record",
                serde_json::json!({"actor": "x", "kind": "y", "artifact_id": "z", "artifact_hash": "w"}))
            .is_err());

        let n = host.verify_chain().expect("receipt chain must verify");
        assert!(n >= 5, "register + calls + failures = >=5 receipts, got {n}");
    }
}
