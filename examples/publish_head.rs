//! Publish a point-in-time out-of-band head for the provenance chain (R-3).
//!
//! Records the brutal-audit pass as an event on a fresh chain and prints a
//! head JSON: {repo, seq, head_hash, verifying_key, ...}. The caller copies
//! this to ~/workspace/dogfood/audit/oob-heads/provenance.json — a store the
//! repo's own machinery never writes to.
//!
//! Honest bound: the chain is process-scoped, so this head is a
//! point-in-time attestation of the implementation's behavior, NOT
//! tamper-evidence of a persistent ledger (see BOUNDS.md).

fn main() {
    let audit_path = "/home/hatch/workspace/dogfood/audit/RIGOR-AUDIT.md";
    // audit-allow: panic-path example binary: abort on missing input is the fail-closed action
    let bytes = std::fs::read(audit_path).expect("read RIGOR-AUDIT.md");
    let artifact_hash = blake3::hash(&bytes).to_hex().to_string();

    let mut chain = provenance::Chain::new();
    let head = chain
        .record(
            "brutal-audit-2026-10-10",
            "audit-pass",
            "security-slice-5of8",
            &artifact_hash,
            &[],
        )
        // audit-allow: panic-path example binary: record() on a fresh chain is infallible; abort is correct
        .expect("record");
    assert!(chain.verify().is_ok());

    let out = serde_json::json!({
        "repo": "provenance",
        "seq": chain.events().len() as u64 - 1,
        "head_hash": head,
        "verifying_key": chain.verifying_key_hex(),
        "artifact": "RIGOR-AUDIT.md",
        "artifact_blake3": artifact_hash,
        "note": "point-in-time head; chain is process-scoped (BOUNDS.md); same-VM limitation documented",
    });
    // audit-allow: panic-path to_string_pretty is infallible for derived Serialize types
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}
