//! Durable peer trust records for native `ML-DSA-65` RFC 7250 Raw Public Key pins (ADR-005 §2).
//!
//! A [`PeerTrustRecord`] binds a stable `peer_id` (daemon or device id) to the SHA-256 digest of
//! its `SubjectPublicKeyInfoDer` under an explicit [`PinScheme`]. A [`PeerTrustStore`] keeps those
//! records in a `BTreeMap` so its JSON form is deterministic, and verifies presented pins fail-closed
//! (unknown, revoked, scheme-mismatched, or digest-mismatched peers are always rejected).
//!
//! Zero OS or transport runtime dependencies (`#![forbid(unsafe_code)]`, `serde` only).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::seat::PinScheme;

/// Current [`PeerTrustRecord`] JSON schema version (ADR-005 §2).
pub const PEER_TRUST_RECORD_SCHEMA_VERSION: u32 = 1;

/// Canonical NIST FIPS 204 algorithm label carried in [`PeerTrustRecord::algorithm`].
pub const ML_DSA_65_ALGORITHM: &str = "ML-DSA-65";

/// Exact ASCII hex length of a 32-byte SHA-256 digest.
const SHA256_HEX_LEN: usize = 64;

/// Returns `true` when `hex` is exactly 64 lowercase ASCII hexadecimal characters (a SHA-256 digest).
#[must_use]
pub fn is_valid_sha256_hex(hex: &str) -> bool {
    hex.len() == SHA256_HEX_LEN && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Constant-time (for equal lengths) byte comparison of two digest strings.
fn digest_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Who vouched for a durable peer pin (ADR-005 §2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustAuthority {
    /// Brokered by the `somewhere` / `swd` Tailscale HTTPS federation control plane.
    SomewhereFederation,
    /// Enrolled by an explicit local user pairing action.
    ManualPairing,
    /// Single-session pin brokered live over `swd` (never outlives the session).
    EphemeralSession,
}

/// Durable trust record pinning one peer's `ML-DSA-65` SPKI digest (ADR-005 §2, `schema_version: 1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerTrustRecord {
    pub schema_version: u32,
    pub peer_id: String,
    pub pin_scheme: PinScheme,
    pub algorithm: String,
    /// 64 lowercase hex SHA-256 over the peer's RFC 7250 `SubjectPublicKeyInfoDer`.
    pub spki_sha256: String,
    pub authority: TrustAuthority,
    /// Monotonic key generation counter (starts at `1`, incremented on every rotation).
    pub rotation_epoch: u64,
    pub enrolled_at_unix_s: u64,
    /// Always serialized (`null` when active) to match the ADR-005 §2 schema exactly.
    pub revoked_at_unix_s: Option<u64>,
}

impl PeerTrustRecord {
    /// Build a fresh `schema_version: 1`, `spki_der_sha256_v2` / `ML-DSA-65` record at epoch `1`.
    ///
    /// # Errors
    /// Returns a descriptive error when `peer_id` is empty or `spki_sha256` is not 64 lowercase hex.
    pub fn new_ml_dsa_65(
        peer_id: impl Into<String>,
        spki_sha256: impl Into<String>,
        authority: TrustAuthority,
        enrolled_at_unix_s: u64,
    ) -> Result<Self, String> {
        let peer_id = peer_id.into();
        let spki_sha256 = spki_sha256.into();
        if peer_id.is_empty() {
            return Err("peer trust record requires a non-empty peer_id".to_owned());
        }
        if !is_valid_sha256_hex(&spki_sha256) {
            return Err(format!(
                "peer trust record for {peer_id:?} requires a 64 lowercase hex spki_sha256"
            ));
        }
        Ok(Self {
            schema_version: PEER_TRUST_RECORD_SCHEMA_VERSION,
            peer_id,
            pin_scheme: PinScheme::SpkiDerSha256V2,
            algorithm: ML_DSA_65_ALGORITHM.to_owned(),
            spki_sha256,
            authority,
            rotation_epoch: 1,
            enrolled_at_unix_s,
            revoked_at_unix_s: None,
        })
    }

    #[must_use]
    pub const fn is_revoked(&self) -> bool {
        self.revoked_at_unix_s.is_some()
    }

    /// `true` only for a well-formed, unrevoked `schema_version: 1` `ML-DSA-65` SPKI v2 record.
    #[must_use]
    pub fn is_active(&self) -> bool {
        !self.is_revoked()
            && self.schema_version == PEER_TRUST_RECORD_SCHEMA_VERSION
            && self.pin_scheme == PinScheme::SpkiDerSha256V2
            && self.algorithm == ML_DSA_65_ALGORITHM
            && is_valid_sha256_hex(&self.spki_sha256)
            && self.rotation_epoch >= 1
            && !self.peer_id.is_empty()
    }

    /// Replace the pinned SPKI digest with a new key generation and return the new epoch.
    ///
    /// # Errors
    /// Rejects revoked records, malformed digests, unchanged digests, and epoch overflow.
    pub fn rotate(
        &mut self,
        new_spki_sha256: impl Into<String>,
        rotated_at_unix_s: u64,
    ) -> Result<u64, String> {
        let new_spki_sha256 = new_spki_sha256.into();
        if self.is_revoked() {
            return Err(format!("cannot rotate revoked peer {:?}", self.peer_id));
        }
        if !is_valid_sha256_hex(&new_spki_sha256) {
            return Err(format!(
                "rotation for peer {:?} requires a 64 lowercase hex spki_sha256",
                self.peer_id
            ));
        }
        if digest_eq(&new_spki_sha256, &self.spki_sha256) {
            return Err(format!(
                "rotation for peer {:?} must change the pinned spki_sha256",
                self.peer_id
            ));
        }
        let next_epoch = self
            .rotation_epoch
            .checked_add(1)
            .ok_or_else(|| format!("rotation_epoch overflow for peer {:?}", self.peer_id))?;
        self.rotation_epoch = next_epoch;
        self.spki_sha256 = new_spki_sha256;
        self.enrolled_at_unix_s = rotated_at_unix_s;
        Ok(next_epoch)
    }

    /// Mark the record revoked. The first revocation timestamp is kept on repeat calls.
    pub fn revoke(&mut self, revoked_at_unix_s: u64) {
        if self.revoked_at_unix_s.is_none() {
            self.revoked_at_unix_s = Some(revoked_at_unix_s);
        }
    }

    /// `true` only when the record is active and `(pin_scheme, spki_sha256)` match exactly.
    #[must_use]
    pub fn matches_pin(&self, pin_scheme: PinScheme, spki_sha256: &str) -> bool {
        self.is_active()
            && self.pin_scheme == pin_scheme
            && digest_eq(&self.spki_sha256, spki_sha256)
    }
}

/// Deterministically ordered (`BTreeMap`) set of durable peer trust records keyed by `peer_id`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerTrustStore {
    #[serde(default)]
    records: BTreeMap<String, PeerTrustRecord>,
}

impl PeerTrustStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Enroll a new active record.
    ///
    /// # Errors
    /// Rejects inactive (revoked or malformed) records and any `peer_id` that already has a record
    /// (use [`Self::rotate`] for key changes, or [`Self::remove`] to forget a revoked peer first).
    pub fn enroll(&mut self, record: PeerTrustRecord) -> Result<(), String> {
        if !record.is_active() {
            return Err(format!(
                "refusing to enroll inactive or malformed trust record for peer {:?}",
                record.peer_id
            ));
        }
        if self.records.contains_key(&record.peer_id) {
            return Err(format!(
                "peer {:?} is already enrolled; rotate or remove it instead",
                record.peer_id
            ));
        }
        self.records.insert(record.peer_id.clone(), record);
        Ok(())
    }

    #[must_use]
    pub fn get(&self, peer_id: &str) -> Option<&PeerTrustRecord> {
        self.records.get(peer_id)
    }

    /// Iterate records in deterministic `peer_id` order.
    pub fn iter(&self) -> impl Iterator<Item = &PeerTrustRecord> {
        self.records.values()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.records.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Forget a peer entirely (including any revocation tombstone).
    pub fn remove(&mut self, peer_id: &str) -> Option<PeerTrustRecord> {
        self.records.remove(peer_id)
    }

    /// Rotate a known peer's pinned SPKI digest and return the new `rotation_epoch`.
    ///
    /// # Errors
    /// Rejects unknown peers plus every [`PeerTrustRecord::rotate`] rejection.
    pub fn rotate(
        &mut self,
        peer_id: &str,
        new_spki_sha256: impl Into<String>,
        rotated_at_unix_s: u64,
    ) -> Result<u64, String> {
        self.records
            .get_mut(peer_id)
            .ok_or_else(|| format!("cannot rotate unknown peer {peer_id:?}"))?
            .rotate(new_spki_sha256, rotated_at_unix_s)
    }

    /// Revoke a known peer, keeping its record as a fail-closed tombstone.
    ///
    /// # Errors
    /// Rejects unknown peers.
    pub fn revoke(&mut self, peer_id: &str, revoked_at_unix_s: u64) -> Result<(), String> {
        self.records
            .get_mut(peer_id)
            .ok_or_else(|| format!("cannot revoke unknown peer {peer_id:?}"))?
            .revoke(revoked_at_unix_s);
        Ok(())
    }

    /// Verify a presented `(pin_scheme, spki_sha256)` for `peer_id`, returning its active epoch.
    ///
    /// # Errors
    /// Fails closed with a descriptive reason for unknown, revoked, inactive, scheme-mismatched, or
    /// digest-mismatched peers.
    pub fn verify_pin(
        &self,
        peer_id: &str,
        pin_scheme: PinScheme,
        spki_sha256: &str,
    ) -> Result<u64, String> {
        let record = self
            .records
            .get(peer_id)
            .ok_or_else(|| format!("unknown peer {peer_id:?}: no durable trust record"))?;
        if record.peer_id != peer_id {
            return Err(format!(
                "trust record key {peer_id:?} does not match record peer_id {:?}",
                record.peer_id
            ));
        }
        if record.is_revoked() {
            return Err(format!("peer {peer_id:?} is revoked"));
        }
        if !record.is_active() {
            return Err(format!(
                "trust record for peer {peer_id:?} is malformed or unsupported"
            ));
        }
        if record.pin_scheme != pin_scheme {
            return Err(format!(
                "pin scheme mismatch for peer {peer_id:?}: expected {}, presented {}",
                record.pin_scheme.as_str(),
                pin_scheme.as_str()
            ));
        }
        if !record.matches_pin(pin_scheme, spki_sha256) {
            return Err(format!("spki_sha256 mismatch for peer {peer_id:?}"));
        }
        Ok(record.rotation_epoch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(byte: char) -> String {
        byte.to_string().repeat(64)
    }

    fn record(peer: &str) -> PeerTrustRecord {
        PeerTrustRecord::new_ml_dsa_65(
            peer,
            digest('a'),
            TrustAuthority::ManualPairing,
            1_796_659_200,
        )
        .expect("valid record")
    }

    #[test]
    fn sha256_hex_validation() {
        assert!(is_valid_sha256_hex(&"0123456789abcdef".repeat(4)));
        assert!(!is_valid_sha256_hex(&"0123456789ABCDEF".repeat(4)));
        assert!(!is_valid_sha256_hex(&"a".repeat(63)));
        assert!(!is_valid_sha256_hex(&"a".repeat(65)));
        assert!(!is_valid_sha256_hex(&"g".repeat(64)));
        assert!(!is_valid_sha256_hex(""));
    }

    #[test]
    fn new_record_validates_inputs() {
        assert!(
            PeerTrustRecord::new_ml_dsa_65("", digest('a'), TrustAuthority::ManualPairing, 0)
                .is_err()
        );
        assert!(
            PeerTrustRecord::new_ml_dsa_65(
                "dmn_1",
                "A".repeat(64),
                TrustAuthority::ManualPairing,
                0
            )
            .is_err()
        );
        let rec = record("dmn_1");
        assert_eq!(rec.schema_version, 1);
        assert_eq!(rec.pin_scheme, PinScheme::SpkiDerSha256V2);
        assert_eq!(rec.algorithm, "ML-DSA-65");
        assert_eq!(rec.rotation_epoch, 1);
        assert_eq!(rec.revoked_at_unix_s, None);
        assert!(rec.is_active());
    }

    #[test]
    fn exact_adr_005_json_schema_roundtrip() {
        let rec = PeerTrustRecord::new_ml_dsa_65(
            "dmn_or_device_id",
            digest('b'),
            TrustAuthority::SomewhereFederation,
            1_796_659_200,
        )
        .unwrap();
        let val = serde_json::to_value(&rec).unwrap();
        let expected = serde_json::json!({
            "schema_version": 1,
            "peer_id": "dmn_or_device_id",
            "pin_scheme": "spki_der_sha256_v2",
            "algorithm": "ML-DSA-65",
            "spki_sha256": digest('b'),
            "authority": "somewhere_federation",
            "rotation_epoch": 1,
            "enrolled_at_unix_s": 1_796_659_200u64,
            "revoked_at_unix_s": null
        });
        assert_eq!(val, expected);
        let raw = serde_json::to_string(&rec).unwrap();
        assert!(raw.contains("\"revoked_at_unix_s\":null"));
        let back: PeerTrustRecord = serde_json::from_str(&raw).unwrap();
        assert_eq!(back, rec);

        for (authority, slug) in [
            (TrustAuthority::SomewhereFederation, "somewhere_federation"),
            (TrustAuthority::ManualPairing, "manual_pairing"),
            (TrustAuthority::EphemeralSession, "ephemeral_session"),
        ] {
            assert_eq!(serde_json::to_value(authority).unwrap(), slug);
        }
    }

    #[test]
    fn rotation_increments_epoch_and_rejects_old_digest() {
        let mut store = PeerTrustStore::new();
        store.enroll(record("dmn_1")).unwrap();
        assert_eq!(
            store.verify_pin("dmn_1", PinScheme::SpkiDerSha256V2, &digest('a')),
            Ok(1)
        );

        assert!(
            store.rotate("dmn_1", digest('a'), 10).is_err(),
            "unchanged digest"
        );
        assert!(
            store.rotate("dmn_1", "xyz", 10).is_err(),
            "malformed digest"
        );
        assert!(
            store.rotate("dmn_missing", digest('c'), 10).is_err(),
            "unknown peer"
        );

        assert_eq!(store.rotate("dmn_1", digest('c'), 1_796_700_000), Ok(2));
        let rec = store.get("dmn_1").unwrap();
        assert_eq!(rec.rotation_epoch, 2);
        assert_eq!(rec.spki_sha256, digest('c'));
        assert_eq!(rec.enrolled_at_unix_s, 1_796_700_000);

        assert!(
            store
                .verify_pin("dmn_1", PinScheme::SpkiDerSha256V2, &digest('a'))
                .is_err()
        );
        assert_eq!(
            store.verify_pin("dmn_1", PinScheme::SpkiDerSha256V2, &digest('c')),
            Ok(2)
        );
    }

    #[test]
    fn rotation_epoch_overflow_is_rejected() {
        let mut rec = record("dmn_1");
        rec.rotation_epoch = u64::MAX;
        assert!(rec.rotate(digest('c'), 1).is_err());
        assert_eq!(rec.spki_sha256, digest('a'));
    }

    #[test]
    fn revocation_fails_closed_and_blocks_rotation() {
        let mut store = PeerTrustStore::new();
        store.enroll(record("dmn_1")).unwrap();
        store.revoke("dmn_1", 500).unwrap();
        store.revoke("dmn_1", 900).unwrap();
        let rec = store.get("dmn_1").unwrap();
        assert!(rec.is_revoked());
        assert!(!rec.is_active());
        assert_eq!(
            rec.revoked_at_unix_s,
            Some(500),
            "first revocation time is kept"
        );
        assert!(!rec.matches_pin(PinScheme::SpkiDerSha256V2, &digest('a')));

        let err = store
            .verify_pin("dmn_1", PinScheme::SpkiDerSha256V2, &digest('a'))
            .unwrap_err();
        assert!(err.contains("revoked"), "{err}");
        assert!(store.rotate("dmn_1", digest('c'), 600).is_err());
        assert!(store.revoke("dmn_missing", 1).is_err());

        // Revoked tombstones block silent re-enrollment.
        assert!(store.enroll(record("dmn_1")).is_err());
        assert!(store.remove("dmn_1").is_some());
        store.enroll(record("dmn_1")).unwrap();
    }

    #[test]
    fn verify_rejects_unknown_scheme_mismatch_and_digest_mismatch() {
        let mut store = PeerTrustStore::new();
        store.enroll(record("dmn_1")).unwrap();

        let unknown = store
            .verify_pin("dmn_2", PinScheme::SpkiDerSha256V2, &digest('a'))
            .unwrap_err();
        assert!(unknown.contains("unknown"), "{unknown}");

        let scheme = store
            .verify_pin("dmn_1", PinScheme::CertDerSha256V1, &digest('a'))
            .unwrap_err();
        assert!(scheme.contains("scheme"), "{scheme}");

        let mismatch = store
            .verify_pin("dmn_1", PinScheme::SpkiDerSha256V2, &digest('b'))
            .unwrap_err();
        assert!(mismatch.contains("mismatch"), "{mismatch}");

        assert!(
            store
                .verify_pin("dmn_1", PinScheme::SpkiDerSha256V2, &"A".repeat(64))
                .is_err(),
            "uppercase digest must not match"
        );
    }

    #[test]
    fn enroll_rejects_inactive_and_duplicate_records() {
        let mut store = PeerTrustStore::new();
        let mut revoked = record("dmn_1");
        revoked.revoke(1);
        assert!(store.enroll(revoked).is_err());

        let mut legacy = record("dmn_1");
        legacy.pin_scheme = PinScheme::CertDerSha256V1;
        assert!(store.enroll(legacy).is_err());

        let mut wrong_algo = record("dmn_1");
        wrong_algo.algorithm = "Ed25519".into();
        assert!(store.enroll(wrong_algo).is_err());

        store.enroll(record("dmn_1")).unwrap();
        assert!(store.enroll(record("dmn_1")).is_err());
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn verify_rejects_unsupported_schema_and_mismatched_key() {
        let mut rec = record("dmn_1");
        rec.schema_version = 2;
        let raw = serde_json::json!({ "records": { "dmn_1": rec } });
        let store: PeerTrustStore = serde_json::from_value(raw).unwrap();
        assert!(
            store
                .verify_pin("dmn_1", PinScheme::SpkiDerSha256V2, &digest('a'))
                .is_err()
        );

        let raw = serde_json::json!({ "records": { "dmn_alias": record("dmn_1") } });
        let store: PeerTrustStore = serde_json::from_value(raw).unwrap();
        assert!(
            store
                .verify_pin("dmn_alias", PinScheme::SpkiDerSha256V2, &digest('a'))
                .is_err(),
            "map key must match the record's peer_id"
        );
    }

    #[test]
    fn store_json_is_deterministic_and_roundtrips() {
        let mut a = PeerTrustStore::new();
        a.enroll(record("dmn_b")).unwrap();
        a.enroll(record("dmn_a")).unwrap();
        let mut b = PeerTrustStore::new();
        b.enroll(record("dmn_a")).unwrap();
        b.enroll(record("dmn_b")).unwrap();

        let raw_a = serde_json::to_string(&a).unwrap();
        assert_eq!(raw_a, serde_json::to_string(&b).unwrap());
        assert!(raw_a.find("dmn_a").unwrap() < raw_a.find("dmn_b").unwrap());
        let back: PeerTrustStore = serde_json::from_str(&raw_a).unwrap();
        assert_eq!(back, a);
        assert_eq!(
            back.iter().map(|r| r.peer_id.as_str()).collect::<Vec<_>>(),
            ["dmn_a", "dmn_b"]
        );
        let empty: PeerTrustStore = serde_json::from_str("{}").unwrap();
        assert!(empty.is_empty());
    }
}
