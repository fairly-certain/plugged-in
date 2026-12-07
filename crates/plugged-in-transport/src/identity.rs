//! Durable native `ML-DSA-65` device identities for RFC 7250 Raw Public Key QUIC peers (ADR-005 §2).
//!
//! - [`DeviceIdentity`]: a validated `ML-DSA-65` PKCS#8 keypair (held in [`Zeroizing`] memory), its
//!   exact 1974-byte RFC 5280 `SubjectPublicKeyInfoDer`, the derived [`NodeId`] (SHA-256 over the
//!   SPKI DER, `spki-v2`), and a monotonic `rotation_epoch`.
//! - [`IdentityStore`]: load-or-generate plus rotation seam, with a hermetic in-memory
//!   [`EphemeralIdentityStore`] and a user-private POSIX [`FileIdentityStore`] that fails closed on
//!   symlinked, group/world-readable, or foreign-owned key material and never regenerates over it.
#![forbid(unsafe_code)]

use std::fmt;
#[cfg(unix)]
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use aws_lc_rs::signature::{ML_DSA_65_SIGNING, PqdsaKeyPair};
use plugged_in_protocol::{PeerTrustRecord, PinScheme, TrustAuthority};
use rustls::SignatureScheme;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::CertifiedKey;
use zeroize::Zeroizing;

use crate::quic::{NodeId, TransportError};

/// Exact DER length of an RFC 5280 `SubjectPublicKeyInfo` carrying a FIPS 204 `ML-DSA-65` key
/// (22-byte header + 1952-byte public key).
pub const ML_DSA_65_SPKI_DER_LEN: usize = 1974;

/// Raw `ML-DSA-65` public key length (FIPS 204).
const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1952;

/// Exact 22-byte DER header of an `ML-DSA-65` SPKI:
/// `SEQUENCE(1970) { SEQUENCE(11) { OID 2.16.840.1.101.3.4.3.18 }, BIT STRING(1953, 0 unused) }`.
const ML_DSA_65_SPKI_DER_PREFIX: [u8; 22] = [
    0x30, 0x82, 0x07, 0xb2, // SEQUENCE, 1970 bytes
    0x30, 0x0b, // AlgorithmIdentifier SEQUENCE, 11 bytes (parameters absent)
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12, // OID id-ml-dsa-65
    0x03, 0x82, 0x07, 0xa1, 0x00, // BIT STRING, 1953 bytes, 0 unused bits
];

const _: () =
    assert!(ML_DSA_65_SPKI_DER_PREFIX.len() + ML_DSA_65_PUBLIC_KEY_LEN == ML_DSA_65_SPKI_DER_LEN);

/// `true` only for an exact 1974-byte RFC 5280 `ML-DSA-65` `SubjectPublicKeyInfoDer`.
///
/// Rejects X.509 certificates, other algorithms (ECDSA, Ed25519, `ML-DSA-44` / `ML-DSA-87`), and
/// truncated or padded encodings before any hashing or signature work.
pub(crate) fn is_valid_ml_dsa_65_spki_der(spki_der: &[u8]) -> bool {
    spki_der.len() == ML_DSA_65_SPKI_DER_LEN && spki_der.starts_with(&ML_DSA_65_SPKI_DER_PREFIX)
}

fn identity_err(msg: impl Into<String>) -> TransportError {
    TransportError::Identity(msg.into())
}

/// A validated native `ML-DSA-65` device identity used as this peer's RFC 7250 Raw Public Key.
#[derive(Clone)]
pub struct DeviceIdentity {
    pkcs8_der: Zeroizing<Vec<u8>>,
    spki_der: Vec<u8>,
    node_id: NodeId,
    rotation_epoch: u64,
}

impl fmt::Debug for DeviceIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceIdentity")
            .field("algorithm", &"ML-DSA-65")
            .field("node_id", &self.node_id)
            .field("spki_der_len", &self.spki_der.len())
            .field("rotation_epoch", &self.rotation_epoch)
            .field("pkcs8_der", &"<redacted>")
            .finish()
    }
}

impl DeviceIdentity {
    /// Generate a fresh `ML-DSA-65` keypair at `rotation_epoch = 1`.
    ///
    /// # Errors
    /// Returns [`TransportError::Identity`] if key generation or validation fails.
    pub fn generate_ml_dsa_65() -> Result<Self, TransportError> {
        Self::generate_at_epoch(1)
    }

    fn generate_at_epoch(rotation_epoch: u64) -> Result<Self, TransportError> {
        let key_pair = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING)
            .map_err(|_| identity_err("ML-DSA-65 key generation failed"))?;
        let doc = key_pair
            .to_pkcs8v1()
            .map_err(|_| identity_err("ML-DSA-65 PKCS#8 serialization failed"))?;
        let pkcs8 = Zeroizing::new(doc.as_ref().to_vec());
        Self::from_pkcs8_der(pkcs8, rotation_epoch)
    }

    /// Load and strictly validate an `ML-DSA-65` PKCS#8 v1 private key.
    ///
    /// # Errors
    /// Rejects `rotation_epoch == 0`, any non-`ML-DSA-65` key (ECDSA, Ed25519, RSA, `ML-DSA-44`,
    /// `ML-DSA-87`), and keys whose SPKI is not the exact 1974-byte `ML-DSA-65` encoding.
    pub fn from_pkcs8_der(
        pkcs8_der: Zeroizing<Vec<u8>>,
        rotation_epoch: u64,
    ) -> Result<Self, TransportError> {
        if rotation_epoch == 0 {
            return Err(identity_err("rotation_epoch must be >= 1"));
        }
        PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, pkcs8_der.as_slice())
            .map_err(|_| identity_err("private key is not a valid ML-DSA-65 PKCS#8 key"))?;

        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let signing_key = provider
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                pkcs8_der.as_slice().to_vec(),
            )))
            .map_err(|e| identity_err(format!("rustls rejected ML-DSA-65 key: {e}")))?;
        if signing_key
            .choose_scheme(&[SignatureScheme::ML_DSA_65])
            .is_none()
        {
            return Err(identity_err("signing key cannot sign with ML_DSA_65"));
        }
        let spki_der = signing_key
            .public_key()
            .ok_or_else(|| identity_err("signing key exposes no SubjectPublicKeyInfo"))?
            .as_ref()
            .to_vec();
        if spki_der.len() != ML_DSA_65_SPKI_DER_LEN || !is_valid_ml_dsa_65_spki_der(&spki_der) {
            return Err(identity_err(format!(
                "ML-DSA-65 SPKI DER must be exactly {ML_DSA_65_SPKI_DER_LEN} bytes with the \
                 id-ml-dsa-65 header (got {} bytes)",
                spki_der.len()
            )));
        }
        let node_id = NodeId::from_spki_der(&spki_der);
        Ok(Self {
            pkcs8_der,
            spki_der,
            node_id,
            rotation_epoch,
        })
    }

    /// Build the rustls RFC 7250 credential (the SPKI DER stands in for the certificate).
    pub(crate) fn certified_key(
        &self,
        provider: &CryptoProvider,
    ) -> Result<Arc<CertifiedKey>, TransportError> {
        let signing_key = provider
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                self.pkcs8_der.as_slice().to_vec(),
            )))?;
        Ok(Arc::new(CertifiedKey::new(
            vec![CertificateDer::from(self.spki_der.clone())],
            signing_key,
        )))
    }

    /// SHA-256 over this identity's `SubjectPublicKeyInfoDer` (`spki-v2`).
    #[must_use]
    pub const fn node_id(&self) -> NodeId {
        self.node_id
    }

    /// Exact 1974-byte RFC 5280 `ML-DSA-65` `SubjectPublicKeyInfoDer`.
    #[must_use]
    pub fn spki_der(&self) -> &[u8] {
        &self.spki_der
    }

    #[must_use]
    pub const fn pin_scheme(&self) -> PinScheme {
        PinScheme::SpkiDerSha256V2
    }

    #[must_use]
    pub const fn rotation_epoch(&self) -> u64 {
        self.rotation_epoch
    }

    /// Build a durable ADR-005 §2 trust record pinning this identity at its current epoch.
    ///
    /// # Errors
    /// Returns [`TransportError::Identity`] when `peer_id` is empty.
    pub fn to_trust_record(
        &self,
        peer_id: impl Into<String>,
        authority: TrustAuthority,
        enrolled_at_unix_s: u64,
    ) -> Result<PeerTrustRecord, TransportError> {
        let mut record = PeerTrustRecord::new_ml_dsa_65(
            peer_id,
            self.node_id.to_hex(),
            authority,
            enrolled_at_unix_s,
        )
        .map_err(TransportError::Identity)?;
        record.rotation_epoch = self.rotation_epoch;
        Ok(record)
    }
}

/// Load-or-generate and rotation seam for this device's `ML-DSA-65` identity.
pub trait IdentityStore: Send + Sync + fmt::Debug {
    /// Return the persisted identity, generating one at epoch `1` if none exists yet.
    ///
    /// # Errors
    /// Fails closed on tampered, insecure, or malformed identity material.
    fn load_or_generate_ml_dsa_65(&self) -> Result<DeviceIdentity, TransportError>;

    /// Replace the identity with a fresh keypair at `previous_epoch + 1` (or `1` if none exists).
    ///
    /// # Errors
    /// Fails closed on insecure existing identity material or persistence failure.
    fn rotate_ml_dsa_65(&self) -> Result<DeviceIdentity, TransportError>;
}

/// Hermetic in-memory identity store (tests, ephemeral sessions). Nothing touches disk.
#[derive(Debug, Default)]
pub struct EphemeralIdentityStore {
    current: Mutex<Option<DeviceIdentity>>,
}

impl EphemeralIdentityStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl IdentityStore for EphemeralIdentityStore {
    fn load_or_generate_ml_dsa_65(&self) -> Result<DeviceIdentity, TransportError> {
        let mut current = self.current.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(id) = current.as_ref() {
            return Ok(id.clone());
        }
        let id = DeviceIdentity::generate_ml_dsa_65()?;
        *current = Some(id.clone());
        Ok(id)
    }

    fn rotate_ml_dsa_65(&self) -> Result<DeviceIdentity, TransportError> {
        let mut current = self.current.lock().unwrap_or_else(PoisonError::into_inner);
        let next_epoch = next_epoch(current.as_ref().map(DeviceIdentity::rotation_epoch))?;
        let id = DeviceIdentity::generate_at_epoch(next_epoch)?;
        *current = Some(id.clone());
        Ok(id)
    }
}

fn next_epoch(previous: Option<u64>) -> Result<u64, TransportError> {
    previous.map_or(Ok(1), |prev| {
        prev.checked_add(1)
            .ok_or_else(|| identity_err("rotation_epoch overflow"))
    })
}

#[cfg(unix)]
pub use file_store::FileIdentityStore;

#[cfg(unix)]
mod file_store {
    use super::{
        DeviceIdentity, IdentityStore, Path, PathBuf, PinScheme, TransportError, Zeroizing,
        identity_err, next_epoch,
    };
    use plugged_in_protocol::{ML_DSA_65_ALGORITHM, is_valid_sha256_hex};
    use serde::{Deserialize, Serialize};
    use std::sync::{Mutex, PoisonError};

    const KEY_FILE: &str = "device_ml_dsa_65.pkcs8.der";
    const META_FILE: &str = "device_identity.json";
    const IDENTITY_METADATA_SCHEMA_VERSION: u32 = 1;

    /// Public (non-secret) sidecar describing the persisted key; stored `0o600` alongside it.
    #[derive(Debug, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct IdentityMetadata {
        schema_version: u32,
        pin_scheme: PinScheme,
        algorithm: String,
        spki_sha256: String,
        rotation_epoch: u64,
    }

    impl IdentityMetadata {
        fn for_identity(id: &DeviceIdentity) -> Self {
            Self {
                schema_version: IDENTITY_METADATA_SCHEMA_VERSION,
                pin_scheme: id.pin_scheme(),
                algorithm: ML_DSA_65_ALGORITHM.to_owned(),
                spki_sha256: id.node_id().to_hex(),
                rotation_epoch: id.rotation_epoch(),
            }
        }

        fn validate(&self) -> Result<(), TransportError> {
            if self.schema_version != IDENTITY_METADATA_SCHEMA_VERSION {
                return Err(identity_err(format!(
                    "unsupported identity metadata schema_version {}",
                    self.schema_version
                )));
            }
            if self.pin_scheme != PinScheme::SpkiDerSha256V2 {
                return Err(identity_err(format!(
                    "identity metadata pin_scheme must be spki_der_sha256_v2, got {}",
                    self.pin_scheme.as_str()
                )));
            }
            if self.algorithm != ML_DSA_65_ALGORITHM {
                return Err(identity_err(format!(
                    "identity metadata algorithm must be {ML_DSA_65_ALGORITHM}, got {:?}",
                    self.algorithm
                )));
            }
            if !is_valid_sha256_hex(&self.spki_sha256) {
                return Err(identity_err(
                    "identity metadata spki_sha256 must be 64 lowercase hex",
                ));
            }
            if self.rotation_epoch == 0 {
                return Err(identity_err(
                    "identity metadata rotation_epoch must be >= 1",
                ));
            }
            Ok(())
        }
    }

    /// User-private on-disk `ML-DSA-65` identity (`0o700` dir, `0o600` files, atomic writes).
    ///
    /// Fails closed (never regenerates) when the key or metadata is a symlink, lives in a
    /// symlinked or group/other-accessible directory, has group/other mode bits, is foreign-owned,
    /// or does not match its metadata.
    #[derive(Debug)]
    pub struct FileIdentityStore {
        dir: PathBuf,
        lock: Mutex<()>,
    }

    impl FileIdentityStore {
        #[must_use]
        pub fn new(dir: PathBuf) -> Self {
            Self {
                dir,
                lock: Mutex::new(()),
            }
        }

        /// Store rooted at the per-OS user-private default identity directory.
        ///
        /// # Errors
        /// Returns [`TransportError::Identity`] when no trusted user directory resolves.
        pub fn default_system() -> Result<Self, TransportError> {
            plugged_in_platform::default_identity_dir()
                .map(Self::new)
                .ok_or_else(|| {
                    identity_err("no user-private identity directory (HOME / XDG_STATE_HOME unset)")
                })
        }

        #[must_use]
        pub fn dir(&self) -> &Path {
            &self.dir
        }

        fn key_path(&self) -> PathBuf {
            self.dir.join(KEY_FILE)
        }

        fn meta_path(&self) -> PathBuf {
            self.dir.join(META_FILE)
        }

        fn read_secret(path: &Path) -> Result<Option<Zeroizing<Vec<u8>>>, TransportError> {
            plugged_in_platform::read_private_secret_file(path).map_err(|e| {
                identity_err(format!(
                    "refusing insecure identity file {}: {e}",
                    path.display()
                ))
            })
        }

        fn write_secret(path: &Path, bytes: &[u8]) -> Result<(), TransportError> {
            plugged_in_platform::write_private_secret_file(path, bytes).map_err(|e| {
                identity_err(format!(
                    "failed to persist identity file {}: {e}",
                    path.display()
                ))
            })
        }

        fn read_metadata(&self) -> Result<Option<IdentityMetadata>, TransportError> {
            let path = self.meta_path();
            let Some(raw) = Self::read_secret(&path)? else {
                return Ok(None);
            };
            let meta: IdentityMetadata = serde_json::from_slice(&raw).map_err(|e| {
                identity_err(format!(
                    "malformed identity metadata {}: {e}",
                    path.display()
                ))
            })?;
            meta.validate()?;
            Ok(Some(meta))
        }

        fn write_metadata(&self, id: &DeviceIdentity) -> Result<(), TransportError> {
            let raw = serde_json::to_vec_pretty(&IdentityMetadata::for_identity(id))
                .map_err(|e| identity_err(format!("identity metadata encode failed: {e}")))?;
            Self::write_secret(&self.meta_path(), &raw)
        }

        fn persist(&self, id: &DeviceIdentity) -> Result<(), TransportError> {
            Self::write_secret(&self.key_path(), &id.pkcs8_der)?;
            self.write_metadata(id)
        }
    }

    impl IdentityStore for FileIdentityStore {
        fn load_or_generate_ml_dsa_65(&self) -> Result<DeviceIdentity, TransportError> {
            let _guard = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
            let key = Self::read_secret(&self.key_path())?;
            let meta = self.read_metadata()?;
            match (key, meta) {
                (Some(pkcs8), Some(meta)) => {
                    let id = DeviceIdentity::from_pkcs8_der(pkcs8, meta.rotation_epoch)?;
                    if id.node_id().to_hex() != meta.spki_sha256 {
                        return Err(identity_err(format!(
                            "identity key in {} does not match its metadata spki_sha256",
                            self.dir.display()
                        )));
                    }
                    Ok(id)
                }
                (Some(pkcs8), None) => {
                    let id = DeviceIdentity::from_pkcs8_der(pkcs8, 1)?;
                    self.write_metadata(&id)?;
                    Ok(id)
                }
                (None, Some(meta)) => Err(identity_err(format!(
                    "identity metadata (epoch {}) exists in {} but the key file is missing; \
                     refusing to mint a new identity silently (rotate explicitly instead)",
                    meta.rotation_epoch,
                    self.dir.display()
                ))),
                (None, None) => {
                    let id = DeviceIdentity::generate_ml_dsa_65()?;
                    self.persist(&id)?;
                    Ok(id)
                }
            }
        }

        fn rotate_ml_dsa_65(&self) -> Result<DeviceIdentity, TransportError> {
            let _guard = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
            // Both reads fail closed on symlinks, unsafe modes, and foreign owners.
            let key = Self::read_secret(&self.key_path())?;
            let meta = self.read_metadata()?;
            let previous = meta
                .map(|m| m.rotation_epoch)
                .or_else(|| key.as_ref().map(|_| 1));
            let id = DeviceIdentity::generate_at_epoch(next_epoch(previous)?)?;
            self.persist(&id)?;
            Ok(id)
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use rustls::crypto::aws_lc_rs::sign::any_supported_type;

    #[test]
    fn ml_dsa_65_identity_has_exact_spki_and_redacted_debug() {
        let id = DeviceIdentity::generate_ml_dsa_65().unwrap();
        assert_eq!(id.spki_der().len(), ML_DSA_65_SPKI_DER_LEN);
        assert_eq!(id.spki_der().len(), 1974);
        assert_eq!(&id.spki_der()[..22], &ML_DSA_65_SPKI_DER_PREFIX);
        assert!(is_valid_ml_dsa_65_spki_der(id.spki_der()));
        assert_eq!(id.node_id(), NodeId::from_spki_der(id.spki_der()));
        assert_eq!(id.pin_scheme(), PinScheme::SpkiDerSha256V2);
        assert_eq!(id.rotation_epoch(), 1);

        let dbg = format!("{id:?}");
        assert!(dbg.contains("<redacted>"), "{dbg}");
        let key_hex: String = id.pkcs8_der[..16]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert!(!dbg.contains(&key_hex));
        assert!(!dbg.contains(&format!("{:?}", &id.pkcs8_der[..16])));

        let rec = id
            .to_trust_record("dev_1", TrustAuthority::ManualPairing, 7)
            .unwrap();
        assert!(rec.is_active());
        assert_eq!(rec.spki_sha256, id.node_id().to_hex());
        assert!(
            id.to_trust_record("", TrustAuthority::ManualPairing, 7)
                .is_err()
        );
    }

    #[test]
    fn from_pkcs8_der_roundtrips_and_rejects_other_algorithms() {
        let id = DeviceIdentity::generate_ml_dsa_65().unwrap();
        let again = DeviceIdentity::from_pkcs8_der(id.pkcs8_der.clone(), 4).unwrap();
        assert_eq!(again.node_id(), id.node_id());
        assert_eq!(again.rotation_epoch(), 4);
        assert!(DeviceIdentity::from_pkcs8_der(id.pkcs8_der.clone(), 0).is_err());

        for alg in [
            &aws_lc_rs::signature::ML_DSA_44_SIGNING,
            &aws_lc_rs::signature::ML_DSA_87_SIGNING,
        ] {
            let kp = PqdsaKeyPair::generate(alg).unwrap();
            let der = Zeroizing::new(kp.to_pkcs8v1().unwrap().as_ref().to_vec());
            assert!(DeviceIdentity::from_pkcs8_der(der, 1).is_err());
        }
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let ecdsa = aws_lc_rs::signature::EcdsaKeyPair::generate_pkcs8(
            &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
            &rng,
        )
        .unwrap();
        assert!(
            DeviceIdentity::from_pkcs8_der(Zeroizing::new(ecdsa.as_ref().to_vec()), 1).is_err()
        );
        let ed = aws_lc_rs::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        assert!(DeviceIdentity::from_pkcs8_der(Zeroizing::new(ed.as_ref().to_vec()), 1).is_err());
        assert!(DeviceIdentity::from_pkcs8_der(Zeroizing::new(vec![0u8; 64]), 1).is_err());
    }

    #[test]
    fn spki_validator_rejects_non_ml_dsa_65_encodings() {
        let id = DeviceIdentity::generate_ml_dsa_65().unwrap();
        let spki = id.spki_der().to_vec();
        assert!(is_valid_ml_dsa_65_spki_der(&spki));
        assert!(!is_valid_ml_dsa_65_spki_der(&spki[..spki.len() - 1]));
        let mut padded = spki.clone();
        padded.push(0);
        assert!(!is_valid_ml_dsa_65_spki_der(&padded));
        let mut wrong_oid = spki.clone();
        wrong_oid[16] = 0x11; // id-ml-dsa-44
        assert!(!is_valid_ml_dsa_65_spki_der(&wrong_oid));

        let kp44 = PqdsaKeyPair::generate(&aws_lc_rs::signature::ML_DSA_44_SIGNING).unwrap();
        let key44 = any_supported_type(&PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            kp44.to_pkcs8v1().unwrap().as_ref().to_vec(),
        )))
        .unwrap();
        assert!(!is_valid_ml_dsa_65_spki_der(
            key44.public_key().unwrap().as_ref()
        ));
        assert!(!is_valid_ml_dsa_65_spki_der(include_bytes!(
            "testdata/x509_ecdsa_p256_selfsigned.der"
        )));
    }

    #[test]
    fn ephemeral_store_is_stable_and_rotates_epochs() {
        let store = EphemeralIdentityStore::new();
        let a = store.load_or_generate_ml_dsa_65().unwrap();
        let b = store.load_or_generate_ml_dsa_65().unwrap();
        assert_eq!(a.node_id(), b.node_id());
        assert_eq!(a.rotation_epoch(), 1);
        let r = store.rotate_ml_dsa_65().unwrap();
        assert_eq!(r.rotation_epoch(), 2);
        assert_ne!(r.node_id(), a.node_id());
        assert_eq!(
            store.load_or_generate_ml_dsa_65().unwrap().node_id(),
            r.node_id()
        );
    }

    #[cfg(unix)]
    pub(crate) mod fs_fixture {
        use std::path::{Path, PathBuf};
        use std::sync::atomic::{AtomicU64, Ordering};

        static SEQ: AtomicU64 = AtomicU64::new(0);

        /// Unique scratch directory removed on drop (no `tempfile` dependency).
        pub(crate) struct ScratchDir(PathBuf);

        impl ScratchDir {
            pub(crate) fn new(tag: &str) -> Self {
                let nanos = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos();
                let path = std::env::temp_dir().join(format!(
                    "pi-identity-{tag}-{}-{nanos}-{}",
                    std::process::id(),
                    SEQ.fetch_add(1, Ordering::Relaxed)
                ));
                std::fs::create_dir_all(&path).unwrap();
                Self(path)
            }

            pub(crate) fn path(&self) -> &Path {
                &self.0
            }
        }

        impl Drop for ScratchDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn file_identity_store_persists_reloads_rejects_tampered_and_rotates() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let scratch = fs_fixture::ScratchDir::new("store");
        let dir = scratch.path().join("identity");
        let key_path = dir.join("device_ml_dsa_65.pkcs8.der");
        let meta_path = dir.join("device_identity.json");

        // Persist + reload across "restarts" (fresh store instances).
        let first = FileIdentityStore::new(dir.clone())
            .load_or_generate_ml_dsa_65()
            .unwrap();
        assert_eq!(first.rotation_epoch(), 1);
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&key_path), 0o600);
        assert_eq!(mode(&meta_path), 0o600);
        let meta: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&meta_path).unwrap()).unwrap();
        assert_eq!(meta["schema_version"], 1);
        assert_eq!(meta["pin_scheme"], "spki_der_sha256_v2");
        assert_eq!(meta["algorithm"], "ML-DSA-65");
        assert_eq!(meta["spki_sha256"], first.node_id().to_hex());
        assert_eq!(meta["rotation_epoch"], 1);

        let reloaded = FileIdentityStore::new(dir.clone())
            .load_or_generate_ml_dsa_65()
            .unwrap();
        assert_eq!(reloaded.node_id(), first.node_id());
        assert_eq!(reloaded.spki_der(), first.spki_der());

        // 0644 key file: fail closed and never regenerate over it.
        let key_before = std::fs::read(&key_path).unwrap();
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let store = FileIdentityStore::new(dir.clone());
        assert!(matches!(
            store.load_or_generate_ml_dsa_65(),
            Err(TransportError::Identity(_))
        ));
        assert!(
            store.rotate_ml_dsa_65().is_err(),
            "rotation must fail closed too"
        );
        assert_eq!(std::fs::read(&key_path).unwrap(), key_before);
        assert_eq!(
            mode(&key_path),
            0o644,
            "insecure key must be left untouched"
        );
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        // Symlinked key file: fail closed.
        let link_scratch = fs_fixture::ScratchDir::new("symlink-key");
        let link_dir = link_scratch.path().join("identity");
        std::fs::create_dir(&link_dir).unwrap();
        std::fs::set_permissions(&link_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        symlink(&key_path, link_dir.join("device_ml_dsa_65.pkcs8.der")).unwrap();
        assert!(
            FileIdentityStore::new(link_dir.clone())
                .load_or_generate_ml_dsa_65()
                .is_err()
        );
        assert!(FileIdentityStore::new(link_dir).rotate_ml_dsa_65().is_err());

        // Symlinked identity directory: fail closed.
        let dir_link = link_scratch.path().join("identity-link");
        symlink(&dir, &dir_link).unwrap();
        assert!(
            FileIdentityStore::new(dir_link.clone())
                .load_or_generate_ml_dsa_65()
                .is_err()
        );
        assert!(FileIdentityStore::new(dir_link).rotate_ml_dsa_65().is_err());

        // Tampered metadata digest: fail closed.
        let meta_before = std::fs::read(&meta_path).unwrap();
        let tampered = String::from_utf8(meta_before.clone())
            .unwrap()
            .replace(&first.node_id().to_hex(), &"0".repeat(64));
        plugged_in_platform::write_private_secret_file(&meta_path, tampered.as_bytes()).unwrap();
        assert!(
            FileIdentityStore::new(dir.clone())
                .load_or_generate_ml_dsa_65()
                .is_err()
        );
        plugged_in_platform::write_private_secret_file(&meta_path, &meta_before).unwrap();

        // Rotation epochs 1 -> 2 -> 3 with distinct NodeIds, persisted across reload.
        let store = FileIdentityStore::new(dir.clone());
        let r2 = store.rotate_ml_dsa_65().unwrap();
        let r3 = store.rotate_ml_dsa_65().unwrap();
        assert_eq!((r2.rotation_epoch(), r3.rotation_epoch()), (2, 3));
        assert_ne!(r2.node_id(), first.node_id());
        assert_ne!(r3.node_id(), r2.node_id());
        let after = FileIdentityStore::new(dir.clone())
            .load_or_generate_ml_dsa_65()
            .unwrap();
        assert_eq!(after.node_id(), r3.node_id());
        assert_eq!(after.rotation_epoch(), 3);

        // Metadata without a key never silently mints a new identity; rotation recovers.
        std::fs::remove_file(&key_path).unwrap();
        assert!(
            FileIdentityStore::new(dir.clone())
                .load_or_generate_ml_dsa_65()
                .is_err()
        );
        let r4 = FileIdentityStore::new(dir).rotate_ml_dsa_65().unwrap();
        assert_eq!(r4.rotation_epoch(), 4);
    }
}
