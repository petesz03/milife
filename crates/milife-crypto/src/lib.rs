//! Server-side hybrid post-quantum encryption primitives for `MiLife`.
//!
//! # Cryptographic Design
//! - **Data Encryption (AEAD):** `XChaCha20-Poly1305` (256-bit keys, 192-bit random nonces).
//!   256-bit symmetric keys retain ~128-bit security margin against Grover's algorithm.
//! - **Key Wrapping (Hybrid PQ KEM):** Combines **ML-KEM-1024** (NIST FIPS 203) with
//!   **X25519** via domain-separated `BLAKE3` key derivation (`derive_key`) to wrap per-record
//!   or per-blob Data Encryption Keys (DEKs). Security holds as long as *either* ML-KEM-1024
//!   or X25519 remains unbroken.
//! - **Master Passphrase KDF:** `Argon2id` tuned for a 4-core / 8 GB RAM host.
//! - **Memory Hygiene:** Secret keys are wrapped in `ZeroizeOnDrop` types.

pub mod transport;

use argon2::{Algorithm, Argon2, Params, Version};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL},
};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use fips203::ml_kem_1024;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
#[cfg(not(target_arch = "wasm32"))]
use std::path::Path;
use thiserror::Error;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

const ENVELOPE_VERSION: u8 = 1;
const HYBRID_KDF_CONTEXT: &str = "milife.v1.hybrid-kem.mlkem1024-x25519.dek-wrap";
const DEK_WRAP_AAD: &[u8] = b"milife.v1.dek-wrap";
const VAULT_KEYFILE_AAD: &[u8] = b"milife.v1.vault-keyfile.argon2id-xchacha20poly1305";

/// Errors returned by cryptographic operations.
#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("key generation failed: {0}")]
    KeyGen(String),
    #[error("key derivation failed: {0}")]
    KeyDerivation(String),
    #[error("encryption failed")]
    EncryptionFailed,
    #[error("decryption failed (wrong key, corrupted ciphertext, or mismatched AAD)")]
    DecryptionFailed,
    #[error("unsupported envelope version: {0}")]
    UnsupportedVersion(u8),
    #[error("malformed cryptographic material: {0}")]
    MalformedMaterial(String),
    #[error("vault keyfile I/O error: {0}")]
    Io(String),
    #[error("hybrid post-quantum signature verification failed")]
    SignatureInvalid,
    #[error("server identity fingerprint mismatch: expected {expected}, got {actual}")]
    UntrustedServerFingerprint { expected: String, actual: String },
    #[error("replay attack or out-of-window sequence number detected: seq {0}")]
    ReplayDetected(u64),
    #[error("PQ transport session expired or exceeded message budget")]
    SessionExpired,
}

/// Identifies the cipher suite stored inside an encrypted envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CipherSuite {
    /// Hybrid ML-KEM-1024 + X25519 key encapsulation with XChaCha20-Poly1305 payload encryption.
    HybridMlKem1024X25519XChaCha20Poly1305,
    /// Direct symmetric XChaCha20-Poly1305 (for local client cache / ephemeral keys).
    XChaCha20Poly1305,
}

/// 256-bit symmetric key automatically zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey256([u8; 32]);

impl SecretKey256 {
    /// Generates a cryptographically random 256-bit key using OS entropy.
    #[must_use]
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    /// Constructs a key from raw bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Exposes key bytes internally for AEAD / KDF operations.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Derives a 256-bit master unlock key from a user passphrase and 16-byte salt using Argon2id.
///
/// Tuned to 64 MiB memory, 3 iterations, 4 lanes — strong against brute-force while
/// staying well within the 4-core / 8 GB RAM host budget.
pub fn derive_key_argon2id(
    passphrase: &[u8],
    salt: &[u8; 16],
) -> Result<SecretKey256, CryptoError> {
    let params = Params::new(64 * 1024, 3, 4, Some(32))
        .map_err(|e| CryptoError::KeyDerivation(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut output = [0u8; 32];
    argon2
        .hash_password_into(passphrase, salt, &mut output)
        .map_err(|e| CryptoError::KeyDerivation(e.to_string()))?;
    Ok(SecretKey256(output))
}

/// Public half of a server vault's Hybrid PQ keypair (ML-KEM-1024 + X25519).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HybridPublicKey {
    pub mlkem1024_ek_b64: String,
    pub x25519_pk_b64: String,
}

/// Private half of a server vault's Hybrid PQ keypair.
///
/// Kept in memory only while the vault is unlocked and zeroized on drop.
pub struct HybridKeypair {
    mlkem_ek: ml_kem_1024::EncapsKey,
    mlkem_dk: ml_kem_1024::DecapsKey,
    x25519_secret: X25519StaticSecret,
    x25519_public: X25519PublicKey,
}

impl HybridKeypair {
    /// Generates a fresh ML-KEM-1024 + X25519 keypair from OS CSPRNG.
    pub fn generate() -> Result<Self, CryptoError> {
        let (encaps_key, decaps_key) =
            ml_kem_1024::KG::try_keygen().map_err(|e| CryptoError::KeyGen(format!("{e:?}")))?;
        let x25519_secret = X25519StaticSecret::random_from_rng(OsRng);
        let x25519_public = X25519PublicKey::from(&x25519_secret);
        Ok(Self {
            mlkem_ek: encaps_key,
            mlkem_dk: decaps_key,
            x25519_secret,
            x25519_public,
        })
    }

    /// Exports the public key material for encryption or backup headers.
    #[must_use]
    pub fn public_key(&self) -> HybridPublicKey {
        HybridPublicKey {
            mlkem1024_ek_b64: B64.encode(self.mlkem_ek.clone().into_bytes()),
            x25519_pk_b64: B64.encode(self.x25519_public.as_bytes()),
        }
    }

    /// Encrypts plaintext using a freshly generated 256-bit DEK wrapped under
    /// both ML-KEM-1024 and X25519, authenticating `aad` (e.g. `table:record_id:version`).
    pub fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<HybridEnvelope, CryptoError> {
        seal_for_public_key(&self.public_key(), plaintext, aad)
    }

    /// Decrypts and authenticates a `HybridEnvelope` against the expected `aad`.
    pub fn open(&self, envelope: &HybridEnvelope, aad: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if envelope.version != ENVELOPE_VERSION {
            return Err(CryptoError::UnsupportedVersion(envelope.version));
        }
        if envelope.suite != CipherSuite::HybridMlKem1024X25519XChaCha20Poly1305 {
            return Err(CryptoError::MalformedMaterial(
                "unexpected cipher suite for hybrid envelope".into(),
            ));
        }

        // 1. Decapsulate ML-KEM-1024 shared secret
        let mlkem_ct_bytes = B64
            .decode(&envelope.mlkem1024_ct_b64)
            .map_err(|e| CryptoError::MalformedMaterial(e.to_string()))?;
        let mlkem_ct_arr: [u8; ml_kem_1024::CT_LEN] = mlkem_ct_bytes.try_into().map_err(|_| {
            CryptoError::MalformedMaterial("invalid ML-KEM-1024 ciphertext length".into())
        })?;
        let mlkem_ct = ml_kem_1024::CipherText::try_from_bytes(mlkem_ct_arr)
            .map_err(|e| CryptoError::MalformedMaterial(format!("{e:?}")))?;
        let mlkem_ss = self
            .mlkem_dk
            .try_decaps(&mlkem_ct)
            .map_err(|_| CryptoError::DecryptionFailed)?;

        // 2. Compute X25519 ephemeral shared secret
        let eph_pk_bytes = B64
            .decode(&envelope.x25519_ephemeral_pk_b64)
            .map_err(|e| CryptoError::MalformedMaterial(e.to_string()))?;
        let eph_pk_arr: [u8; 32] = eph_pk_bytes.try_into().map_err(|_| {
            CryptoError::MalformedMaterial("invalid X25519 public key length".into())
        })?;
        let x25519_ss = self
            .x25519_secret
            .diffie_hellman(&X25519PublicKey::from(eph_pk_arr));

        // 3. Combine both shared secrets via domain-separated BLAKE3 KDF
        let kek = combine_hybrid_shared_secrets(
            &mlkem_ss.into_bytes(),
            x25519_ss.as_bytes(),
            &eph_pk_arr,
        );

        // 4. Unwrap the per-record 256-bit DEK
        let dek_nonce = decode_nonce(&envelope.dek_nonce_b64)?;
        let wrapped_dek = B64
            .decode(&envelope.wrapped_dek_b64)
            .map_err(|e| CryptoError::MalformedMaterial(e.to_string()))?;
        let dek_bytes = aead_decrypt(&kek, &dek_nonce, &wrapped_dek, DEK_WRAP_AAD)?;
        let dek_arr: [u8; 32] = dek_bytes
            .try_into()
            .map_err(|_| CryptoError::DecryptionFailed)?;
        let dek = SecretKey256::from_bytes(dek_arr);

        // 5. Decrypt payload with DEK and domain AAD
        let payload_nonce = decode_nonce(&envelope.payload_nonce_b64)?;
        let ciphertext = B64
            .decode(&envelope.ciphertext_b64)
            .map_err(|e| CryptoError::MalformedMaterial(e.to_string()))?;
        aead_decrypt(&dek, &payload_nonce, &ciphertext, aad)
    }
}

/// Self-describing encrypted envelope stored in SQLite or on disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridEnvelope {
    pub version: u8,
    pub suite: CipherSuite,
    pub mlkem1024_ct_b64: String,
    pub x25519_ephemeral_pk_b64: String,
    pub dek_nonce_b64: String,
    pub wrapped_dek_b64: String,
    pub payload_nonce_b64: String,
    pub ciphertext_b64: String,
}

/// Seals plaintext using only the public hybrid key (supports write-only/background
/// encryption and offline backup sealing without exposing the private key).
pub fn seal_for_public_key(
    public_key: &HybridPublicKey,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<HybridEnvelope, CryptoError> {
    // 1. Parse ML-KEM-1024 encapsulation key and encapsulate shared secret
    let mlkem_ek_bytes = B64
        .decode(&public_key.mlkem1024_ek_b64)
        .map_err(|e| CryptoError::MalformedMaterial(e.to_string()))?;
    let mlkem_ek_arr: [u8; ml_kem_1024::EK_LEN] = mlkem_ek_bytes.try_into().map_err(|_| {
        CryptoError::MalformedMaterial("invalid ML-KEM-1024 public key length".into())
    })?;
    let mlkem_ek = ml_kem_1024::EncapsKey::try_from_bytes(mlkem_ek_arr)
        .map_err(|e| CryptoError::MalformedMaterial(format!("{e:?}")))?;
    let (mlkem_ss, mlkem_ct) = mlkem_ek
        .try_encaps()
        .map_err(|_| CryptoError::EncryptionFailed)?;

    // 2. Parse X25519 public key and perform ephemeral DH
    let x25519_pk_bytes = B64
        .decode(&public_key.x25519_pk_b64)
        .map_err(|e| CryptoError::MalformedMaterial(e.to_string()))?;
    let x25519_pk_arr: [u8; 32] = x25519_pk_bytes
        .try_into()
        .map_err(|_| CryptoError::MalformedMaterial("invalid X25519 public key length".into()))?;
    let recipient_x25519 = X25519PublicKey::from(x25519_pk_arr);
    let eph_secret = X25519StaticSecret::random_from_rng(OsRng);
    let eph_public = X25519PublicKey::from(&eph_secret);
    let x25519_ss = eph_secret.diffie_hellman(&recipient_x25519);

    // 3. Derive hybrid KEK from both shared secrets + ephemeral public key transcript
    let kek = combine_hybrid_shared_secrets(
        &mlkem_ss.into_bytes(),
        x25519_ss.as_bytes(),
        eph_public.as_bytes(),
    );

    // 4. Generate fresh 256-bit DEK and wrap it with KEK
    let dek = SecretKey256::generate();
    let dek_nonce = random_xnonce();
    let wrapped_dek = aead_encrypt(&kek, &dek_nonce, dek.as_bytes(), DEK_WRAP_AAD)?;

    // 5. Encrypt plaintext under DEK with caller-supplied AAD
    let payload_nonce = random_xnonce();
    let ciphertext = aead_encrypt(&dek, &payload_nonce, plaintext, aad)?;

    Ok(HybridEnvelope {
        version: ENVELOPE_VERSION,
        suite: CipherSuite::HybridMlKem1024X25519XChaCha20Poly1305,
        mlkem1024_ct_b64: B64.encode(mlkem_ct.into_bytes()),
        x25519_ephemeral_pk_b64: B64.encode(eph_public.as_bytes()),
        dek_nonce_b64: B64.encode(dek_nonce),
        wrapped_dek_b64: B64.encode(wrapped_dek),
        payload_nonce_b64: B64.encode(payload_nonce),
        ciphertext_b64: B64.encode(ciphertext),
    })
}

/// Direct symmetric XChaCha20-Poly1305 encryption for local client caches.
pub fn seal_symmetric(
    key: &SecretKey256,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<(Vec<u8>, [u8; 24]), CryptoError> {
    let nonce = random_xnonce();
    let ciphertext = aead_encrypt(key, &nonce, plaintext, aad)?;
    Ok((ciphertext, nonce))
}

/// Direct symmetric XChaCha20-Poly1305 decryption for local client caches.
pub fn open_symmetric(
    key: &SecretKey256,
    nonce: &[u8; 24],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    aead_decrypt(key, nonce, ciphertext, aad)
}

/// Computes a BLAKE3 hex digest for content-addressed blob storage and argument binding.
#[must_use]
pub fn blake3_hex(data: &[u8]) -> String {
    blake3::hash(data).to_hex().to_string()
}

/// Generates a high-entropy 256-bit bearer device token encoded as URL-safe base64.
#[must_use]
pub fn generate_device_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    let token = B64URL.encode(bytes);
    bytes.zeroize();
    token
}

/// On-disk Argon2id-encrypted representation of the server's Hybrid PQ vault keypair.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedVaultKeyfile {
    pub version: u8,
    pub kdf: String,
    pub salt_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub public_key: HybridPublicKey,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct RawKeypairMaterial {
    mlkem_ek: Vec<u8>,
    mlkem_dk: Vec<u8>,
    x25519_secret: [u8; 32],
}

impl HybridKeypair {
    /// Seals this keypair under `passphrase` using `Argon2id` + `XChaCha20-Poly1305`.
    pub fn export_sealed(&self, passphrase: &[u8]) -> Result<SealedVaultKeyfile, CryptoError> {
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        let wrapping_key = derive_key_argon2id(passphrase, &salt)?;

        let material = RawKeypairMaterial {
            mlkem_ek: self.mlkem_ek.clone().into_bytes().to_vec(),
            mlkem_dk: self.mlkem_dk.clone().into_bytes().to_vec(),
            x25519_secret: self.x25519_secret.to_bytes(),
        };
        let mut serialized = serde_json::to_vec(&material)
            .map_err(|e| CryptoError::MalformedMaterial(e.to_string()))?;
        let (ciphertext, nonce) = seal_symmetric(&wrapping_key, &serialized, VAULT_KEYFILE_AAD)?;
        serialized.zeroize();

        Ok(SealedVaultKeyfile {
            version: ENVELOPE_VERSION,
            kdf: "argon2id-64m-3t-4p".into(),
            salt_b64: B64.encode(salt),
            nonce_b64: B64.encode(nonce),
            ciphertext_b64: B64.encode(ciphertext),
            public_key: self.public_key(),
        })
    }

    /// Unseals a [`SealedVaultKeyfile`] using `passphrase`.
    pub fn import_sealed(
        keyfile: &SealedVaultKeyfile,
        passphrase: &[u8],
    ) -> Result<Self, CryptoError> {
        if keyfile.version != ENVELOPE_VERSION {
            return Err(CryptoError::UnsupportedVersion(keyfile.version));
        }

        let salt_bytes = B64
            .decode(&keyfile.salt_b64)
            .map_err(|e| CryptoError::MalformedMaterial(e.to_string()))?;
        let salt: [u8; 16] = salt_bytes
            .try_into()
            .map_err(|_| CryptoError::MalformedMaterial("invalid Argon2id salt length".into()))?;
        let wrapping_key = derive_key_argon2id(passphrase, &salt)?;

        let nonce = decode_nonce(&keyfile.nonce_b64)?;
        let ciphertext = B64
            .decode(&keyfile.ciphertext_b64)
            .map_err(|e| CryptoError::MalformedMaterial(e.to_string()))?;
        let mut plaintext = open_symmetric(&wrapping_key, &nonce, &ciphertext, VAULT_KEYFILE_AAD)?;
        let material: RawKeypairMaterial = serde_json::from_slice(&plaintext)
            .map_err(|e| CryptoError::MalformedMaterial(e.to_string()))?;
        plaintext.zeroize();

        let ek_arr: [u8; ml_kem_1024::EK_LEN] =
            material.mlkem_ek.as_slice().try_into().map_err(|_| {
                CryptoError::MalformedMaterial("invalid ML-KEM-1024 EK length".into())
            })?;
        let dk_arr: [u8; ml_kem_1024::DK_LEN] =
            material.mlkem_dk.as_slice().try_into().map_err(|_| {
                CryptoError::MalformedMaterial("invalid ML-KEM-1024 DK length".into())
            })?;

        let encaps_key = ml_kem_1024::EncapsKey::try_from_bytes(ek_arr)
            .map_err(|e| CryptoError::MalformedMaterial(format!("{e:?}")))?;
        let decaps_key = ml_kem_1024::DecapsKey::try_from_bytes(dk_arr)
            .map_err(|e| CryptoError::MalformedMaterial(format!("{e:?}")))?;
        let x25519_secret = X25519StaticSecret::from(material.x25519_secret);
        let x25519_public = X25519PublicKey::from(&x25519_secret);

        Ok(Self {
            mlkem_ek: encaps_key,
            mlkem_dk: decaps_key,
            x25519_secret,
            x25519_public,
        })
    }

    /// Loads an existing sealed keyfile from `path`, or atomically generates and persists
    /// a new sealed keyfile with restricted permissions (`0600` on Unix).
    #[cfg(not(target_arch = "wasm32"))]
    pub fn load_or_create_file(path: &Path, passphrase: &[u8]) -> Result<Self, CryptoError> {
        if path.exists() {
            let content =
                std::fs::read_to_string(path).map_err(|e| CryptoError::Io(e.to_string()))?;
            let keyfile: SealedVaultKeyfile = serde_json::from_str(&content)
                .map_err(|e| CryptoError::MalformedMaterial(e.to_string()))?;
            return Self::import_sealed(&keyfile, passphrase);
        }

        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|e| CryptoError::Io(e.to_string()))?;
        }

        let kp = Self::generate()?;
        let sealed = kp.export_sealed(passphrase)?;
        let json = serde_json::to_string_pretty(&sealed)
            .map_err(|e| CryptoError::MalformedMaterial(e.to_string()))?;

        let tmp_path = path.with_extension("tmp");
        std::fs::write(&tmp_path, json).map_err(|e| CryptoError::Io(e.to_string()))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = std::fs::Permissions::from_mode(0o600);
            std::fs::set_permissions(&tmp_path, perms)
                .map_err(|e| CryptoError::Io(e.to_string()))?;
        }

        std::fs::rename(&tmp_path, path).map_err(|e| CryptoError::Io(e.to_string()))?;
        Ok(kp)
    }
}

fn combine_hybrid_shared_secrets(
    mlkem_ss: &[u8; 32],
    x25519_ss: &[u8; 32],
    x25519_eph_pk: &[u8; 32],
) -> SecretKey256 {
    let mut input = [0u8; 96];
    input[..32].copy_from_slice(mlkem_ss);
    input[32..64].copy_from_slice(x25519_ss);
    input[64..96].copy_from_slice(x25519_eph_pk);
    let derived = blake3::derive_key(HYBRID_KDF_CONTEXT, &input);
    input.zeroize();
    SecretKey256::from_bytes(derived)
}

pub(crate) fn random_xnonce() -> [u8; 24] {
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

pub(crate) fn decode_nonce(b64: &str) -> Result<[u8; 24], CryptoError> {
    let raw = B64
        .decode(b64)
        .map_err(|e| CryptoError::MalformedMaterial(e.to_string()))?;
    raw.try_into()
        .map_err(|_| CryptoError::MalformedMaterial("invalid XNonce length".into()))
}

pub(crate) fn aead_encrypt(
    key: &SecretKey256,
    nonce: &[u8; 24],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    cipher
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)
}

pub(crate) fn aead_decrypt(
    key: &SecretKey256,
    nonce: &[u8; 24],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_pq_envelope_round_trip() {
        let kp = HybridKeypair::generate().expect("keygen succeeds");
        let plaintext = b"Private diary entry: encrypted with ML-KEM-1024 + X25519";
        let aad = b"diary:01900000-0000-7000-8000-000000000001:v1";

        let envelope = kp.seal(plaintext, aad).expect("seal succeeds");
        assert_eq!(
            envelope.suite,
            CipherSuite::HybridMlKem1024X25519XChaCha20Poly1305
        );

        let opened = kp.open(&envelope, aad).expect("open succeeds");
        assert_eq!(opened, plaintext);
    }

    #[test]
    fn hybrid_pq_envelope_rejects_mismatched_aad() {
        let kp = HybridKeypair::generate().expect("keygen succeeds");
        let envelope = kp.seal(b"secret note", b"notes:id-1:v1").expect("seal");

        let err = kp
            .open(&envelope, b"notes:id-2:v1")
            .expect_err("transplanted record AAD must fail");
        assert!(matches!(err, CryptoError::DecryptionFailed));
    }

    #[test]
    fn hybrid_pq_envelope_rejects_wrong_keypair() {
        let kp1 = HybridKeypair::generate().expect("kp1");
        let kp2 = HybridKeypair::generate().expect("kp2");
        let envelope = kp1.seal(b"secret", b"aad").expect("seal");

        let err = kp2
            .open(&envelope, b"aad")
            .expect_err("different keypair must fail");
        assert!(matches!(err, CryptoError::DecryptionFailed));
    }

    #[test]
    fn symmetric_round_trip_and_argon2id_derivation() {
        let salt = [7u8; 16];
        let key = derive_key_argon2id(b"correct horse battery staple", &salt).expect("kdf");
        let (ct, nonce) = seal_symmetric(&key, b"offline cached note", b"cache:v1").expect("seal");
        let pt = open_symmetric(&key, &nonce, &ct, b"cache:v1").expect("open");
        assert_eq!(pt, b"offline cached note");
    }

    #[test]
    fn sealed_vault_keyfile_round_trip_and_wrong_passphrase() {
        let kp1 = HybridKeypair::generate().expect("kp1");
        let sealed_data = kp1.seal(b"persisted secret", b"notes:1:v1").expect("seal");

        let keyfile = kp1
            .export_sealed(b"strong-passphrase-123")
            .expect("export sealed");
        let kp2 = HybridKeypair::import_sealed(&keyfile, b"strong-passphrase-123")
            .expect("import sealed");

        let opened = kp2
            .open(&sealed_data, b"notes:1:v1")
            .expect("unsealed keypair decrypts prior envelopes");
        assert_eq!(opened, b"persisted secret");

        let err = HybridKeypair::import_sealed(&keyfile, b"wrong-passphrase")
            .err()
            .expect("wrong passphrase must fail");
        assert!(matches!(err, CryptoError::DecryptionFailed));
    }

    #[test]
    fn device_tokens_are_unique_and_high_entropy() {
        let t1 = generate_device_token();
        let t2 = generate_device_token();
        assert_ne!(t1, t2);
        assert!(t1.len() >= 43);
    }
}
