//! Application-Layer Hybrid Post-Quantum Transport (`MiLife PQT v1`).
//!
//! Provides forward-secret, mutually authenticated client ↔ server encryption on top of
//! Tailscale `WireGuard` + HTTPS:
//! - **Key Exchange:** Ephemeral **ML-KEM-1024 (NIST FIPS 203)** + ephemeral **X25519**,
//!   combined via domain-separated `BLAKE3::derive_key` into directional 256-bit traffic keys
//!   (`k_c2s` and `k_s2c`).
//! - **Server Authentication:** Hybrid post-quantum signatures combining **ML-DSA-65 (NIST FIPS 204)**
//!   and **Ed25519**. Both signatures MUST verify, and clients pin the server's `BLAKE3` identity
//!   fingerprint to stop active MITM attacks.
//! - **Record Layer:** `XChaCha20-Poly1305` wrapping full inner HTTP envelopes (method, URI + query,
//!   headers, bearer tokens, body) with 64-bit sliding-window replay protection.
//! - **Chunked AEAD Streaming:** `64 KiB` authenticated chunks binding `stream_id`, `chunk_index`,
//!   and `is_final` for large file/video transfers without buffering in RAM.

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use ed25519_dalek::{Signature as Ed25519Signature, Signer, SigningKey, Verifier, VerifyingKey};
use fips203::ml_kem_1024;
use fips203::traits::{Decaps, Encaps, KeyGen as KemKeyGen, SerDes as KemSerDes};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes as DsaSerDes, Signer as DsaSigner, Verifier as DsaVerifier};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
#[cfg(not(target_arch = "wasm32"))]
use std::path::Path;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{
    CryptoError, SecretKey256, aead_decrypt, aead_encrypt, blake3_hex, decode_nonce,
    derive_key_argon2id, open_symmetric, random_xnonce, seal_symmetric,
};

/// Current `MiLife` PQ Transport protocol version.
pub const PQT_PROTOCOL_VERSION: u8 = 1;
/// Maximum messages per PQ session before mandatory rekey.
pub const PQT_MAX_SESSION_MESSAGES: u64 = 10_000;
/// Streaming AEAD frame size (64 KiB) for large files and HTTP Range media.
pub const PQT_STREAM_CHUNK_BYTES: usize = 64 * 1024;

const HELLO_SIGN_CONTEXT: &[u8] = b"milife.pqt.v1.server-hello";
const IDENTITY_KEYFILE_AAD: &[u8] = b"milife.v1.identity-keyfile.mldsa65-ed25519";
const KDF_C2S_CONTEXT: &str = "milife.pqt.v1.traffic.client-to-server";
const KDF_S2C_CONTEXT: &str = "milife.pqt.v1.traffic.server-to-client";
const KDF_ACK_CONTEXT: &str = "milife.pqt.v1.handshake.server-ack";

/// Public half of the server's long-term Hybrid PQ signing identity (`ML-DSA-65 + Ed25519`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridIdentityPublicKey {
    pub mldsa65_vk_b64: String,
    pub ed25519_vk_b64: String,
}

impl HybridIdentityPublicKey {
    /// Computes the canonical `BLAKE3` hex fingerprint pinned by Web and Android clients.
    #[must_use]
    pub fn fingerprint_blake3(&self) -> String {
        blake3_hex(
            format!(
                "milife.identity.v1:{}:{}",
                self.mldsa65_vk_b64, self.ed25519_vk_b64
            )
            .as_bytes(),
        )
    }

    /// Verifies BOTH `ML-DSA-65` (FIPS 204) and `Ed25519` signatures over `message`.
    pub fn verify(
        &self,
        message: &[u8],
        context: &[u8],
        sig: &HybridSignature,
    ) -> Result<(), CryptoError> {
        // 1. Verify ML-DSA-65 (FIPS 204)
        let mldsa_pk_raw = B64
            .decode(&self.mldsa65_vk_b64)
            .map_err(|e| CryptoError::MalformedMaterial(e.to_string()))?;
        let mldsa_pk_arr: [u8; ml_dsa_65::PK_LEN] = mldsa_pk_raw.try_into().map_err(|_| {
            CryptoError::MalformedMaterial("invalid ML-DSA-65 public key length".into())
        })?;
        let mldsa_pk = ml_dsa_65::PublicKey::try_from_bytes(mldsa_pk_arr)
            .map_err(|e| CryptoError::MalformedMaterial(format!("{e:?}")))?;

        let mldsa_sig_raw = B64
            .decode(&sig.mldsa65_sig_b64)
            .map_err(|e| CryptoError::MalformedMaterial(e.to_string()))?;
        let mldsa_sig_arr: [u8; ml_dsa_65::SIG_LEN] = mldsa_sig_raw.try_into().map_err(|_| {
            CryptoError::MalformedMaterial("invalid ML-DSA-65 signature length".into())
        })?;
        if !mldsa_pk.verify(message, &mldsa_sig_arr, context) {
            return Err(CryptoError::SignatureInvalid);
        }

        // 2. Verify Ed25519 over domain-separated (context || message)
        let ed_pk_raw = B64
            .decode(&self.ed25519_vk_b64)
            .map_err(|e| CryptoError::MalformedMaterial(e.to_string()))?;
        let ed_pk_arr: [u8; 32] = ed_pk_raw.try_into().map_err(|_| {
            CryptoError::MalformedMaterial("invalid Ed25519 public key length".into())
        })?;
        let ed_vk = VerifyingKey::from_bytes(&ed_pk_arr)
            .map_err(|e| CryptoError::MalformedMaterial(e.to_string()))?;

        let ed_sig_raw = B64
            .decode(&sig.ed25519_sig_b64)
            .map_err(|e| CryptoError::MalformedMaterial(e.to_string()))?;
        let ed_sig_arr: [u8; 64] = ed_sig_raw.try_into().map_err(|_| {
            CryptoError::MalformedMaterial("invalid Ed25519 signature length".into())
        })?;
        let ed_sig = Ed25519Signature::from_bytes(&ed_sig_arr);

        let ed_msg = domain_separated_ed25519_msg(context, message);
        ed_vk
            .verify(&ed_msg, &ed_sig)
            .map_err(|_| CryptoError::SignatureInvalid)
    }
}

/// Combined post-quantum (`ML-DSA-65`) + classical (`Ed25519`) signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridSignature {
    pub mldsa65_sig_b64: String,
    pub ed25519_sig_b64: String,
}

/// Long-term Hybrid PQ signing keypair held by `milife-server` to authenticate ephemeral handshakes.
pub struct HybridIdentityKeypair {
    mldsa_pk: ml_dsa_65::PublicKey,
    mldsa_sk: ml_dsa_65::PrivateKey,
    ed25519_sk: SigningKey,
}

/// On-disk `Argon2id`-encrypted representation of the server's Hybrid PQ identity keypair.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedIdentityKeyfile {
    pub version: u8,
    pub kdf: String,
    pub salt_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub public_key: HybridIdentityPublicKey,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct RawIdentityMaterial {
    mldsa_pk: Vec<u8>,
    mldsa_sk: Vec<u8>,
    ed25519_sk: [u8; 32],
}

impl HybridIdentityKeypair {
    /// Generates a fresh `ML-DSA-65` (FIPS 204) + `Ed25519` signing keypair.
    pub fn generate() -> Result<Self, CryptoError> {
        let (verifying_key, signing_key) =
            ml_dsa_65::try_keygen().map_err(|e| CryptoError::KeyGen(format!("{e:?}")))?;
        let ed25519_sk = SigningKey::generate(&mut OsRng);
        Ok(Self {
            mldsa_pk: verifying_key,
            mldsa_sk: signing_key,
            ed25519_sk,
        })
    }

    #[must_use]
    pub fn public_key(&self) -> HybridIdentityPublicKey {
        HybridIdentityPublicKey {
            mldsa65_vk_b64: B64.encode(self.mldsa_pk.clone().into_bytes()),
            ed25519_vk_b64: B64.encode(self.ed25519_sk.verifying_key().to_bytes()),
        }
    }

    /// Signs `message` with BOTH `ML-DSA-65` and `Ed25519`.
    pub fn sign(&self, message: &[u8], context: &[u8]) -> Result<HybridSignature, CryptoError> {
        let mldsa_sig = self
            .mldsa_sk
            .try_sign(message, context)
            .map_err(|e| CryptoError::KeyGen(format!("ML-DSA-65 sign failed: {e:?}")))?;
        let ed_msg = domain_separated_ed25519_msg(context, message);
        let ed_sig = self.ed25519_sk.sign(&ed_msg);
        Ok(HybridSignature {
            mldsa65_sig_b64: B64.encode(mldsa_sig),
            ed25519_sig_b64: B64.encode(ed_sig.to_bytes()),
        })
    }

    /// Seals this identity keypair under `passphrase` using `Argon2id` + `XChaCha20-Poly1305`.
    pub fn export_sealed(&self, passphrase: &[u8]) -> Result<SealedIdentityKeyfile, CryptoError> {
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        let wrapping_key = derive_key_argon2id(passphrase, &salt)?;

        let material = RawIdentityMaterial {
            mldsa_pk: self.mldsa_pk.clone().into_bytes().to_vec(),
            mldsa_sk: self.mldsa_sk.clone().into_bytes().to_vec(),
            ed25519_sk: self.ed25519_sk.to_bytes(),
        };
        let mut plain = serde_json::to_vec(&material)
            .map_err(|e| CryptoError::MalformedMaterial(e.to_string()))?;
        let (ciphertext, nonce) = seal_symmetric(&wrapping_key, &plain, IDENTITY_KEYFILE_AAD)?;
        plain.zeroize();

        Ok(SealedIdentityKeyfile {
            version: PQT_PROTOCOL_VERSION,
            kdf: "argon2id-64m-t3-p4".into(),
            salt_b64: B64.encode(salt),
            nonce_b64: B64.encode(nonce),
            ciphertext_b64: B64.encode(ciphertext),
            public_key: self.public_key(),
        })
    }

    /// Unseals a [`SealedIdentityKeyfile`] using `passphrase`.
    pub fn import_sealed(
        keyfile: &SealedIdentityKeyfile,
        passphrase: &[u8],
    ) -> Result<Self, CryptoError> {
        if keyfile.version != PQT_PROTOCOL_VERSION {
            return Err(CryptoError::UnsupportedVersion(keyfile.version));
        }
        let salt_raw = B64
            .decode(&keyfile.salt_b64)
            .map_err(|e| CryptoError::MalformedMaterial(e.to_string()))?;
        let salt: [u8; 16] = salt_raw
            .try_into()
            .map_err(|_| CryptoError::MalformedMaterial("invalid Argon2id salt".into()))?;
        let wrapping_key = derive_key_argon2id(passphrase, &salt)?;

        let nonce = decode_nonce(&keyfile.nonce_b64)?;
        let ciphertext = B64
            .decode(&keyfile.ciphertext_b64)
            .map_err(|e| CryptoError::MalformedMaterial(e.to_string()))?;
        let mut plain = open_symmetric(&wrapping_key, &nonce, &ciphertext, IDENTITY_KEYFILE_AAD)?;
        let material: RawIdentityMaterial = serde_json::from_slice(&plain)
            .map_err(|e| CryptoError::MalformedMaterial(e.to_string()))?;
        plain.zeroize();

        let pk_arr: [u8; ml_dsa_65::PK_LEN] =
            material.mldsa_pk.as_slice().try_into().map_err(|_| {
                CryptoError::MalformedMaterial("invalid ML-DSA-65 PK length".into())
            })?;
        let sk_arr: [u8; ml_dsa_65::SK_LEN] =
            material.mldsa_sk.as_slice().try_into().map_err(|_| {
                CryptoError::MalformedMaterial("invalid ML-DSA-65 SK length".into())
            })?;
        let verifying_key = ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
            .map_err(|e| CryptoError::MalformedMaterial(format!("{e:?}")))?;
        let signing_key = ml_dsa_65::PrivateKey::try_from_bytes(sk_arr)
            .map_err(|e| CryptoError::MalformedMaterial(format!("{e:?}")))?;
        let ed25519_sk = SigningKey::from_bytes(&material.ed25519_sk);

        Ok(Self {
            mldsa_pk: verifying_key,
            mldsa_sk: signing_key,
            ed25519_sk,
        })
    }

    /// Loads or atomically creates a `0600` sealed server identity keyfile on disk.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn load_or_create_file(path: &Path, passphrase: &[u8]) -> Result<Self, CryptoError> {
        if path.exists() {
            let content =
                std::fs::read_to_string(path).map_err(|e| CryptoError::Io(e.to_string()))?;
            let keyfile: SealedIdentityKeyfile = serde_json::from_str(&content)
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
            std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| CryptoError::Io(e.to_string()))?;
        }
        std::fs::rename(&tmp_path, path).map_err(|e| CryptoError::Io(e.to_string()))?;
        Ok(kp)
    }
}

fn domain_separated_ed25519_msg(context: &[u8], message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(context.len() + message.len() + 16);
    out.extend_from_slice(&(context.len() as u64).to_be_bytes());
    out.extend_from_slice(context);
    out.extend_from_slice(&(message.len() as u64).to_be_bytes());
    out.extend_from_slice(message);
    out
}

/// Short-lived ephemeral `ML-KEM-1024 + X25519` handshake keypair rotated in server RAM.
pub struct ServerEphemeralKey {
    pub key_id: String,
    pub expires_at_unix: i64,
    mlkem_ek: ml_kem_1024::EncapsKey,
    mlkem_dk: ml_kem_1024::DecapsKey,
    x25519_secret: X25519StaticSecret,
    x25519_public: X25519PublicKey,
}

impl ServerEphemeralKey {
    /// Generates a new ephemeral hybrid KEM keypair valid until `expires_at_unix`.
    pub fn generate(key_id: impl Into<String>, expires_at_unix: i64) -> Result<Self, CryptoError> {
        let (encaps_key, decaps_key) =
            ml_kem_1024::KG::try_keygen().map_err(|e| CryptoError::KeyGen(format!("{e:?}")))?;
        let x25519_secret = X25519StaticSecret::random_from_rng(OsRng);
        let x25519_public = X25519PublicKey::from(&x25519_secret);
        Ok(Self {
            key_id: key_id.into(),
            expires_at_unix,
            mlkem_ek: encaps_key,
            mlkem_dk: decaps_key,
            x25519_secret,
            x25519_public,
        })
    }

    /// Produces a [`ServerHello`] signed with the server's long-term Hybrid PQ identity key.
    pub fn signed_hello(
        &self,
        identity: &HybridIdentityKeypair,
    ) -> Result<ServerHello, CryptoError> {
        let mlkem1024_ek_b64 = B64.encode(self.mlkem_ek.clone().into_bytes());
        let x25519_pk_b64 = B64.encode(self.x25519_public.as_bytes());
        let transcript = canonical_hello_bytes(
            PQT_PROTOCOL_VERSION,
            &self.key_id,
            self.expires_at_unix,
            &mlkem1024_ek_b64,
            &x25519_pk_b64,
        );
        let signature = identity.sign(&transcript, HELLO_SIGN_CONTEXT)?;
        Ok(ServerHello {
            protocol_version: PQT_PROTOCOL_VERSION,
            cipher_suite: "ml-kem-1024+x25519+ml-dsa-65+ed25519+xchacha20-poly1305".into(),
            key_id: self.key_id.clone(),
            expires_at_unix: self.expires_at_unix,
            mlkem1024_ek_b64,
            x25519_pk_b64,
            server_identity: identity.public_key(),
            signature,
        })
    }
}

/// Public handshake advertisement returned by `GET /api/v1/pqt/hello`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerHello {
    pub protocol_version: u8,
    pub cipher_suite: String,
    pub key_id: String,
    pub expires_at_unix: i64,
    pub mlkem1024_ek_b64: String,
    pub x25519_pk_b64: String,
    pub server_identity: HybridIdentityPublicKey,
    pub signature: HybridSignature,
}

/// Client handshake message posted to `POST /api/v1/pqt/handshake`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientHandshakeInit {
    pub protocol_version: u8,
    pub key_id: String,
    pub mlkem1024_ct_b64: String,
    pub client_x25519_pk_b64: String,
    pub client_nonce_b64: String,
}

/// Server handshake confirmation returned by `POST /api/v1/pqt/handshake`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerHandshakeAck {
    pub session_id: String,
    pub expires_at_unix: i64,
    pub server_ack_mac_b64: String,
}

/// Direction of an encrypted `MiLife PQT v1` frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficDirection {
    ClientToServer,
    ServerToClient,
}

impl TrafficDirection {
    const fn label(self) -> &'static str {
        match self {
            Self::ClientToServer => "c2s",
            Self::ServerToClient => "s2c",
        }
    }
}

/// 64-bit sliding replay window permitting concurrent in-flight HTTP requests while
/// rejecting any duplicate or stale sequence number.
#[derive(Debug, Clone, Default)]
pub struct ReplayWindow {
    highest_seq: u64,
    bitmap: u64,
}

impl ReplayWindow {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            highest_seq: 0,
            bitmap: 0,
        }
    }

    /// Checks and records `seq`. Returns [`CryptoError::ReplayDetected`] if `seq` is 0,
    /// already seen, or older than the 64-message sliding window.
    pub fn check_and_record(&mut self, seq: u64) -> Result<(), CryptoError> {
        if seq == 0 {
            return Err(CryptoError::ReplayDetected(seq));
        }
        if seq > self.highest_seq {
            let shift = seq - self.highest_seq;
            if shift >= 64 {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << shift) | 1;
            }
            self.highest_seq = seq;
            return Ok(());
        }
        let delta = self.highest_seq - seq;
        if delta >= 64 {
            return Err(CryptoError::ReplayDetected(seq));
        }
        let mask = 1u64 << delta;
        if (self.bitmap & mask) != 0 {
            return Err(CryptoError::ReplayDetected(seq));
        }
        self.bitmap |= mask;
        Ok(())
    }
}

/// Inner HTTP request tunneled inside an encrypted PQT frame (hiding URI, query, headers & body).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InnerHttpRequest {
    pub method: String,
    pub uri: String,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    #[serde(default)]
    pub body_b64: String,
}

/// Inner HTTP response tunneled inside an encrypted PQT frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InnerHttpResponse {
    pub status: u16,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    #[serde(default)]
    pub body_b64: String,
}

/// Wire format for a single PQ-encrypted request or response envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedPqtFrame {
    pub session_id: String,
    pub seq: u64,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

/// Wire format for a single `64 KiB` PQ-encrypted streaming chunk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqtStreamChunk {
    pub stream_id: String,
    pub chunk_index: u64,
    pub is_final: bool,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

/// Bidirectional `XChaCha20-Poly1305` session cipher derived from the Hybrid PQ handshake.
#[derive(Clone)]
pub struct PqSessionCipher {
    session_id: String,
    k_c2s: SecretKey256,
    k_s2c: SecretKey256,
    ack_key: SecretKey256,
    next_send_seq: u64,
    replay_window: ReplayWindow,
    pub expires_at_unix: i64,
    pub server_fingerprint_blake3: String,
}

impl PqSessionCipher {
    #[must_use]
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn set_session_id(&mut self, session_id: String, expires_at_unix: i64) {
        self.session_id = session_id;
        self.expires_at_unix = expires_at_unix;
    }

    /// Computes the expected server handshake acknowledgment MAC for `session_id`.
    #[must_use]
    pub fn expected_ack_mac_b64(&self, session_id: &str, expires_at_unix: i64) -> String {
        let mut hasher = blake3::Hasher::new_keyed(self.ack_key.as_bytes());
        hasher.update(session_id.as_bytes());
        hasher.update(&expires_at_unix.to_be_bytes());
        B64.encode(hasher.finalize().as_bytes())
    }

    /// Verifies the server's handshake acknowledgment in constant time and binds `session_id`.
    pub fn verify_and_bind_ack(&mut self, ack: &ServerHandshakeAck) -> Result<(), CryptoError> {
        let expected = self.expected_ack_mac_b64(&ack.session_id, ack.expires_at_unix);
        if !constant_time_eq(expected.as_bytes(), ack.server_ack_mac_b64.as_bytes()) {
            return Err(CryptoError::DecryptionFailed);
        }
        self.set_session_id(ack.session_id.clone(), ack.expires_at_unix);
        Ok(())
    }

    /// Seals plaintext for `direction`, incrementing the monotonic send counter.
    pub fn seal_frame(
        &mut self,
        direction: TrafficDirection,
        plaintext: &[u8],
    ) -> Result<EncryptedPqtFrame, CryptoError> {
        self.next_send_seq += 1;
        if self.next_send_seq > PQT_MAX_SESSION_MESSAGES {
            return Err(CryptoError::SessionExpired);
        }
        let seq = self.next_send_seq;
        let key = self.key_for(direction);
        let nonce = random_xnonce();
        let aad = frame_aad(direction, &self.session_id, seq);
        let ct = aead_encrypt(key, &nonce, plaintext, aad.as_bytes())?;
        Ok(EncryptedPqtFrame {
            session_id: self.session_id.clone(),
            seq,
            nonce_b64: B64.encode(nonce),
            ciphertext_b64: B64.encode(ct),
        })
    }

    /// Opens and replay-checks an incoming frame for `direction`.
    pub fn open_frame(
        &mut self,
        direction: TrafficDirection,
        frame: &EncryptedPqtFrame,
    ) -> Result<Vec<u8>, CryptoError> {
        if frame.session_id != self.session_id {
            return Err(CryptoError::DecryptionFailed);
        }
        if frame.seq > PQT_MAX_SESSION_MESSAGES {
            return Err(CryptoError::SessionExpired);
        }
        let nonce = decode_nonce(&frame.nonce_b64)?;
        let ct = B64
            .decode(&frame.ciphertext_b64)
            .map_err(|e| CryptoError::MalformedMaterial(e.to_string()))?;
        let aad = frame_aad(direction, &self.session_id, frame.seq);
        // Decrypt & authenticate BEFORE recording in the replay window so forged frames cannot poison state.
        let plain = aead_decrypt(self.key_for(direction), &nonce, &ct, aad.as_bytes())?;
        self.replay_window.check_and_record(frame.seq)?;
        Ok(plain)
    }

    /// Seals a single `64 KiB` chunk for streaming large files or HTTP Range video responses.
    pub fn seal_stream_chunk(
        &self,
        direction: TrafficDirection,
        stream_id: &str,
        chunk_index: u64,
        is_final: bool,
        plaintext: &[u8],
    ) -> Result<PqtStreamChunk, CryptoError> {
        let nonce = random_xnonce();
        let aad = stream_chunk_aad(
            direction,
            &self.session_id,
            stream_id,
            chunk_index,
            is_final,
        );
        let ct = aead_encrypt(self.key_for(direction), &nonce, plaintext, aad.as_bytes())?;
        Ok(PqtStreamChunk {
            stream_id: stream_id.to_string(),
            chunk_index,
            is_final,
            nonce_b64: B64.encode(nonce),
            ciphertext_b64: B64.encode(ct),
        })
    }

    /// Opens and authenticates a single streaming chunk, verifying `chunk_index` and `is_final`.
    pub fn open_stream_chunk(
        &self,
        direction: TrafficDirection,
        chunk: &PqtStreamChunk,
    ) -> Result<Vec<u8>, CryptoError> {
        let nonce = decode_nonce(&chunk.nonce_b64)?;
        let ct = B64
            .decode(&chunk.ciphertext_b64)
            .map_err(|e| CryptoError::MalformedMaterial(e.to_string()))?;
        let aad = stream_chunk_aad(
            direction,
            &self.session_id,
            &chunk.stream_id,
            chunk.chunk_index,
            chunk.is_final,
        );
        aead_decrypt(self.key_for(direction), &nonce, &ct, aad.as_bytes())
    }

    const fn key_for(&self, direction: TrafficDirection) -> &SecretKey256 {
        match direction {
            TrafficDirection::ClientToServer => &self.k_c2s,
            TrafficDirection::ServerToClient => &self.k_s2c,
        }
    }
}

/// Client step 1: verifies the server's Hybrid PQ signature (`ML-DSA-65 + Ed25519`) and optional
/// pinned fingerprint, then encapsulates a fresh `ML-KEM-1024 + X25519` session key.
pub fn client_initiate_handshake(
    hello: &ServerHello,
    expected_fingerprint: Option<&str>,
    now_unix: i64,
) -> Result<(ClientHandshakeInit, PqSessionCipher), CryptoError> {
    if hello.protocol_version != PQT_PROTOCOL_VERSION {
        return Err(CryptoError::UnsupportedVersion(hello.protocol_version));
    }
    if hello.expires_at_unix < now_unix {
        return Err(CryptoError::SessionExpired);
    }

    let actual_fp = hello.server_identity.fingerprint_blake3();
    if let Some(expected) = expected_fingerprint
        && !constant_time_eq(expected.as_bytes(), actual_fp.as_bytes())
    {
        return Err(CryptoError::UntrustedServerFingerprint {
            expected: expected.to_string(),
            actual: actual_fp,
        });
    }

    let hello_transcript = canonical_hello_bytes(
        hello.protocol_version,
        &hello.key_id,
        hello.expires_at_unix,
        &hello.mlkem1024_ek_b64,
        &hello.x25519_pk_b64,
    );
    hello
        .server_identity
        .verify(&hello_transcript, HELLO_SIGN_CONTEXT, &hello.signature)?;

    // Encapsulate ML-KEM-1024
    let ek_raw = B64
        .decode(&hello.mlkem1024_ek_b64)
        .map_err(|e| CryptoError::MalformedMaterial(e.to_string()))?;
    let ek_arr: [u8; ml_kem_1024::EK_LEN] = ek_raw.try_into().map_err(|_| {
        CryptoError::MalformedMaterial("invalid server ML-KEM-1024 public key".into())
    })?;
    let ek = ml_kem_1024::EncapsKey::try_from_bytes(ek_arr)
        .map_err(|e| CryptoError::MalformedMaterial(format!("{e:?}")))?;
    let (mlkem_ss, mlkem_ct) = ek.try_encaps().map_err(|_| CryptoError::EncryptionFailed)?;

    // Ephemeral X25519 DH
    let server_x_raw = B64
        .decode(&hello.x25519_pk_b64)
        .map_err(|e| CryptoError::MalformedMaterial(e.to_string()))?;
    let server_x_arr: [u8; 32] = server_x_raw
        .try_into()
        .map_err(|_| CryptoError::MalformedMaterial("invalid server X25519 public key".into()))?;
    let client_x_secret = X25519StaticSecret::random_from_rng(OsRng);
    let client_x_public = X25519PublicKey::from(&client_x_secret);
    let x25519_ss = client_x_secret.diffie_hellman(&X25519PublicKey::from(server_x_arr));

    let mut client_nonce = [0u8; 16];
    OsRng.fill_bytes(&mut client_nonce);

    let init = ClientHandshakeInit {
        protocol_version: PQT_PROTOCOL_VERSION,
        key_id: hello.key_id.clone(),
        mlkem1024_ct_b64: B64.encode(mlkem_ct.into_bytes()),
        client_x25519_pk_b64: B64.encode(client_x_public.as_bytes()),
        client_nonce_b64: B64.encode(client_nonce),
    };

    let (k_c2s, k_s2c, ack_key) = derive_session_keys(
        &mlkem_ss.into_bytes(),
        x25519_ss.as_bytes(),
        &hello_transcript,
        &init,
    );

    let cipher = PqSessionCipher {
        session_id: String::new(),
        k_c2s,
        k_s2c,
        ack_key,
        next_send_seq: 0,
        replay_window: ReplayWindow::new(),
        expires_at_unix: hello.expires_at_unix,
        server_fingerprint_blake3: actual_fp,
    };
    Ok((init, cipher))
}

/// Server step 2: decapsulates the client's hybrid KEM message and derives matching session keys.
pub fn server_complete_handshake(
    ephemeral: &ServerEphemeralKey,
    identity: &HybridIdentityKeypair,
    init: &ClientHandshakeInit,
    session_id: String,
    session_expires_at_unix: i64,
) -> Result<(ServerHandshakeAck, PqSessionCipher), CryptoError> {
    if init.protocol_version != PQT_PROTOCOL_VERSION {
        return Err(CryptoError::UnsupportedVersion(init.protocol_version));
    }
    if init.key_id != ephemeral.key_id {
        return Err(CryptoError::MalformedMaterial(
            "mismatched ephemeral key_id".into(),
        ));
    }

    let ct_raw = B64
        .decode(&init.mlkem1024_ct_b64)
        .map_err(|e| CryptoError::MalformedMaterial(e.to_string()))?;
    let ct_arr: [u8; ml_kem_1024::CT_LEN] = ct_raw
        .try_into()
        .map_err(|_| CryptoError::MalformedMaterial("invalid ML-KEM-1024 ciphertext".into()))?;
    let ct = ml_kem_1024::CipherText::try_from_bytes(ct_arr)
        .map_err(|e| CryptoError::MalformedMaterial(format!("{e:?}")))?;
    let mlkem_ss = ephemeral
        .mlkem_dk
        .try_decaps(&ct)
        .map_err(|_| CryptoError::DecryptionFailed)?;

    let client_x_raw = B64
        .decode(&init.client_x25519_pk_b64)
        .map_err(|e| CryptoError::MalformedMaterial(e.to_string()))?;
    let client_x_arr: [u8; 32] = client_x_raw
        .try_into()
        .map_err(|_| CryptoError::MalformedMaterial("invalid client X25519 public key".into()))?;
    let x25519_ss = ephemeral
        .x25519_secret
        .diffie_hellman(&X25519PublicKey::from(client_x_arr));

    let mlkem1024_ek_b64 = B64.encode(ephemeral.mlkem_ek.clone().into_bytes());
    let x25519_pk_b64 = B64.encode(ephemeral.x25519_public.as_bytes());
    let hello_transcript = canonical_hello_bytes(
        PQT_PROTOCOL_VERSION,
        &ephemeral.key_id,
        ephemeral.expires_at_unix,
        &mlkem1024_ek_b64,
        &x25519_pk_b64,
    );

    let (k_c2s, k_s2c, ack_key) = derive_session_keys(
        &mlkem_ss.into_bytes(),
        x25519_ss.as_bytes(),
        &hello_transcript,
        init,
    );

    let cipher = PqSessionCipher {
        session_id: session_id.clone(),
        k_c2s,
        k_s2c,
        ack_key,
        next_send_seq: 0,
        replay_window: ReplayWindow::new(),
        expires_at_unix: session_expires_at_unix,
        server_fingerprint_blake3: identity.public_key().fingerprint_blake3(),
    };
    let server_ack_mac_b64 = cipher.expected_ack_mac_b64(&session_id, session_expires_at_unix);
    let ack = ServerHandshakeAck {
        session_id,
        expires_at_unix: session_expires_at_unix,
        server_ack_mac_b64,
    };
    Ok((ack, cipher))
}

fn canonical_hello_bytes(
    version: u8,
    key_id: &str,
    expires_at_unix: i64,
    mlkem1024_ek_b64: &str,
    x25519_pk_b64: &str,
) -> Vec<u8> {
    format!("v{version}|{key_id}|{expires_at_unix}|{mlkem1024_ek_b64}|{x25519_pk_b64}").into_bytes()
}

fn derive_session_keys(
    mlkem_ss: &[u8; 32],
    x25519_ss: &[u8; 32],
    hello_transcript: &[u8],
    init: &ClientHandshakeInit,
) -> (SecretKey256, SecretKey256, SecretKey256) {
    let mut transcript_hasher = blake3::Hasher::new();
    transcript_hasher.update(hello_transcript);
    transcript_hasher.update(init.key_id.as_bytes());
    transcript_hasher.update(init.mlkem1024_ct_b64.as_bytes());
    transcript_hasher.update(init.client_x25519_pk_b64.as_bytes());
    transcript_hasher.update(init.client_nonce_b64.as_bytes());
    let transcript_hash = transcript_hasher.finalize();

    let mut ikm = [0u8; 96];
    ikm[..32].copy_from_slice(mlkem_ss);
    ikm[32..64].copy_from_slice(x25519_ss);
    ikm[64..96].copy_from_slice(transcript_hash.as_bytes());

    let k_c2s = SecretKey256::from_bytes(blake3::derive_key(KDF_C2S_CONTEXT, &ikm));
    let k_s2c = SecretKey256::from_bytes(blake3::derive_key(KDF_S2C_CONTEXT, &ikm));
    let ack_key = SecretKey256::from_bytes(blake3::derive_key(KDF_ACK_CONTEXT, &ikm));
    ikm.zeroize();
    (k_c2s, k_s2c, ack_key)
}

fn frame_aad(direction: TrafficDirection, session_id: &str, seq: u64) -> String {
    format!("milife.pqt.v1:{}:{session_id}:{seq}", direction.label())
}

fn stream_chunk_aad(
    direction: TrafficDirection,
    session_id: &str,
    stream_id: &str,
    chunk_index: u64,
    is_final: bool,
) -> String {
    format!(
        "milife.pqt.v1.stream:{}:{session_id}:{stream_id}:{chunk_index}:{}",
        direction.label(),
        u8::from(is_final)
    )
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_pqt_handshake_round_trip_replay_window_and_stream_chunks() {
        let server_id = HybridIdentityKeypair::generate().expect("identity keygen");
        let fp = server_id.public_key().fingerprint_blake3();
        let eph = ServerEphemeralKey::generate("eph-1", 2_000_000_000).expect("eph keygen");
        let hello = eph.signed_hello(&server_id).expect("sign hello");

        // Wrong pinned fingerprint must fail immediately.
        assert!(matches!(
            client_initiate_handshake(&hello, Some("0000deadbeef"), 1_900_000_000),
            Err(CryptoError::UntrustedServerFingerprint { .. })
        ));

        // Tampered ML-DSA-65 signature must fail.
        let mut tampered_hello = hello.clone();
        let mut bad_sig = B64
            .decode(&tampered_hello.signature.mldsa65_sig_b64)
            .expect("decode");
        bad_sig[0] ^= 0xff;
        tampered_hello.signature.mldsa65_sig_b64 = B64.encode(bad_sig);
        assert!(matches!(
            client_initiate_handshake(&tampered_hello, Some(&fp), 1_900_000_000),
            Err(CryptoError::SignatureInvalid)
        ));

        // Valid handshake with pinned fingerprint.
        let (init, mut client_cipher) =
            client_initiate_handshake(&hello, Some(&fp), 1_900_000_000).expect("client init");
        let (ack, mut server_cipher) =
            server_complete_handshake(&eph, &server_id, &init, "sess-123".into(), 2_000_003_600)
                .expect("server complete");
        client_cipher.verify_and_bind_ack(&ack).expect("verify ack");

        // Client -> Server encrypted frame (concurrent out-of-order delivery works).
        let f1 = client_cipher
            .seal_frame(TrafficDirection::ClientToServer, b"request-1")
            .expect("seal 1");
        let f2 = client_cipher
            .seal_frame(TrafficDirection::ClientToServer, b"request-2")
            .expect("seal 2");

        // Deliver #2 before #1 -> both succeed.
        assert_eq!(
            server_cipher
                .open_frame(TrafficDirection::ClientToServer, &f2)
                .expect("open 2"),
            b"request-2"
        );
        assert_eq!(
            server_cipher
                .open_frame(TrafficDirection::ClientToServer, &f1)
                .expect("open 1"),
            b"request-1"
        );
        // Replaying #1 or #2 must fail with ReplayDetected.
        assert!(matches!(
            server_cipher.open_frame(TrafficDirection::ClientToServer, &f1),
            Err(CryptoError::ReplayDetected(1))
        ));

        // Cross-direction reflection must fail decryption.
        assert!(matches!(
            client_cipher.open_frame(TrafficDirection::ServerToClient, &f1),
            Err(CryptoError::DecryptionFailed)
        ));

        // Server -> Client encrypted response.
        let resp = server_cipher
            .seal_frame(TrafficDirection::ServerToClient, b"response-ok")
            .expect("seal resp");
        assert_eq!(
            client_cipher
                .open_frame(TrafficDirection::ServerToClient, &resp)
                .expect("open resp"),
            b"response-ok"
        );

        // Chunked AEAD stream round-trip + tamper rejection.
        let mut chunk0 = server_cipher
            .seal_stream_chunk(TrafficDirection::ServerToClient, "st-1", 0, false, b"part0")
            .expect("chunk 0");
        assert_eq!(
            client_cipher
                .open_stream_chunk(TrafficDirection::ServerToClient, &chunk0)
                .expect("open chunk 0"),
            b"part0"
        );
        // Flipping is_final must fail AEAD authentication.
        chunk0.is_final = true;
        assert!(matches!(
            client_cipher.open_stream_chunk(TrafficDirection::ServerToClient, &chunk0),
            Err(CryptoError::DecryptionFailed)
        ));
    }

    #[test]
    fn sealed_identity_keyfile_round_trip() {
        let kp = HybridIdentityKeypair::generate().expect("gen");
        let sealed = kp.export_sealed(b"passphrase-123").expect("seal");
        let restored =
            HybridIdentityKeypair::import_sealed(&sealed, b"passphrase-123").expect("unseal");
        assert_eq!(
            kp.public_key().fingerprint_blake3(),
            restored.public_key().fingerprint_blake3()
        );
        assert!(HybridIdentityKeypair::import_sealed(&sealed, b"wrong").is_err());
    }
}
