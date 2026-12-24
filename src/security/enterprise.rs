//! Pure-Rust Enterprise Security Suite for TrajectDB v0.7+:
//!
//! - **A. OIDC / JWT SSO Verifier (`OidcConfig`, `JwkKey`, `OidcVerifier`, `VerifiedJwtClaims`)**:
//!   Strict RFC 7519 / RFC 7515 validation supporting **HS256** (constant-time HMAC-SHA256) and
//!   **RS256** (real pure-Rust RSA PKCS#1 v1.5 SHA-256 via arbitrary-precision Montgomery modular
//!   exponentiation `sig^e mod n`), compatible with Okta, Auth0, Entra ID, Google Identity, and Keycloak.
//! - **B. Cloud KMS Envelope Encryption (`KmsProvider`, `LocalKmsProvider`, `VaultTransitKmsProvider`,
//!   `AwsKmsProvider`, `GcpKmsProvider`, `KmsEnvelopeManager`)**:
//!   Zero-new-crate envelope DEK generation, caching with TTL, and zero-downtime live key rotation.
//! - **C. Hash-Chained SIEM Audit Log (`AuditLogger`, `AuditEvent`, `AuditVerifyReport`)**:
//!   Mutex-serialized durable JSONL ledger chained with HMAC-SHA256 entry MACs and a MAC'd
//!   (count, head) checkpoint + CEF (Splunk/ArcSight/Datadog) export. Legacy v1 ledgers used
//!   unkeyed BLAKE3-256 hashes; `audit-upgrade` checks them with that formula.
//! - **D. Tenant-Scoped Blob & Media ACL Registry (`MediaAclStore`)**:
//!   Atomic persistent `media_hash -> HashSet<tenant_scope>` preserving 100% cross-tenant FastCDC/image
//!   deduplication savings with strict fail-closed cross-tenant isolation.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hkdf::Hkdf;
use sha2::Sha256;

use crate::codec::base64::{base64_decode, base64_encode, hex_decode, hex_encode};
use crate::codec::json::{self, JsonValue};
use crate::crypto::aead::{
    decrypt_aead, derive_key_with_salt, encrypt_aead_with_kid, encrypt_aead_with_suite,
    envelope_key_id, generate_random_key, hkdf_sha512_derive_256, zeroize_bytes, CipherSuite,
    KeyRing,
};
use crate::crypto::blake3::{
    hmac_sha256, pbkdf2_hmac_sha256, sha256, Blake3Hasher, PASSWORD_KDF_ID_PBKDF2_SHA256,
    PASSWORD_KDF_MIN_SALT_LEN, PBKDF2_SHA256_MIN_ITERATIONS,
};
use crate::crypto::tls::{MaybeTlsStream, TlsClientConfig};
use crate::error::{DbError, Result};
use crate::model::ids::{now_unix_nanos, SpanId};
use crate::security::ct_str_eq;

/// 64-hex all-zero genesis hash anchoring the SIEM audit hash chain.
pub const AUDIT_GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// RFC 8017 §9.2 DER DigestInfo prefix for SHA-256 (`SEQUENCE { AlgorithmIdentifier(sha256, NULL), OCTET STRING(32) }`).
const SHA256_DIGEST_INFO_PREFIX: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];

/// Constant-time byte-slice equality check (prevents timing side-channels on MACs, hashes, and RSA padding).
#[inline]
pub fn ct_bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

const B64URL_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// RFC 4648 §5 Base64URL encoding without `=` padding (required by RFC 7515 / RFC 7519 JWTs).
pub fn base64url_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(B64URL_TABLE[((n >> 18) & 63) as usize] as char);
        out.push(B64URL_TABLE[((n >> 12) & 63) as usize] as char);
        out.push(B64URL_TABLE[((n >> 6) & 63) as usize] as char);
        out.push(B64URL_TABLE[(n & 63) as usize] as char);
        i += 3;
    }
    match input.len() - i {
        1 => {
            let n = (input[i] as u32) << 16;
            out.push(B64URL_TABLE[((n >> 18) & 63) as usize] as char);
            out.push(B64URL_TABLE[((n >> 12) & 63) as usize] as char);
        }
        2 => {
            let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
            out.push(B64URL_TABLE[((n >> 18) & 63) as usize] as char);
            out.push(B64URL_TABLE[((n >> 12) & 63) as usize] as char);
            out.push(B64URL_TABLE[((n >> 6) & 63) as usize] as char);
        }
        _ => {}
    }
    out
}

/// Strict RFC 4648 §5 Base64URL decoding without padding (rejects `+`, `/`, `=`, whitespace,
/// invalid lengths, and non-zero canonical trailing bits to prevent JWT malleability!).
pub fn base64url_decode(s: &str) -> Result<Vec<u8>> {
    base64url_decode_inner(s, false)
}

/// Base64URL decoder for JWK fields (tolerates optional trailing `=` padding while still rejecting non-URL alphabet).
pub fn base64url_decode_jwk(s: &str) -> Result<Vec<u8>> {
    base64url_decode_inner(s, true)
}

fn base64url_decode_inner(s: &str, allow_padding: bool) -> Result<Vec<u8>> {
    let input = if allow_padding {
        s.trim_end_matches('=')
    } else {
        s
    };
    let bytes = input.as_bytes();
    if bytes.len() % 4 == 1 {
        return Err(DbError::Codec("invalid base64url length".into()));
    }
    let mut vals = Vec::with_capacity(bytes.len());
    for &b in bytes {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => {
                return Err(DbError::Codec(format!(
                    "invalid base64url byte: 0x{b:02x}"
                )));
            }
        };
        vals.push(v);
    }
    let mut out = Vec::with_capacity((vals.len() * 3) / 4);
    let mut i = 0;
    while i + 4 <= vals.len() {
        let n = ((vals[i] as u32) << 18)
            | ((vals[i + 1] as u32) << 12)
            | ((vals[i + 2] as u32) << 6)
            | (vals[i + 3] as u32);
        out.push((n >> 16) as u8);
        out.push((n >> 8) as u8);
        out.push(n as u8);
        i += 4;
    }
    match vals.len() - i {
        0 => {}
        2 => {
            if (vals[i + 1] & 0x0F) != 0 {
                return Err(DbError::Codec(
                    "non-canonical trailing bits in base64url".into(),
                ));
            }
            let n = ((vals[i] as u32) << 18) | ((vals[i + 1] as u32) << 12);
            out.push((n >> 16) as u8);
        }
        3 => {
            if (vals[i + 2] & 0x03) != 0 {
                return Err(DbError::Codec(
                    "non-canonical trailing bits in base64url".into(),
                ));
            }
            let n = ((vals[i] as u32) << 18)
                | ((vals[i + 1] as u32) << 12)
                | ((vals[i + 2] as u32) << 6);
            out.push((n >> 16) as u8);
            out.push((n >> 8) as u8);
        }
        _ => return Err(DbError::Codec("invalid base64url length".into())),
    }
    Ok(out)
}

// ============================================================================
// Pure-Rust BigUint + Montgomery Modular Exponentiation for RS256 (RFC 8017)
// ============================================================================

/// Minimal, zero-dependency unsigned big integer (little-endian 32-bit limbs) engineered for
/// RSA PKCS#1 v1.5 modular exponentiation (`sig^e mod n` and `em^d mod n`) using Montgomery CIOS.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BigUint {
    /// Little-endian 32-bit limbs with no leading zero limbs (`0` is empty `Vec`).
    limbs: Vec<u32>,
}

impl BigUint {
    fn from_be_bytes(bytes: &[u8]) -> Self {
        let trimmed = match bytes.iter().position(|&b| b != 0) {
            Some(idx) => &bytes[idx..],
            None => return Self { limbs: Vec::new() },
        };
        let limb_count = trimmed.len().div_ceil(4);
        let mut limbs = Vec::with_capacity(limb_count);
        let mut end = trimmed.len();
        while end > 0 {
            let start = end.saturating_sub(4);
            let mut w = 0u32;
            for &b in &trimmed[start..end] {
                w = (w << 8) | (b as u32);
            }
            limbs.push(w);
            end = start;
        }
        Self::from_limbs(limbs)
    }

    fn from_limbs(mut limbs: Vec<u32>) -> Self {
        while limbs.last() == Some(&0) {
            limbs.pop();
        }
        Self { limbs }
    }

    fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    fn is_odd(&self) -> bool {
        self.limbs.first().is_some_and(|&w| (w & 1) == 1)
    }

    fn bit_len(&self) -> usize {
        let Some(&top) = self.limbs.last() else {
            return 0;
        };
        (self.limbs.len() - 1) * 32 + (32 - top.leading_zeros() as usize)
    }

    #[inline]
    fn get_bit(&self, idx: usize) -> bool {
        let limb_idx = idx / 32;
        if limb_idx >= self.limbs.len() {
            return false;
        }
        ((self.limbs[limb_idx] >> (idx % 32)) & 1) == 1
    }

    fn to_be_bytes_padded(&self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        for (i, &w) in self.limbs.iter().enumerate() {
            let be = w.to_be_bytes();
            for (j, &byte) in be.iter().enumerate() {
                let byte_idx_from_lsb = i * 4 + (3 - j);
                if byte_idx_from_lsb < len {
                    out[len - 1 - byte_idx_from_lsb] = byte;
                }
            }
        }
        out
    }

    fn cmp_val(&self, other: &Self) -> Ordering {
        if self.limbs.len() != other.limbs.len() {
            return self.limbs.len().cmp(&other.limbs.len());
        }
        for i in (0..self.limbs.len()).rev() {
            let c = self.limbs[i].cmp(&other.limbs[i]);
            if c != Ordering::Equal {
                return c;
            }
        }
        Ordering::Equal
    }

    /// Compute `self^exp mod modulus` using Montgomery CIOS multiplication.
    /// Preconditions: `modulus` is odd and `>= 3`, and `self < modulus`.
    fn modpow_odd(&self, exp: &Self, modulus: &Self) -> Result<Self> {
        if !modulus.is_odd() || modulus.bit_len() < 2 {
            return Err(DbError::InvalidArgument(
                "RSA modulus must be an odd integer >= 3".into(),
            ));
        }
        if self.cmp_val(modulus) != Ordering::Less {
            return Err(DbError::InvalidArgument(
                "RSA base integer must be strictly less than modulus".into(),
            ));
        }
        if exp.is_zero() {
            return Ok(Self { limbs: vec![1] });
        }
        let n = &modulus.limbs;
        let k = n.len();
        let n0_prime = mont_n0_prime(n[0]);
        let (r_mod_n, r2_mod_n) = mont_r_and_r2(n);

        let mut base_padded = vec![0u32; k];
        base_padded[..self.limbs.len()].copy_from_slice(&self.limbs);

        let base_m = mont_mul(&base_padded, &r2_mod_n, n, n0_prime);
        let mut acc_m = r_mod_n;

        let bits = exp.bit_len();
        for bit_idx in (0..bits).rev() {
            acc_m = mont_mul(&acc_m, &acc_m, n, n0_prime);
            if exp.get_bit(bit_idx) {
                acc_m = mont_mul(&acc_m, &base_m, n, n0_prime);
            }
        }

        let mut one = vec![0u32; k];
        one[0] = 1;
        let res = mont_mul(&acc_m, &one, n, n0_prime);
        Ok(Self::from_limbs(res))
    }
}

#[inline]
fn cmp_limbs_fixed(a: &[u32], b: &[u32]) -> Ordering {
    debug_assert_eq!(a.len(), b.len());
    for i in (0..a.len()).rev() {
        let c = a[i].cmp(&b[i]);
        if c != Ordering::Equal {
            return c;
        }
    }
    Ordering::Equal
}

#[inline]
fn sub_limbs_in_place(a: &mut [u32], b: &[u32]) {
    debug_assert_eq!(a.len(), b.len());
    let mut borrow = 0u64;
    for i in 0..a.len() {
        let av = a[i] as u64;
        let bv = (b[i] as u64) + borrow;
        if av >= bv {
            a[i] = (av - bv) as u32;
            borrow = 0;
        } else {
            a[i] = ((1u64 << 32) + av - bv) as u32;
            borrow = 1;
        }
    }
}

/// Compute `n0' = -n0^{-1} mod 2^32` for odd `n0` using 5 Newton-Raphson iterations.
#[inline]
fn mont_n0_prime(n0: u32) -> u32 {
    let mut inv = 1u32;
    for _ in 0..5 {
        inv = inv.wrapping_mul(2u32.wrapping_sub(n0.wrapping_mul(inv)));
    }
    inv.wrapping_neg()
}

/// Compute `(R mod n, R^2 mod n)` where `R = 2^(32 * k)` and `k = n.len()`.
fn mont_r_and_r2(n: &[u32]) -> (Vec<u32>, Vec<u32>) {
    let k = n.len();
    let mut r = vec![0u32; k];
    r[0] = 1;
    let half_steps = 32 * k;
    let mut r_mod_n = Vec::new();
    for step in 0..(half_steps * 2) {
        let mut carry = 0u32;
        for limb in &mut r {
            let next_carry = *limb >> 31;
            *limb = (*limb << 1) | carry;
            carry = next_carry;
        }
        if carry != 0 || cmp_limbs_fixed(&r, n) != Ordering::Less {
            sub_limbs_in_place(&mut r, n);
        }
        if step + 1 == half_steps {
            r_mod_n = r.clone();
        }
    }
    (r_mod_n, r)
}

/// Montgomery Coarsely Integrated Operand Scanning (CIOS) multiplication:
/// returns `a * b * R^{-1} mod n` with `0 <= result < n`.
fn mont_mul(a: &[u32], b: &[u32], n: &[u32], n0_prime: u32) -> Vec<u32> {
    let k = n.len();
    let mut t = vec![0u32; k + 2];
    for &b_limb in &b[..k] {
        let bi = b_limb as u64;
        let mut c = 0u64;
        for j in 0..k {
            let prod = (t[j] as u64) + (a[j] as u64) * bi + c;
            t[j] = prod as u32;
            c = prod >> 32;
        }
        let sum = (t[k] as u64) + c;
        t[k] = sum as u32;
        t[k + 1] = (sum >> 32) as u32;

        let m = t[0].wrapping_mul(n0_prime) as u64;
        let mut c = ((t[0] as u64) + m * (n[0] as u64)) >> 32;
        for j in 1..k {
            let prod = (t[j] as u64) + m * (n[j] as u64) + c;
            t[j - 1] = prod as u32;
            c = prod >> 32;
        }
        let sum = (t[k] as u64) + c;
        t[k - 1] = sum as u32;
        t[k] = t[k + 1].wrapping_add((sum >> 32) as u32);
        t[k + 1] = 0;
    }
    let mut out = t[..k].to_vec();
    if t[k] != 0 || cmp_limbs_fixed(&out, n) != Ordering::Less {
        sub_limbs_in_place(&mut out, n);
    }
    out
}

/// Build the exact `k`-byte RFC 8017 §9.2 EMSA-PKCS1-v1_5 encoded message for SHA-256.
fn build_emsa_pkcs1v15_sha256(message: &[u8], modulus_len: usize) -> Result<Vec<u8>> {
    let t_len = SHA256_DIGEST_INFO_PREFIX.len() + 32; // 51 bytes
    if modulus_len < t_len + 11 {
        return Err(DbError::InvalidArgument(
            "RSA modulus too short for PKCS#1 v1.5 SHA-256".into(),
        ));
    }
    let ps_len = modulus_len - t_len - 3;
    let digest = sha256(message);
    let mut em = Vec::with_capacity(modulus_len);
    em.push(0x00);
    em.push(0x01);
    em.resize(2 + ps_len, 0xFF);
    em.push(0x00);
    em.extend_from_slice(&SHA256_DIGEST_INFO_PREFIX);
    em.extend_from_slice(&digest);
    Ok(em)
}

/// Minimum allowed RSA modulus length in bits per RFC 7518 §3.3 (2048 bits).
const MIN_RSA_MODULUS_BITS: usize = 2048;
/// Maximum allowed RSA modulus length in bits (8192 bits, DoS guardrail).
const MAX_RSA_MODULUS_BITS: usize = 8192;

fn rsa_modulus_bit_len(n_trimmed: &[u8]) -> usize {
    if n_trimmed.is_empty() {
        return 0;
    }
    (n_trimmed.len() - 1) * 8 + (8 - n_trimmed[0].leading_zeros() as usize)
}

fn validate_rsa_modulus_bits<'a>(n_bytes: &'a [u8], context: &str) -> Result<(&'a [u8], usize)> {
    let n_trimmed = match n_bytes.iter().position(|&b| b != 0) {
        Some(idx) => &n_bytes[idx..],
        None => {
            return Err(DbError::InvalidArgument(format!(
                "{context}: empty RSA modulus"
            )));
        }
    };
    let bits = rsa_modulus_bit_len(n_trimmed);
    if !(MIN_RSA_MODULUS_BITS..=MAX_RSA_MODULUS_BITS).contains(&bits) {
        return Err(DbError::InvalidArgument(format!(
            "{context}: unsupported RSA modulus length: {bits} bits (must be {MIN_RSA_MODULUS_BITS}..={MAX_RSA_MODULUS_BITS} per RFC 7518)"
        )));
    }
    Ok((n_trimmed, bits))
}
/// Maximum Cloud KMS HTTP response size (1 MiB, prevents unbounded OOM from hostile/corrupt endpoints).
const MAX_KMS_HTTP_RESPONSE_BYTES: usize = 1024 * 1024;

/// Pure-Rust RFC 8017 RSASSA-PKCS1-v1_5-SHA256 signature verification.
/// - Enforces RFC 7518 §3.3 RSA modulus size in `[2048, 8192]` bits and odd `n`, `e >= 3`, `e < n`.
/// - Enforces exact signature length `sig.len() == k` and `0 <= sig < n`.
/// - Constructs the full exact expected PKCS#1 v1.5 padded DigestInfo and compares all `k` bytes
///   in constant time (immune to Bleichenbacher `e=3` / trailing-garbage signature forgeries!).
pub fn rsa_verify_pkcs1v15_sha256(
    n_bytes: &[u8],
    e_bytes: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool> {
    let (n_trimmed, _bits) = validate_rsa_modulus_bits(n_bytes, "RSA verify")?;
    let k = n_trimmed.len();
    if signature.len() != k {
        return Ok(false);
    }
    let n = BigUint::from_be_bytes(n_trimmed);
    let e = BigUint::from_be_bytes(e_bytes);
    if !n.is_odd() || !e.is_odd() || e.bit_len() < 2 || e.cmp_val(&n) != Ordering::Less {
        return Ok(false);
    }
    let sig = BigUint::from_be_bytes(signature);
    if sig.cmp_val(&n) != Ordering::Less {
        return Ok(false);
    }
    let m = sig.modpow_odd(&e, &n)?;
    let em = m.to_be_bytes_padded(k);
    let expected = build_emsa_pkcs1v15_sha256(message, k)?;
    Ok(ct_bytes_eq(&em, &expected))
}

#[inline(never)]
fn zeroize_u32(buf: &mut [u32]) {
    for w in buf.iter_mut() {
        // SAFETY: `w` is a valid, aligned, exclusively borrowed mutable reference to `u32`.
        unsafe { std::ptr::write_volatile(w, 0u32) };
    }
    std::sync::atomic::compiler_fence(AtomicOrdering::SeqCst);
}

/// Pure-Rust RFC 8017 RSASSA-PKCS1-v1_5-SHA256 signing helper (useful for self-issued tokens & tests).
pub fn rsa_sign_pkcs1v15_sha256(
    n_bytes: &[u8],
    d_bytes: &[u8],
    message: &[u8],
) -> Result<Vec<u8>> {
    let (n_trimmed, _bits) = validate_rsa_modulus_bits(n_bytes, "RSA sign")?;
    let k = n_trimmed.len();
    let n = BigUint::from_be_bytes(n_trimmed);
    let mut d = BigUint::from_be_bytes(d_bytes);
    let res = (|| -> Result<Vec<u8>> {
        let em = build_emsa_pkcs1v15_sha256(message, k)?;
        let m = BigUint::from_be_bytes(&em);
        let sig = m.modpow_odd(&d, &n)?;
        Ok(sig.to_be_bytes_padded(k))
    })();
    zeroize_u32(&mut d.limbs);
    res
}

// ============================================================================
// A. Pure-Rust OIDC / JWT SSO Verifier (RS256 & HS256)
// ============================================================================

/// Standard RFC 7517 JSON Web Key (`RSA` for `RS256`, `oct` for `HS256`).
#[derive(Debug, Clone)]
pub struct JwkKey {
    pub kid: Option<String>,
    pub kty: String,
    pub alg: Option<String>,
    pub key_use: Option<String>,
    /// RSA public modulus `n` (Base64URL).
    pub n: Option<String>,
    /// RSA public exponent `e` (Base64URL).
    pub e: Option<String>,
    /// Symmetric `oct` key material `k` (Base64URL).
    pub k: Option<String>,
}

impl JwkKey {
    pub fn rsa(kid: Option<String>, n_b64url: impl Into<String>, e_b64url: impl Into<String>) -> Self {
        Self {
            kid,
            kty: "RSA".into(),
            alg: Some("RS256".into()),
            key_use: Some("sig".into()),
            n: Some(n_b64url.into()),
            e: Some(e_b64url.into()),
            k: None,
        }
    }

    pub fn hs256(kid: Option<String>, secret: &[u8]) -> Self {
        Self {
            kid,
            kty: "oct".into(),
            alg: Some("HS256".into()),
            key_use: Some("sig".into()),
            n: None,
            e: None,
            k: Some(base64url_encode(secret)),
        }
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let kty = v
            .get("kty")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::InvalidArgument("JWK missing 'kty'".into()))?
            .to_string();
        let key = Self {
            kid: v.get("kid").and_then(|x| x.as_str()).map(|s| s.to_string()),
            kty,
            alg: v.get("alg").and_then(|x| x.as_str()).map(|s| s.to_string()),
            key_use: v.get("use").and_then(|x| x.as_str()).map(|s| s.to_string()),
            n: v.get("n").and_then(|x| x.as_str()).map(|s| s.to_string()),
            e: v.get("e").and_then(|x| x.as_str()).map(|s| s.to_string()),
            k: v.get("k").and_then(|x| x.as_str()).map(|s| s.to_string()),
        };
        key.validate()?;
        Ok(key)
    }

    pub fn parse_jwks_json(s: &str) -> Result<Vec<Self>> {
        let val = json::parse(s)?;
        if let Some(arr) = val.get("keys").and_then(|x| x.as_array()) {
            let mut keys = Vec::with_capacity(arr.len());
            for item in arr {
                let kty = item
                    .get("kty")
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| DbError::InvalidArgument("JWK missing 'kty'".into()))?;
                if !matches!(kty, "RSA" | "oct") {
                    if item
                        .get("alg")
                        .and_then(|x| x.as_str())
                        .is_some_and(|a| a.eq_ignore_ascii_case("none"))
                    {
                        return Err(DbError::InvalidArgument(
                            "JWK with alg 'none' is strictly forbidden".into(),
                        ));
                    }
                    // Skip unsupported non-RSA/non-oct IdP key types (e.g. EC, OKP) when valid
                    // RSA/oct keys exist in the same JWKS document.
                    continue;
                }
                keys.push(Self::from_json(item)?);
            }
            if keys.is_empty() {
                return Err(DbError::InvalidArgument(
                    "JWKS document contained no supported RSA/oct keys".into(),
                ));
            }
            Ok(keys)
        } else if val.get("kty").is_some() {
            Ok(vec![Self::from_json(&val)?])
        } else {
            Err(DbError::InvalidArgument(
                "JWKS JSON must contain 'keys' array or a single JWK object".into(),
            ))
        }
    }

    pub fn validate(&self) -> Result<()> {
        if let Some(ref alg) = self.alg
            && alg.eq_ignore_ascii_case("none")
        {
            return Err(DbError::InvalidArgument(
                "JWK with alg 'none' is strictly forbidden".into(),
            ));
        }
        match self.kty.as_str() {
            "RSA" => {
                let n_str = self
                    .n
                    .as_deref()
                    .ok_or_else(|| DbError::InvalidArgument("RSA JWK missing 'n'".into()))?;
                let e_str = self
                    .e
                    .as_deref()
                    .ok_or_else(|| DbError::InvalidArgument("RSA JWK missing 'e'".into()))?;
                let n_bytes = base64url_decode_jwk(n_str)?;
                let e_bytes = base64url_decode_jwk(e_str)?;
                let _ = validate_rsa_modulus_bits(&n_bytes, "RSA JWK")?;
                if e_bytes.is_empty() {
                    return Err(DbError::InvalidArgument("RSA JWK exponent 'e' is empty".into()));
                }
                Ok(())
            }
            "oct" => {
                let k_str = self
                    .k
                    .as_deref()
                    .ok_or_else(|| DbError::InvalidArgument("oct JWK missing 'k'".into()))?;
                let k_bytes = base64url_decode_jwk(k_str)?;
                if k_bytes.is_empty() {
                    return Err(DbError::InvalidArgument("oct JWK key 'k' is empty".into()));
                }
                Ok(())
            }
            other => Err(DbError::InvalidArgument(format!(
                "unsupported JWK kty '{other}' (expected 'RSA' or 'oct')"
            ))),
        }
    }

    /// Public redacted JSON view (NEVER exposes symmetric `oct` key material `k`!).
    pub fn to_public_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("kty".into(), JsonValue::String(self.kty.clone()));
        if let Some(ref kid) = self.kid {
            m.insert("kid".into(), JsonValue::String(kid.clone()));
        }
        if let Some(ref alg) = self.alg {
            m.insert("alg".into(), JsonValue::String(alg.clone()));
        }
        if let Some(ref u) = self.key_use {
            m.insert("use".into(), JsonValue::String(u.clone()));
        }
        if self.kty == "RSA" {
            if let Some(ref n) = self.n {
                m.insert("n".into(), JsonValue::String(n.clone()));
            }
            if let Some(ref e) = self.e {
                m.insert("e".into(), JsonValue::String(e.clone()));
            }
        }
        JsonValue::Object(m)
    }
}

/// Enterprise OIDC / JWT SSO configuration (Okta, Auth0, Entra ID, Google Identity, Keycloak).
#[derive(Debug, Clone)]
pub struct OidcConfig {
    pub issuer: String,
    pub audience: String,
    pub allowed_algs: Vec<String>,
    pub clock_skew_secs: u64,
    pub jwks: Vec<JwkKey>,
    /// Optional raw HS256 shared secret (alternative/supplement to `"oct"` JWKs).
    pub hs256_secret: Option<String>,
    /// Primary JWT claim holding user role(s) (default `"role"`).
    pub role_claim: String,
    /// Primary JWT claim holding tenant/project scope (default `"tenant_id"`).
    pub tenant_claim: String,
    /// Column name bound by auto-provisioned tenant RLS policies (default `"user_id"`).
    pub tenant_rls_column: String,
    /// Fallback RBAC role when token carries a tenant claim but no explicit role claim.
    pub default_role: String,
    /// Explicit case-insensitive allowlist of OIDC role values mapped to TrajectDB admin/superuser
    /// (default empty: NO OIDC token can escalate to admin unless explicitly allowlisted!).
    pub admin_roles: Vec<String>,
    /// Explicit case-insensitive allowlist of OIDC role values granted write privileges when scoped
    /// to a tenant claim (default empty: tenant-scoped unlisted OIDC roles default strictly read-only,
    /// and non-admin tokens without a tenant claim are rejected fail-closed with 403/516/28P01).
    pub write_roles: Vec<String>,
    /// Optional JWKS URI metadata for operator inspection.
    pub jwks_uri: Option<String>,
}

impl OidcConfig {
    pub fn new(issuer: impl Into<String>, audience: impl Into<String>) -> Self {
        Self {
            issuer: issuer.into(),
            audience: audience.into(),
            allowed_algs: vec!["RS256".into(), "HS256".into()],
            clock_skew_secs: 60,
            jwks: Vec::new(),
            hs256_secret: None,
            role_claim: "role".into(),
            tenant_claim: "tenant_id".into(),
            tenant_rls_column: "user_id".into(),
            default_role: "oidc_reader".into(),
            admin_roles: Vec::new(),
            write_roles: Vec::new(),
            jwks_uri: None,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.issuer.trim().is_empty() {
            return Err(DbError::InvalidArgument("OIDC config requires non-empty 'issuer'".into()));
        }
        if self.audience.trim().is_empty() {
            return Err(DbError::InvalidArgument(
                "OIDC config requires non-empty 'audience'".into(),
            ));
        }
        if self.allowed_algs.is_empty() {
            return Err(DbError::InvalidArgument(
                "OIDC config requires at least one allowed algorithm ('RS256' or 'HS256')".into(),
            ));
        }
        for alg in &self.allowed_algs {
            if alg.eq_ignore_ascii_case("none") {
                return Err(DbError::InvalidArgument(
                    "JWT algorithm 'none' is strictly forbidden".into(),
                ));
            }
            if !matches!(alg.as_str(), "RS256" | "HS256") {
                return Err(DbError::InvalidArgument(format!(
                    "unsupported OIDC JWT algorithm '{alg}' (supported: RS256, HS256)"
                )));
            }
        }
        let has_jwks_uri = self
            .jwks_uri
            .as_deref()
            .is_some_and(|u| !u.trim().is_empty());
        if self.jwks.is_empty()
            && self.hs256_secret.as_deref().is_none_or(|s| s.is_empty())
            && !has_jwks_uri
        {
            return Err(DbError::InvalidArgument(
                "OIDC config requires at least one JWK in 'jwks', an 'hs256_secret', or a 'jwks_uri'"
                    .into(),
            ));
        }
        if let Some(ref uri) = self.jwks_uri
            && !uri.trim().is_empty()
        {
            let _ = parse_oidc_jwks_uri(uri)?;
        }
        for k in &self.jwks {
            k.validate()?;
        }
        Ok(())
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let issuer = v
            .get("issuer")
            .or_else(|| v.get("iss"))
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::InvalidArgument("OIDC config missing 'issuer'".into()))?
            .to_string();
        let audience = v
            .get("audience")
            .or_else(|| v.get("aud"))
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::InvalidArgument("OIDC config missing 'audience'".into()))?
            .to_string();
        let mut cfg = Self::new(issuer, audience);
        if let Some(arr) = v.get("allowed_algs").and_then(|x| x.as_array()) {
            cfg.allowed_algs = arr
                .iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect();
        }
        if let Some(skew) = v.get("clock_skew_secs").and_then(|x| x.as_u64()) {
            cfg.clock_skew_secs = skew;
        }
        if let Some(jwks_val) = v.get("jwks") {
            if let Some(arr) = jwks_val.as_array() {
                for item in arr {
                    cfg.jwks.push(JwkKey::from_json(item)?);
                }
            } else if let Some(arr) = jwks_val.get("keys").and_then(|x| x.as_array()) {
                for item in arr {
                    cfg.jwks.push(JwkKey::from_json(item)?);
                }
            }
        } else if let Some(keys_arr) = v.get("keys").and_then(|x| x.as_array()) {
            for item in keys_arr {
                cfg.jwks.push(JwkKey::from_json(item)?);
            }
        }
        if let Some(sec) = v
            .get("hs256_secret")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
        {
            cfg.hs256_secret = Some(sec.to_string());
        }
        if let Some(rc) = v.get("role_claim").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) {
            cfg.role_claim = rc.to_string();
        }
        if let Some(tc) = v
            .get("tenant_claim")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
        {
            cfg.tenant_claim = tc.to_string();
        }
        if let Some(col) = v
            .get("tenant_rls_column")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
        {
            cfg.tenant_rls_column = col.to_string();
        }
        if let Some(dr) = v
            .get("default_role")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
        {
            cfg.default_role = dr.to_string();
        }
        if let Some(arr) = v.get("admin_roles").and_then(|x| x.as_array()) {
            cfg.admin_roles = arr
                .iter()
                .filter_map(|x| x.as_str().map(str::trim).filter(|s| !s.is_empty()))
                .map(|s| s.to_ascii_lowercase())
                .collect();
        }
        if let Some(arr) = v.get("write_roles").and_then(|x| x.as_array()) {
            cfg.write_roles = arr
                .iter()
                .filter_map(|x| x.as_str().map(str::trim).filter(|s| !s.is_empty()))
                .map(|s| s.to_ascii_lowercase())
                .collect();
        }
        if let Some(uri) = v.get("jwks_uri").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) {
            cfg.jwks_uri = Some(uri.to_string());
        }
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn to_public_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("issuer".into(), JsonValue::String(self.issuer.clone()));
        m.insert("audience".into(), JsonValue::String(self.audience.clone()));
        m.insert(
            "allowed_algs".into(),
            JsonValue::Array(
                self.allowed_algs
                    .iter()
                    .map(|a| JsonValue::String(a.clone()))
                    .collect(),
            ),
        );
        m.insert(
            "clock_skew_secs".into(),
            JsonValue::Int(self.clock_skew_secs as i64),
        );
        m.insert("jwks_count".into(), JsonValue::Int(self.jwks.len() as i64));
        m.insert(
            "jwks".into(),
            JsonValue::Array(self.jwks.iter().map(|k| k.to_public_json()).collect()),
        );
        m.insert(
            "has_hs256_secret".into(),
            JsonValue::Bool(self.hs256_secret.is_some()),
        );
        m.insert("role_claim".into(), JsonValue::String(self.role_claim.clone()));
        m.insert(
            "tenant_claim".into(),
            JsonValue::String(self.tenant_claim.clone()),
        );
        m.insert(
            "tenant_rls_column".into(),
            JsonValue::String(self.tenant_rls_column.clone()),
        );
        m.insert(
            "default_role".into(),
            JsonValue::String(self.default_role.clone()),
        );
        m.insert(
            "admin_roles".into(),
            JsonValue::Array(
                self.admin_roles
                    .iter()
                    .map(|r| JsonValue::String(r.clone()))
                    .collect(),
            ),
        );
        m.insert(
            "write_roles".into(),
            JsonValue::Array(
                self.write_roles
                    .iter()
                    .map(|r| JsonValue::String(r.clone()))
                    .collect(),
            ),
        );
        if let Some(ref uri) = self.jwks_uri {
            m.insert("jwks_uri".into(), JsonValue::String(uri.clone()));
        }
        JsonValue::Object(m)
    }
}

/// Cryptographically verified JWT claims mapped onto TrajectDB RBAC & tenant RLS scope.
#[derive(Debug, Clone)]
pub struct VerifiedJwtClaims {
    pub alg: String,
    pub kid: Option<String>,
    pub sub: String,
    pub iss: String,
    pub aud: Vec<String>,
    pub exp: u64,
    pub nbf: Option<u64>,
    pub iat: Option<u64>,
    pub role: String,
    pub roles: Vec<String>,
    /// `None` only when the configured tenant claim was absent from the JWT.
    pub tenant_id: Option<String>,
    pub tenant_rls_column: String,
    pub is_admin: bool,
    pub can_write: bool,
    pub raw_claims: BTreeMap<String, JsonValue>,
}

/// Distinguish failed authentication from a verified identity with an invalid scope.
#[derive(Debug)]
pub(crate) enum JwtVerificationError {
    InvalidToken(DbError),
    InvalidTenant(String),
}

impl From<DbError> for JwtVerificationError {
    fn from(err: DbError) -> Self {
        Self::InvalidToken(err)
    }
}

impl From<JwtVerificationError> for DbError {
    fn from(err: JwtVerificationError) -> Self {
        match err {
            JwtVerificationError::InvalidToken(e) => e,
            JwtVerificationError::InvalidTenant(msg) => Self::PermissionDenied(msg),
        }
    }
}

type JwtVerificationResult = std::result::Result<VerifiedJwtClaims, JwtVerificationError>;

/// Default TTL (seconds) before cached remote OIDC JWKS keys are proactively refreshed.
pub const DEFAULT_JWKS_REFRESH_TTL_SECS: u64 = 300;
/// Minimum cooldown (seconds) between forced JWKS refreshes triggered by unknown JWT `kid`s
/// (prevents outbound network flood / DoS via randomized `kid` headers).
pub const MIN_JWKS_FORCE_REFRESH_COOLDOWN_SECS: u64 = 10;
/// Maximum HTTP response body size accepted from a remote OIDC JWKS endpoint (512 KiB).
const MAX_JWKS_HTTP_RESPONSE_BYTES: usize = 512 * 1024;

#[derive(Debug, Default)]
struct JwksRefreshState {
    in_flight: bool,
    last_success_at: Option<Instant>,
    last_ttl_attempt_at: Option<Instant>,
    last_forced_refresh_at: Option<Instant>,
    refresh_success_count: u64,
    refresh_error_count: u64,
    last_error: Option<String>,
}

/// RAII guard clearing `JwksRefreshState::in_flight` even on early return or panic.
struct JwksInFlightGuard<'a> {
    state: &'a Mutex<JwksRefreshState>,
}

impl Drop for JwksInFlightGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut st) = self.state.lock() {
            st.in_flight = false;
        }
    }
}

/// Thread-safe, hot-reloadable pure-Rust OIDC / JWT SSO Verifier with live TTL-backed
/// JWKS auto-refresh, rate-limited unknown-`kid` rotation handling, and strict SSRF defense.
pub struct OidcVerifier {
    config: RwLock<Option<OidcConfig>>,
    config_generation: AtomicU64,
    refresh_state: Mutex<JwksRefreshState>,
    last_refresh_unix_secs: AtomicU64,
    jwks_refresh_ttl_secs: AtomicU64,
    jwks_force_cooldown_secs: AtomicU64,
    jwks_http_timeout_secs: AtomicU64,
    /// Explicit opt-in for loopback/local test JWKS URIs (production default `false`: HTTPS-only
    /// + SSRF-blocks loopback, RFC1918 private, link-local/IMDS, CGNAT, and ULA addresses).
    allow_loopback_jwks: AtomicBool,
    jwks_tls_config: RwLock<Option<TlsClientConfig>>,
}

impl Default for OidcVerifier {
    fn default() -> Self {
        Self::new(None)
    }
}

impl OidcVerifier {
    pub fn new(config: Option<OidcConfig>) -> Self {
        Self {
            config: RwLock::new(config),
            config_generation: AtomicU64::new(0),
            refresh_state: Mutex::new(JwksRefreshState::default()),
            last_refresh_unix_secs: AtomicU64::new(0),
            jwks_refresh_ttl_secs: AtomicU64::new(DEFAULT_JWKS_REFRESH_TTL_SECS),
            jwks_force_cooldown_secs: AtomicU64::new(MIN_JWKS_FORCE_REFRESH_COOLDOWN_SECS),
            jwks_http_timeout_secs: AtomicU64::new(5),
            allow_loopback_jwks: AtomicBool::new(false),
            jwks_tls_config: RwLock::new(None),
        }
    }

    /// Builder opting in to loopback JWKS URIs (`127.0.0.1` / `localhost` / `::1`) for local tests/dev.
    pub fn with_allow_loopback_jwks(self, allow: bool) -> Self {
        self.allow_loopback_jwks.store(allow, AtomicOrdering::SeqCst);
        self
    }

    pub fn set_allow_loopback_jwks(&self, allow: bool) {
        self.allow_loopback_jwks.store(allow, AtomicOrdering::SeqCst);
    }

    pub fn set_jwks_refresh_ttl_secs(&self, ttl_secs: u64) {
        self.jwks_refresh_ttl_secs
            .store(ttl_secs.max(1), AtomicOrdering::SeqCst);
    }

    pub fn jwks_refresh_ttl_secs(&self) -> u64 {
        self.jwks_refresh_ttl_secs.load(AtomicOrdering::Acquire)
    }

    /// Configure the forced unknown-`kid` refresh cooldown (strictly clamped to `>= 10s` for DoS safety).
    pub fn set_jwks_force_refresh_cooldown_secs(&self, cooldown_secs: u64) {
        self.jwks_force_cooldown_secs.store(
            cooldown_secs.max(MIN_JWKS_FORCE_REFRESH_COOLDOWN_SECS),
            AtomicOrdering::SeqCst,
        );
    }

    pub fn jwks_force_refresh_cooldown_secs(&self) -> u64 {
        self.jwks_force_cooldown_secs.load(AtomicOrdering::Acquire)
    }

    pub fn set_jwks_http_timeout_secs(&self, timeout_secs: u64) {
        self.jwks_http_timeout_secs
            .store(timeout_secs.max(1), AtomicOrdering::SeqCst);
    }

    pub fn set_jwks_tls_config(&self, tls: Option<TlsClientConfig>) {
        if let Ok(mut g) = self.jwks_tls_config.write() {
            *g = tls;
        }
    }

    /// Return `(successful_refreshes, failed_refreshes, last_error)` for observability & tests.
    pub fn jwks_refresh_stats(&self) -> (u64, u64, Option<String>) {
        match self.refresh_state.lock() {
            Ok(st) => (
                st.refresh_success_count,
                st.refresh_error_count,
                st.last_error.clone(),
            ),
            Err(_) => (0, 0, None),
        }
    }

    /// Whether a configuration is installed. A poisoned lock still reports the stored state, so
    /// callers that skip OIDC when it is unconfigured never fail open after a panic.
    pub fn is_configured(&self) -> bool {
        self.config
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some()
    }

    pub fn configure(&self, cfg: OidcConfig) -> Result<()> {
        self.replace_after_save(Some(cfg), || Ok(()))
    }

    /// Validate and acquire the publication lock before starting durable
    /// replacement. A failed write leaves the previous generation intact.
    pub(crate) fn replace_after_save(
        &self,
        cfg: Option<OidcConfig>,
        save: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        if let Some(cfg) = &cfg {
            cfg.validate()?;
        }
        {
            let mut g = self
                .config
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            save()?;
            *g = cfg;
            self.config_generation.fetch_add(1, AtomicOrdering::Release);
            self.last_refresh_unix_secs.store(0, AtomicOrdering::Release);
        }
        if let Ok(mut st) = self.refresh_state.lock() {
            st.last_success_at = None;
            st.last_ttl_attempt_at = None;
            st.last_forced_refresh_at = None;
            st.last_error = None;
        }
        Ok(())
    }

    pub fn config_summary(&self) -> Option<JsonValue> {
        self.config
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|c| c.to_public_json()))
    }

    pub fn config_snapshot(&self) -> Option<OidcConfig> {
        self.config.read().ok().and_then(|g| g.clone())
    }

    /// Explicitly fetch and validate keys from the configured `jwks_uri` over pure-Rust HTTPS/HTTP
    /// (with SSRF defense). Replaces cached `jwks` atomically ONLY on success with >= 1 valid key
    /// AND unchanged config generation; on ANY transient error, existing last-known-good keys are preserved!
    pub fn refresh_jwks_from_uri(&self) -> Result<usize> {
        let (uri, expected_gen) = {
            let g = self
                .config
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let cfg_gen = self.config_generation.load(AtomicOrdering::Acquire);
            let cfg = g
                .as_ref()
                .ok_or_else(|| DbError::InvalidArgument("OIDC verifier is not configured".into()))?;
            let uri = cfg
                .jwks_uri
                .as_deref()
                .map(str::trim)
                .filter(|u| !u.is_empty())
                .map(|s| s.to_string())
                .ok_or_else(|| {
                    DbError::InvalidArgument("OIDC config has no 'jwks_uri' configured".into())
                })?;
            (uri, cfg_gen)
        };

        let now = Instant::now();
        {
            let mut st = self
                .refresh_state
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if st.in_flight {
                return Err(DbError::Http("OIDC JWKS refresh already in progress".into()));
            }
            st.in_flight = true;
            st.last_ttl_attempt_at = Some(now);
        }
        let _in_flight_guard = JwksInFlightGuard {
            state: &self.refresh_state,
        };
        self.fetch_and_install_jwks_off_lock(&uri, expected_gen, now)
    }

    /// Perform remote JWKS fetch completely WITHOUT holding `self.refresh_state` or `self.config`
    /// locks so concurrent valid JWT verifications NEVER stall on slow/hanging IdPs.
    fn fetch_and_install_jwks_off_lock(
        &self,
        uri: &str,
        expected_gen: u64,
        now: Instant,
    ) -> Result<usize> {
        let allow_loopback = self.allow_loopback_jwks.load(AtomicOrdering::Acquire);
        let timeout_secs = self.jwks_http_timeout_secs.load(AtomicOrdering::Acquire);
        let tls_cfg = self.jwks_tls_config.read().ok().and_then(|g| g.clone());

        let fetch_res =
            fetch_oidc_jwks_from_uri(uri, allow_loopback, tls_cfg.as_ref(), timeout_secs).and_then(
                |keys| {
                    if keys.is_empty() {
                        return Err(DbError::InvalidArgument(
                            "OIDC JWKS endpoint returned empty key set; keeping cached keys".into(),
                        ));
                    }
                    Ok(keys)
                },
            );

        match fetch_res {
            Ok(new_keys) => {
                let count = new_keys.len();
                let now_unix = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                {
                    let mut g = self
                        .config
                        .write()
                        .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                    if self.config_generation.load(AtomicOrdering::Acquire) != expected_gen {
                        return Err(DbError::InvalidArgument(
                            "OIDC config changed during JWKS refresh; discarding stale keys".into(),
                        ));
                    }
                    let Some(ref mut cfg) = *g else {
                        return Err(DbError::InvalidArgument(
                            "OIDC verifier deconfigured during JWKS refresh; discarding stale keys"
                                .into(),
                        ));
                    };
                    if cfg.jwks_uri.as_deref().map(str::trim) != Some(uri) {
                        return Err(DbError::InvalidArgument(
                            "OIDC jwks_uri changed during JWKS refresh; discarding stale keys"
                                .into(),
                        ));
                    }
                    cfg.jwks = new_keys;
                    self.last_refresh_unix_secs
                        .store(now_unix, AtomicOrdering::Release);
                }
                if let Ok(mut st) = self.refresh_state.lock()
                    && self.config_generation.load(AtomicOrdering::Acquire) == expected_gen
                {
                    st.last_success_at = Some(now);
                    st.refresh_success_count = st.refresh_success_count.saturating_add(1);
                    st.last_error = None;
                }
                Ok(count)
            }
            Err(e) => {
                // Keep last-known-good cached JWKS untouched on transient network/HTTP errors!
                if let Ok(mut st) = self.refresh_state.lock()
                    && self.config_generation.load(AtomicOrdering::Acquire) == expected_gen
                {
                    st.refresh_error_count = st.refresh_error_count.saturating_add(1);
                    st.last_error = Some(e.to_string());
                }
                Err(e)
            }
        }
    }

    /// Proactive TTL refresh (returns `true` if fresh keys were fetched & installed).
    /// Uses a lock-free `AtomicU64` timestamp fast path BEFORE touching `self.refresh_state`
    /// and NEVER holds the mutex across network I/O!
    fn maybe_refresh_jwks_on_ttl(&self, uri: &str, keys_empty: bool, expected_gen: u64) -> bool {
        let ttl_secs = self.jwks_refresh_ttl_secs.load(AtomicOrdering::Acquire);
        if !keys_empty {
            let last_ok_unix = self.last_refresh_unix_secs.load(AtomicOrdering::Acquire);
            if last_ok_unix > 0 {
                let now_unix = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                if now_unix.saturating_sub(last_ok_unix) < ttl_secs {
                    return false;
                }
            }
        }
        let ttl = Duration::from_secs(ttl_secs);
        let err_backoff =
            Duration::from_secs(self.jwks_force_cooldown_secs.load(AtomicOrdering::Acquire));
        let now = Instant::now();
        {
            let Ok(mut st) = self.refresh_state.lock() else {
                return false;
            };
            if st.in_flight {
                return false;
            }
            let ttl_expired = match st.last_success_at {
                None => true,
                Some(ts) => now.duration_since(ts) >= ttl,
            };
            if !keys_empty && !ttl_expired {
                return false;
            }
            // Avoid hammering a down IdP on every single request when TTL has expired
            if let Some(last_try) = st.last_ttl_attempt_at
                && now.duration_since(last_try) < err_backoff
            {
                return false;
            }
            st.in_flight = true;
            st.last_ttl_attempt_at = Some(now);
        }
        let _in_flight_guard = JwksInFlightGuard {
            state: &self.refresh_state,
        };
        self.fetch_and_install_jwks_off_lock(uri, expected_gen, now)
            .is_ok()
    }

    /// Rate-limited forced JWKS refresh on unknown `kid` (enforces `>= 10s` cooldown and
    /// drops `self.refresh_state` BEFORE network I/O!).
    fn try_force_refresh_jwks_on_unknown_kid(&self, uri: &str, expected_gen: u64) -> bool {
        let cooldown = Duration::from_secs(
            self.jwks_force_cooldown_secs
                .load(AtomicOrdering::Acquire)
                .max(MIN_JWKS_FORCE_REFRESH_COOLDOWN_SECS),
        );
        let now = Instant::now();
        {
            let Ok(mut st) = self.refresh_state.lock() else {
                return false;
            };
            if st.in_flight {
                return false;
            }
            if let Some(last_forced) = st.last_forced_refresh_at
                && now.duration_since(last_forced) < cooldown
            {
                return false;
            }
            st.in_flight = true;
            st.last_forced_refresh_at = Some(now);
            st.last_ttl_attempt_at = Some(now);
        }
        let _in_flight_guard = JwksInFlightGuard {
            state: &self.refresh_state,
        };
        self.fetch_and_install_jwks_off_lock(uri, expected_gen, now)
            .is_ok()
    }

    /// Returns true if `token` syntactically looks like a 3-part JWT (`header.payload.signature`).
    pub fn looks_like_jwt(token: &str) -> bool {
        let mut parts = token.split('.');
        let (Some(a), Some(b), Some(c), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return false;
        };
        !a.is_empty()
            && !b.is_empty()
            && !token.bytes().any(|ch| ch.is_ascii_whitespace())
            // Allow empty signature segment here so `alg: "none"` forged tokens with empty `sig`
            // are routed straight to OidcVerifier and hard-rejected with 401!
            && (c.is_empty()
                || c.bytes()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == b'-' || ch == b'_'))
            && a.bytes()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == b'-' || ch == b'_')
            && b.bytes()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == b'-' || ch == b'_')
    }

    pub fn verify_jwt(&self, token: &str) -> Result<VerifiedJwtClaims> {
        self.verify_jwt_for_auth(token).map_err(DbError::from)
    }

    pub(crate) fn verify_jwt_for_auth(&self, token: &str) -> JwtVerificationResult {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        self.verify_jwt_for_auth_at(token, now_secs)
    }

    /// Non-blocking JWT verification using ONLY the currently cached/local OIDC config (never
    /// performs remote `jwks_uri` HTTP fetches). Used by pre-auth accept gates (`TRA-50`) so
    /// cached-JWKS and static-key OIDC clients bypass the unauthenticated worker cap without
    /// risking network stalls on the accept thread.
    pub fn verify_jwt_cached_only(&self, token: &str) -> Result<VerifiedJwtClaims> {
        let cfg = self
            .config_snapshot()
            .ok_or_else(|| DbError::PermissionDenied("OIDC verifier is not configured".into()))?;
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        verify_jwt_with_config(&cfg, token, now_secs).map_err(DbError::from)
    }

    /// Verify a JWT against an explicit Unix epoch timestamp in seconds (strict fail-closed).
    /// Automatically refreshes remote JWKS on TTL expiry AND triggers a rate-limited forced
    /// refresh (`>= 10s` cooldown) on unknown `kid`, preserving last-known-good keys on outages!
    pub fn verify_jwt_at(&self, token: &str, now_unix_secs: u64) -> Result<VerifiedJwtClaims> {
        self.verify_jwt_for_auth_at(token, now_unix_secs)
            .map_err(DbError::from)
    }

    fn verify_jwt_for_auth_at(&self, token: &str, now_unix_secs: u64) -> JwtVerificationResult {
        let (mut cfg, expected_gen) = {
            let g = self
                .config
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let cfg_gen = self.config_generation.load(AtomicOrdering::Acquire);
            let cfg = g.clone().ok_or_else(|| {
                DbError::PermissionDenied("OIDC verifier is not configured".into())
            })?;
            (cfg, cfg_gen)
        };

        // 1. Proactive TTL-backed JWKS auto-refresh (falls back to cached keys on transient error!)
        if let Some(uri) = cfg
            .jwks_uri
            .as_deref()
            .map(str::trim)
            .filter(|u| !u.is_empty())
            && self.maybe_refresh_jwks_on_ttl(uri, cfg.jwks.is_empty(), expected_gen)
            && let Some(fresh) = self.config_snapshot()
        {
            cfg = fresh;
        }

        match verify_jwt_with_config(&cfg, token, now_unix_secs) {
            Err(first_err @ JwtVerificationError::InvalidToken(_)) => {
                // 2. On unknown `kid` (with valid non-"none" allowed alg), trigger rate-limited forced refresh!
                if let Some(uri) = cfg
                    .jwks_uri
                    .as_deref()
                    .map(str::trim)
                    .filter(|u| !u.is_empty())
                    && let Some((alg, Some(req_kid))) = extract_unverified_jwt_alg_and_kid(token)
                    && matches!(alg.as_str(), "RS256" | "HS256")
                    && cfg.allowed_algs.iter().any(|a| a == &alg)
                    && !cfg
                        .jwks
                        .iter()
                        .any(|k| k.kid.as_deref() == Some(req_kid.as_str()))
                    && self.try_force_refresh_jwks_on_unknown_kid(uri, expected_gen)
                    && let Some(fresh) = self.config_snapshot()
                {
                    return verify_jwt_with_config(&fresh, token, now_unix_secs);
                }
                Err(first_err)
            }
            result => result,
        }
    }
}

fn extract_unverified_jwt_alg_and_kid(token: &str) -> Option<(String, Option<String>)> {
    let mut parts = token.split('.');
    let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    if header_b64.is_empty() || payload_b64.is_empty() || sig_b64.is_empty() {
        return None;
    }
    let header_bytes = base64url_decode(header_b64).ok()?;
    let header_str = std::str::from_utf8(&header_bytes).ok()?;
    let header_json = json::parse(header_str).ok()?;
    let alg = header_json.get("alg")?.as_str()?.to_string();
    let kid = header_json
        .get("kid")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    Some((alg, kid))
}

#[derive(Debug, Clone)]
struct ParsedJwksUri {
    use_tls: bool,
    host: String,
    port: u16,
    path_and_query: String,
}

fn parse_oidc_jwks_uri(raw: &str) -> Result<ParsedJwksUri> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'#')
    {
        return Err(DbError::InvalidArgument(
            "OIDC jwks_uri contains invalid control, whitespace, or fragment characters".into(),
        ));
    }
    let (use_tls, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(DbError::InvalidArgument(format!(
            "OIDC jwks_uri '{raw}' must start with https:// or http://"
        )));
    };
    let (authority, path_and_query) = match rest.split_once('/') {
        Some((a, tail)) => (a, format!("/{tail}")),
        None => (rest, "/".to_string()),
    };
    let path_only = path_and_query
        .split('?')
        .next()
        .unwrap_or(&path_and_query);
    if path_only.contains('\\') || path_only.split('/').any(|seg| seg == "..") {
        return Err(DbError::InvalidArgument(
            "OIDC jwks_uri contains invalid path traversal segment".into(),
        ));
    }
    if let Some((_, q)) = path_and_query.split_once('?')
        && !q.is_empty()
    {
        validate_http_query(q)?;
    }
    let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let (h, tail) = after_bracket.split_once(']').ok_or_else(|| {
            DbError::InvalidArgument(format!("invalid IPv6 host in jwks_uri '{raw}'"))
        })?;
        let p = if tail.is_empty() {
            if use_tls { 443 } else { 80 }
        } else if let Some(ps) = tail.strip_prefix(':') {
            ps.parse::<u16>().map_err(|_| {
                DbError::InvalidArgument(format!("invalid port in jwks_uri '{raw}'"))
            })?
        } else {
            return Err(DbError::InvalidArgument(format!(
                "invalid trailing host characters in jwks_uri '{raw}'"
            )));
        };
        (h.to_string(), p)
    } else if let Some((h, ps)) = authority.rsplit_once(':') {
        let p = ps.parse::<u16>().map_err(|_| {
            DbError::InvalidArgument(format!("invalid port in jwks_uri '{raw}'"))
        })?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), if use_tls { 443 } else { 80 })
    };
    if host.is_empty() || host.contains('@') {
        return Err(DbError::InvalidArgument(format!(
            "invalid host in jwks_uri '{raw}'"
        )));
    }
    Ok(ParsedJwksUri {
        use_tls,
        host,
        port,
        path_and_query,
    })
}

/// Strict SSRF guard for OIDC JWKS outbound fetches: blocks metadata, link-local, RFC 1918 private,
/// CGNAT (`100.64.0.0/10`), ULA (`fc00::/7`), multicast, unspecified, reserved, and (unless
/// explicitly opted-in via `allow_loopback`) loopback addresses.
fn is_oidc_ssrf_blocked_ip(ip: std::net::IpAddr, allow_loopback: bool) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            if v4.is_loopback() {
                return !allow_loopback;
            }
            let o = v4.octets();
            v4.is_unspecified()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_documentation()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) // 100.64.0.0/10 CGNAT / cloud metadata
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)     // 192.0.0.0/24 IETF protocol assignments
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // 198.18.0.0/15 benchmarking
                || o[0] >= 240 // 240.0.0.0/4 reserved
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return is_oidc_ssrf_blocked_ip(std::net::IpAddr::V4(mapped_v4), allow_loopback);
            }
            if v6.is_loopback() {
                return !allow_loopback;
            }
            let segs = v6.segments();
            let is_ula = (segs[0] & 0xfe00) == 0xfc00;        // fc00::/7
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80; // fe80::/10
            let is_site_local = (segs[0] & 0xffc0) == 0xfec0; // fec0::/10 (deprecated site-local)
            let is_nat64_well_known = segs[0] == 0x0064
                && segs[1] == 0xff9b
                && segs[2] == 0
                && segs[3] == 0
                && segs[4] == 0
                && segs[5] == 0;                              // 64:ff9b::/96 (RFC 6052 NAT64)
            let is_nat64_local =
                segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001; // 64:ff9b:1::/48 (RFC 8215)
            let is_ipv4_translated = segs[0] == 0
                && segs[1] == 0
                && segs[2] == 0
                && segs[3] == 0
                && segs[4] == 0xffff
                && segs[5] == 0;                              // ::ffff:0:0:0/96 (RFC 2765)
            let is_ipv4_compatible = segs[0] == 0
                && segs[1] == 0
                && segs[2] == 0
                && segs[3] == 0
                && segs[4] == 0
                && segs[5] == 0;                              // ::/96 (IPv4-compatible, ::1 handled above)
            let is_6to4 = segs[0] == 0x2002;                  // 2002::/16 (RFC 3056)
            let is_teredo = segs[0] == 0x2001 && segs[1] == 0x0000; // 2001::/32 (RFC 4380)
            let is_documentation = segs[0] == 0x2001 && segs[1] == 0x0db8; // 2001:db8::/32 (RFC 3849)
            let is_discard =
                segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0; // 100::/64 (RFC 6666)
            v6.is_unspecified()
                || v6.is_multicast()
                || is_ula
                || is_link_local
                || is_site_local
                || is_nat64_well_known
                || is_nat64_local
                || is_ipv4_translated
                || is_ipv4_compatible
                || is_6to4
                || is_teredo
                || is_documentation
                || is_discard
        }
    }
}

fn fetch_oidc_jwks_from_uri(
    uri: &str,
    allow_loopback: bool,
    tls_cfg: Option<&TlsClientConfig>,
    timeout_secs: u64,
) -> Result<Vec<JwkKey>> {
    use std::net::ToSocketAddrs;

    let parsed = parse_oidc_jwks_uri(uri)?;
    let host_low = parsed.host.to_ascii_lowercase();
    if is_imds_host(&host_low)
        || host_low == "metadata.goog"
        || host_low == "metadata"
        || host_low == "instance-data"
    {
        return Err(DbError::PermissionDenied(format!(
            "SSRF guard blocked OIDC JWKS fetch to metadata host '{}'",
            parsed.host
        )));
    }
    if !parsed.use_tls && !(allow_loopback && is_loopback_host(&host_low)) {
        return Err(DbError::PermissionDenied(format!(
            "refusing plaintext HTTP OIDC JWKS fetch to '{}'; use https:// (or opt in for loopback tests)",
            parsed.host
        )));
    }

    let connect_addr = if parsed.host.contains(':') {
        format!("[{}]:{}", parsed.host, parsed.port)
    } else {
        format!("{}:{}", parsed.host, parsed.port)
    };
    let dur = Duration::from_secs(timeout_secs.max(1));
    let deadline = safe_instant_after(Instant::now(), dur);

    let addrs: Vec<_> = connect_addr
        .to_socket_addrs()
        .map_err(|e| DbError::Http(format!("OIDC JWKS DNS resolve for {connect_addr} failed: {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(DbError::Http(format!(
            "OIDC JWKS DNS resolve returned no addresses for {connect_addr}"
        )));
    }
    // Enforce SSRF block across EVERY resolved IP before opening ANY socket!
    for sa in &addrs {
        if is_oidc_ssrf_blocked_ip(sa.ip(), allow_loopback) {
            return Err(DbError::PermissionDenied(format!(
                "SSRF guard blocked OIDC JWKS fetch to disallowed address {}",
                sa.ip()
            )));
        }
        if !parsed.use_tls && !sa.ip().is_loopback() {
            return Err(DbError::PermissionDenied(format!(
                "refusing plaintext HTTP OIDC JWKS fetch to non-loopback address {}",
                sa.ip()
            )));
        }
    }

    let mut tcp_opt = None;
    let mut last_err = None;
    for sa in addrs {
        let rem = deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_millis(1));
        match TcpStream::connect_timeout(&sa, rem) {
            Ok(s) => {
                tcp_opt = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
        if Instant::now() >= deadline {
            break;
        }
    }
    let tcp = tcp_opt.ok_or_else(|| {
        DbError::Http(format!(
            "OIDC JWKS TCP connect to {connect_addr} failed: {}",
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "timeout".into())
        ))
    })?;
    let _ = tcp.set_read_timeout(Some(dur));
    let _ = tcp.set_write_timeout(Some(dur));

    let mut stream = if parsed.use_tls {
        let tls = match tls_cfg {
            Some(t) => t.clone(),
            None => TlsClientConfig::from_pem_files(None, None, None)?,
        };
        tls.connect_with_deadline(&parsed.host, tcp, deadline)?
    } else {
        MaybeTlsStream::Plain(tcp)
    };

    let host_header = if (parsed.use_tls && parsed.port == 443)
        || (!parsed.use_tls && parsed.port == 80)
    {
        parsed.host.clone()
    } else {
        connect_addr
    };
    validate_http_header_value("Host header", &host_header)?;

    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {host_header}\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
        parsed.path_and_query
    );
    let rem_write = deadline.saturating_duration_since(Instant::now());
    if rem_write.is_zero() {
        return Err(DbError::Http(
            "OIDC JWKS HTTP deadline exceeded before request write".into(),
        ));
    }
    let _ = stream.set_write_timeout(Some(rem_write));
    stream
        .write_all(req.as_bytes())
        .map_err(|e| DbError::Http(format!("OIDC JWKS HTTP write failed: {e}")))?;
    stream
        .flush()
        .map_err(|e| DbError::Http(format!("OIDC JWKS HTTP flush failed: {e}")))?;

    // Hard wall-clock deadline-enforced read loop (defeats slowloris 1-byte-per-interval drips!).
    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(DbError::Http(
                "OIDC JWKS HTTP read deadline exceeded".into(),
            ));
        }
        let _ = stream.set_read_timeout(Some(remaining));
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let cap_left = (MAX_JWKS_HTTP_RESPONSE_BYTES + 1).saturating_sub(raw.len());
                let take = n.min(cap_left);
                raw.extend_from_slice(&chunk[..take]);
                if raw.len() > MAX_JWKS_HTTP_RESPONSE_BYTES {
                    return Err(DbError::PayloadTooLarge(format!(
                        "OIDC JWKS HTTP response exceeded {MAX_JWKS_HTTP_RESPONSE_BYTES}-byte limit"
                    )));
                }
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(DbError::Http(format!("OIDC JWKS HTTP read failed: {e}")));
            }
        }
    }
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| {
            DbError::Http("malformed OIDC JWKS HTTP response (missing header separator)".into())
        })?;
    let head = String::from_utf8_lossy(&raw[..split]);
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| DbError::Http("malformed OIDC JWKS HTTP status line".into()))?;
    if !(200..300).contains(&status) {
        return Err(DbError::Http(format!(
            "OIDC JWKS endpoint returned HTTP {status} (redirects and error statuses are rejected)"
        )));
    }
    let is_chunked = head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked");
    let body_bytes = if is_chunked {
        decode_http_chunked(&raw[split + 4..])?
    } else {
        raw[split + 4..].to_vec()
    };
    let body_str = std::str::from_utf8(&body_bytes)
        .map_err(|_| DbError::Codec("OIDC JWKS HTTP response is not valid UTF-8".into()))?;
    JwkKey::parse_jwks_json(body_str)
}

fn verify_jwt_with_config(
    cfg: &OidcConfig,
    token: &str,
    now_unix_secs: u64,
) -> JwtVerificationResult {
    let invalid_token = |msg| JwtVerificationError::InvalidToken(DbError::PermissionDenied(msg));
    let mut parts = token.split('.');
    let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(invalid_token(
            "malformed JWT: expected 3 dot-separated segments".into(),
        ));
    };
    if header_b64.is_empty() || payload_b64.is_empty() || sig_b64.is_empty() {
        return Err(invalid_token(
            "malformed JWT: empty header, payload, or signature segment".into(),
        ));
    }

    let header_bytes = base64url_decode(header_b64)
        .map_err(|e| invalid_token(format!("invalid JWT header encoding: {e}")))?;
    let header_str = std::str::from_utf8(&header_bytes)
        .map_err(|_| invalid_token("JWT header is not valid UTF-8".into()))?;
    let header_json = json::parse(header_str)
        .map_err(|e| invalid_token(format!("invalid JWT header JSON: {e}")))?;

    let alg = header_json
        .get("alg")
        .and_then(|v| v.as_str())
        .ok_or_else(|| invalid_token("JWT header missing 'alg'".into()))?;
    if alg.eq_ignore_ascii_case("none") {
        return Err(invalid_token(
            "JWT algorithm 'none' is strictly forbidden".into(),
        ));
    }
    if !matches!(alg, "RS256" | "HS256") || !cfg.allowed_algs.iter().any(|a| a == alg) {
        return Err(invalid_token(format!(
            "JWT algorithm '{alg}' is not in allowed_algs"
        )));
    }
    let kid = header_json
        .get("kid")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let sig_bytes = base64url_decode(sig_b64)
        .map_err(|e| invalid_token(format!("invalid JWT signature encoding: {e}")))?;
    let signing_input = format!("{header_b64}.{payload_b64}");

    // 1. Verify cryptographic signature BEFORE trusting ANY claim in the payload!
    let sig_valid = match alg {
        "HS256" => verify_hs256_against_config(cfg, kid.as_deref(), signing_input.as_bytes(), &sig_bytes)?,
        "RS256" => verify_rs256_against_config(cfg, kid.as_deref(), signing_input.as_bytes(), &sig_bytes)?,
        _ => false,
    };
    if !sig_valid {
        return Err(invalid_token(
            "JWT cryptographic signature verification failed".into(),
        ));
    }

    // 2. Parse & strictly validate RFC 7519 standard claims (`iss`, `aud`, `exp`, `nbf`, `sub`)
    let payload_bytes = base64url_decode(payload_b64)
        .map_err(|e| invalid_token(format!("invalid JWT payload encoding: {e}")))?;
    let payload_str = std::str::from_utf8(&payload_bytes)
        .map_err(|_| invalid_token("JWT payload is not valid UTF-8".into()))?;
    let payload_json = json::parse(payload_str)
        .map_err(|e| invalid_token(format!("invalid JWT payload JSON: {e}")))?;
    let Some(claims_map) = payload_json.as_object() else {
        return Err(invalid_token("JWT payload must be a JSON object".into()));
    };

    let iss = claims_map
        .get("iss")
        .and_then(|v| v.as_str())
        .ok_or_else(|| invalid_token("JWT missing 'iss' claim".into()))?;
    if iss != cfg.issuer {
        return Err(invalid_token(format!(
            "JWT issuer mismatch: expected '{}', got '{iss}'",
            cfg.issuer
        )));
    }

    let aud_list: Vec<String> = match claims_map.get("aud") {
        Some(JsonValue::String(s)) => vec![s.clone()],
        Some(JsonValue::Array(arr)) => arr
            .iter()
            .filter_map(|x| x.as_str().map(|s| s.to_string()))
            .collect(),
        _ => return Err(invalid_token("JWT missing or invalid 'aud' claim".into())),
    };
    if !aud_list.iter().any(|a| a == &cfg.audience) {
        return Err(invalid_token(format!(
            "JWT audience mismatch: expected '{}'",
            cfg.audience
        )));
    }

    let exp = extract_strict_jwt_timestamp(claims_map.get("exp"))
        .ok_or_else(|| invalid_token("JWT missing or invalid 'exp' claim".into()))?;
    if now_unix_secs > exp.saturating_add(cfg.clock_skew_secs) {
        return Err(invalid_token("JWT token has expired".into()));
    }

    let nbf = match claims_map.get("nbf") {
        None | Some(JsonValue::Null) => None,
        Some(v) => {
            let ts = extract_strict_jwt_timestamp(Some(v)).ok_or_else(|| {
                invalid_token("JWT 'nbf' claim must be a valid timestamp".into())
            })?;
            if now_unix_secs.saturating_add(cfg.clock_skew_secs) < ts {
                return Err(invalid_token(
                    "JWT token is not yet valid ('nbf' in the future)".into(),
                ));
            }
            Some(ts)
        }
    };

    let iat = claims_map
        .get("iat")
        .and_then(|v| extract_strict_jwt_timestamp(Some(v)));

    let sub = claims_map
        .get("sub")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| invalid_token("JWT missing non-empty 'sub' claim".into()))?
        .to_string();

    // 3. Map role(s) and tenant scope strictly from configured `role_claim` / `tenant_claim`
    //    (ZERO silent fallbacks to `groups`/`roles`/`org_id`/`project_id`, ZERO implicit admin or write!).
    let roles = extract_string_or_array(claims_map.get(&cfg.role_claim));
    let primary_role = roles
        .first()
        .cloned()
        .unwrap_or_else(|| cfg.default_role.clone())
        .trim()
        .to_ascii_lowercase();

    // Only an absent key can authorize an unscoped admin. Never discard an invalid scope.
    let tenant_id = claims_map
        .get(&cfg.tenant_claim)
        .map(|value| parse_jwt_tenant(&cfg.tenant_claim, value))
        .transpose()?;

    let matches_allowlist = |allowlist: &[String]| -> bool {
        !allowlist.is_empty()
            && (allowlist.iter().any(|a| a.eq_ignore_ascii_case(&primary_role))
                || roles
                    .iter()
                    .any(|r| allowlist.iter().any(|a| a.eq_ignore_ascii_case(r))))
    };
    let is_admin = matches_allowlist(&cfg.admin_roles);
    let can_write = is_admin || matches_allowlist(&cfg.write_roles);

    Ok(VerifiedJwtClaims {
        alg: alg.to_string(),
        kid,
        sub,
        iss: iss.to_string(),
        aud: aud_list,
        exp,
        nbf,
        iat,
        role: primary_role,
        roles,
        tenant_id,
        tenant_rls_column: cfg.tenant_rls_column.clone(),
        is_admin,
        can_write,
        raw_claims: claims_map.clone(),
    })
}

fn parse_jwt_tenant(
    name: &str,
    value: &JsonValue,
) -> std::result::Result<String, JwtVerificationError> {
    let text = match value {
        JsonValue::Int(id) => return Ok(id.to_string()),
        JsonValue::Array(items) if items.len() == 1 => items[0].as_str(),
        _ => value.as_str(),
    };
    text.map(str::trim)
        .filter(|id| !id.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| {
            JwtVerificationError::InvalidTenant(format!(
                "JWT tenant claim '{name}' must be a non-blank string, an integer, or an array containing one non-blank string"
            ))
        })
}

fn extract_strict_jwt_timestamp(v: Option<&JsonValue>) -> Option<u64> {
    match v {
        Some(JsonValue::Int(i)) if *i >= 0 => Some(*i as u64),
        Some(JsonValue::Float(f))
            if f.is_finite() && *f >= 0.0 && *f <= u64::MAX as f64 =>
        {
            Some(*f as u64)
        }
        _ => None,
    }
}

fn extract_string_or_array(v: Option<&JsonValue>) -> Vec<String> {
    match v {
        Some(JsonValue::String(s)) if !s.trim().is_empty() => vec![s.trim().to_string()],
        Some(JsonValue::Array(arr)) => arr
            .iter()
            .filter_map(|x| x.as_str().map(str::trim).filter(|s| !s.is_empty()))
            .map(|s| s.to_string())
            .collect(),
        _ => Vec::new(),
    }
}

fn verify_hs256_against_config(
    cfg: &OidcConfig,
    kid: Option<&str>,
    signing_input: &[u8],
    sig_bytes: &[u8],
) -> Result<bool> {
    if sig_bytes.len() != 32 {
        return Ok(false);
    }
    let mut candidate_secrets: Vec<Vec<u8>> = Vec::new();
    let mut any_oct_jwk = false;
    for jwk in &cfg.jwks {
        if jwk.kty != "oct" {
            continue;
        }
        if let Some(ref u) = jwk.key_use
            && u != "sig"
        {
            continue;
        }
        if let Some(ref a) = jwk.alg
            && a != "HS256"
        {
            continue;
        }
        any_oct_jwk = true;
        if let Some(req_kid) = kid
            && jwk.kid.as_deref() != Some(req_kid)
        {
            continue;
        }
        if let Some(ref k_b64) = jwk.k
            && let Ok(raw) = base64url_decode_jwk(k_b64)
        {
            candidate_secrets.push(raw);
        }
    }
    if let Some(ref sec) = cfg.hs256_secret
        && !sec.is_empty()
        && (kid.is_none() || !any_oct_jwk)
    {
        candidate_secrets.push(sec.as_bytes().to_vec());
    }
    if candidate_secrets.is_empty() {
        return Ok(false);
    }
    for secret in &candidate_secrets {
        let expected = hmac_sha256(secret, signing_input);
        if ct_bytes_eq(&expected, sig_bytes) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn verify_rs256_against_config(
    cfg: &OidcConfig,
    kid: Option<&str>,
    signing_input: &[u8],
    sig_bytes: &[u8],
) -> Result<bool> {
    let mut matched_any = false;
    for jwk in &cfg.jwks {
        if jwk.kty != "RSA" {
            continue;
        }
        if let Some(ref u) = jwk.key_use
            && u != "sig"
        {
            continue;
        }
        if let Some(ref a) = jwk.alg
            && a != "RS256"
        {
            continue;
        }
        if let Some(req_kid) = kid
            && jwk.kid.as_deref() != Some(req_kid)
        {
            continue;
        }
        let (Some(n_b64), Some(e_b64)) = (jwk.n.as_deref(), jwk.e.as_deref()) else {
            continue;
        };
        let (Ok(n_bytes), Ok(e_bytes)) = (base64url_decode_jwk(n_b64), base64url_decode_jwk(e_b64))
        else {
            continue;
        };
        matched_any = true;
        if rsa_verify_pkcs1v15_sha256(&n_bytes, &e_bytes, signing_input, sig_bytes)? {
            return Ok(true);
        }
    }
    if !matched_any {
        return Ok(false);
    }
    Ok(false)
}

/// Sign a standard RFC 7519 HS256 JWT (`header.payload.signature`).
pub fn sign_jwt_hs256(
    kid: Option<&str>,
    claims: &BTreeMap<String, JsonValue>,
    secret: &[u8],
) -> String {
    let mut hdr = BTreeMap::new();
    hdr.insert("alg".into(), JsonValue::String("HS256".into()));
    hdr.insert("typ".into(), JsonValue::String("JWT".into()));
    if let Some(k) = kid {
        hdr.insert("kid".into(), JsonValue::String(k.into()));
    }
    let h_b64 = base64url_encode(JsonValue::Object(hdr).to_canonical_string().as_bytes());
    let p_b64 = base64url_encode(
        JsonValue::Object(claims.clone())
            .to_canonical_string()
            .as_bytes(),
    );
    let signing_input = format!("{h_b64}.{p_b64}");
    let mac = hmac_sha256(secret, signing_input.as_bytes());
    format!("{signing_input}.{}", base64url_encode(&mac))
}

/// Sign a standard RFC 7519 RS256 JWT (`header.payload.signature`) using pure-Rust RSA-PKCS1v1.5-SHA256.
pub fn sign_jwt_rs256(
    kid: Option<&str>,
    claims: &BTreeMap<String, JsonValue>,
    n_bytes: &[u8],
    d_bytes: &[u8],
) -> Result<String> {
    let mut hdr = BTreeMap::new();
    hdr.insert("alg".into(), JsonValue::String("RS256".into()));
    hdr.insert("typ".into(), JsonValue::String("JWT".into()));
    if let Some(k) = kid {
        hdr.insert("kid".into(), JsonValue::String(k.into()));
    }
    let h_b64 = base64url_encode(JsonValue::Object(hdr).to_canonical_string().as_bytes());
    let p_b64 = base64url_encode(
        JsonValue::Object(claims.clone())
            .to_canonical_string()
            .as_bytes(),
    );
    let signing_input = format!("{h_b64}.{p_b64}");
    let sig = rsa_sign_pkcs1v15_sha256(n_bytes, d_bytes, signing_input.as_bytes())?;
    Ok(format!("{signing_input}.{}", base64url_encode(&sig)))
}

// ============================================================================
// B. Cloud KMS Envelope Encryption Providers & Manager
// ============================================================================

/// Legacy fixed salt retained strictly for unwrapping pre-upgrade local KMS envelopes and
/// pre-upgrade portable Apple Keychain stores. NEVER used to derive new keys.
const LEGACY_KMS_UNWRAP_SALT: &[u8] = b"trajectdb-default-kms-salt-v2";

/// Stored standard password-KDF metadata (`PBKDF2-HMAC-SHA256`, `>= 600,000` rounds, `>= 16`-byte OS-RNG salt).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordKdfParams {
    pub algorithm: String,
    pub iterations: u32,
    pub salt: Vec<u8>,
}

impl PasswordKdfParams {
    /// Generate fresh OWASP-minimum `PBKDF2-HMAC-SHA256` KDF parameters with a 16-byte OS-CSPRNG salt.
    pub fn generate_pbkdf2_sha256() -> Result<Self> {
        let mut salt = vec![0u8; PASSWORD_KDF_MIN_SALT_LEN];
        getrandom::getrandom(&mut salt).map_err(|e| {
            DbError::Io(std::io::Error::other(format!(
                "OS CSPRNG getrandom failed for password KDF salt: {e}"
            )))
        })?;
        Ok(Self {
            algorithm: PASSWORD_KDF_ID_PBKDF2_SHA256.to_string(),
            iterations: PBKDF2_SHA256_MIN_ITERATIONS,
            salt,
        })
    }

    /// Enforce standard KDF identifier, iteration floor (`>= 600,000`), and salt floor (`>= 16` bytes).
    pub fn validate(&self) -> Result<()> {
        if self.algorithm != PASSWORD_KDF_ID_PBKDF2_SHA256 {
            return Err(DbError::InvalidArgument(format!(
                "unsupported password KDF algorithm '{}' (expected '{}')",
                self.algorithm, PASSWORD_KDF_ID_PBKDF2_SHA256
            )));
        }
        if self.iterations < PBKDF2_SHA256_MIN_ITERATIONS {
            return Err(DbError::InvalidArgument(format!(
                "password KDF iterations {} below minimum {PBKDF2_SHA256_MIN_ITERATIONS}",
                self.iterations
            )));
        }
        if self.salt.len() < PASSWORD_KDF_MIN_SALT_LEN {
            return Err(DbError::InvalidArgument(format!(
                "password KDF salt length {} below minimum {PASSWORD_KDF_MIN_SALT_LEN} bytes",
                self.salt.len()
            )));
        }
        Ok(())
    }

    /// Derive a 256-bit key using the validated KDF parameters.
    pub fn derive(&self, secret: &[u8]) -> Result<[u8; 32]> {
        self.validate()?;
        Ok(pbkdf2_hmac_sha256(secret, &self.salt, self.iterations))
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("algorithm".into(), JsonValue::String(self.algorithm.clone()));
        m.insert("iterations".into(), JsonValue::Int(self.iterations as i64));
        m.insert("salt_b64".into(), JsonValue::String(base64_encode(&self.salt)));
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let algorithm = v
            .get("algorithm")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Corruption("password KDF metadata missing algorithm".into()))?
            .to_string();
        let iterations = v
            .get("iterations")
            .and_then(|x| x.as_u64())
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| DbError::Corruption("password KDF metadata missing iterations".into()))?;
        let salt_b64 = v
            .get("salt_b64")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Corruption("password KDF metadata missing salt_b64".into()))?;
        let salt = base64_decode(salt_b64)
            .map_err(|_| DbError::Corruption("password KDF metadata invalid salt_b64".into()))?;
        let params = Self {
            algorithm,
            iterations,
            salt,
        };
        params.validate()?;
        Ok(params)
    }
}

/// Pluggable Cloud/Enterprise KMS envelope encryption provider trait.
pub trait KmsProvider: Send + Sync {
    /// Short provider identifier (e.g. `"local"`, `"vault_transit"`, `"aws_kms"`, `"gcp_kms"`).
    fn provider_name(&self) -> &str;
    /// Unique provider-instance scope used to isolate [`KmsDekCache`] entries across distinct
    /// endpoints, ports, base paths, vaults, mounts, or cloud regions.
    fn cache_scope(&self) -> String {
        self.provider_name().to_string()
    }
    /// Optional password-KDF metadata persisted alongside wrapped DEK envelopes (`kms/envelopes.json`).
    fn kdf_metadata(&self) -> Option<PasswordKdfParams> {
        None
    }
    /// Bind persisted envelope KDF metadata (or legacy unwrap state) on store open.
    fn bind_envelope_kdf(
        &self,
        _stored_kdf: Option<&PasswordKdfParams>,
        _has_legacy_envelopes: bool,
    ) -> Result<()> {
        Ok(())
    }
    /// Generate a fresh 256-bit (32-byte) Data Encryption Key and return `(plaintext_dek, wrapped_ciphertext)`.
    fn generate_data_key(&self, key_id: &str) -> Result<(Vec<u8>, Vec<u8>)>;
    /// Unwrap a previously wrapped ciphertext back into the 256-bit (32-byte) plaintext DEK.
    fn decrypt_data_key(&self, key_id: &str, wrapped: &[u8]) -> Result<Vec<u8>>;
}

/// Local PBKDF2-HMAC-SHA256 / HKDF-SHA256 + NIST AES-256-GCM KMS provider supporting multi-version
/// master-key rotation and per-install random salts.
pub struct LocalKmsProvider {
    state: RwLock<LocalKmsState>,
}

struct LocalKmsState {
    active_version: u32,
    master_keys: BTreeMap<u32, [u8; 32]>,
    kdf_params: Option<PasswordKdfParams>,
    secret_for_rebind: Option<String>,
    legacy_unwrap_key: Option<[u8; 32]>,
}

impl Drop for LocalKmsState {
    fn drop(&mut self) {
        for mk in self.master_keys.values_mut() {
            zeroize_bytes(mk);
        }
        self.master_keys.clear();
        if let Some(ref mut s) = self.secret_for_rebind {
            zeroize_string(s);
        }
        if let Some(ref mut legacy) = self.legacy_unwrap_key {
            zeroize_bytes(legacy);
        }
    }
}

impl LocalKmsProvider {
    pub fn from_master_key(master_key: [u8; 32]) -> Self {
        let mut master_keys = BTreeMap::new();
        master_keys.insert(1, master_key);
        Self {
            state: RwLock::new(LocalKmsState {
                active_version: 1,
                master_keys,
                kdf_params: None,
                secret_for_rebind: None,
                legacy_unwrap_key: None,
            }),
        }
    }

    /// Derive a local KMS master key from `secret` using RFC 2898 `PBKDF2-HMAC-SHA256`
    /// (`600,000` iterations) with a fresh random 16-byte OS-CSPRNG salt.
    ///
    /// Two instances created from the same secret generate independent random salts and therefore
    /// cannot unwrap each other's DEKs unless bound to the same persisted `kms/envelopes.json`.
    pub fn from_secret(secret: &str) -> Self {
        let kdf = PasswordKdfParams::generate_pbkdf2_sha256()
            .expect("OS CSPRNG available for LocalKmsProvider KDF salt");
        let master_key = kdf
            .derive(secret.as_bytes())
            .expect("validated PBKDF2-HMAC-SHA256 parameters");
        let mut master_keys = BTreeMap::new();
        master_keys.insert(1, master_key);
        Self {
            state: RwLock::new(LocalKmsState {
                active_version: 1,
                master_keys,
                kdf_params: Some(kdf),
                secret_for_rebind: Some(secret.to_string()),
                legacy_unwrap_key: None,
            }),
        }
    }

    /// Return the active password-KDF metadata when constructed via [`Self::from_secret`].
    pub fn kdf_params(&self) -> Option<PasswordKdfParams> {
        self.state.read().ok().and_then(|g| g.kdf_params.clone())
    }

    pub fn active_version(&self) -> Result<u32> {
        Ok(self
            .state
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?
            .active_version)
    }

    /// Rotate the master KEK to a new version (`active_version + 1`) while retaining prior versions for unwrap.
    pub fn rotate_master_key(&self, new_master_key: [u8; 32]) -> Result<u32> {
        let mut g = self
            .state
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let next = g
            .active_version
            .checked_add(1)
            .ok_or_else(|| DbError::InvalidArgument("KMS version overflow".into()))?;
        g.master_keys.insert(next, new_master_key);
        g.active_version = next;
        Ok(next)
    }

    fn derive_kek(master_key: &[u8; 32], key_id: &str, version: u32) -> [u8; 32] {
        let hk = Hkdf::<Sha256>::new(Some(b"trajectdb-local-kms-kek-v1"), master_key);
        let mut info = Vec::with_capacity(key_id.len() + 8);
        info.extend_from_slice(&version.to_le_bytes());
        info.extend_from_slice(key_id.as_bytes());
        let mut out = [0u8; 32];
        hk.expand(&info, &mut out)
            .expect("32-byte HKDF-SHA256 output is always valid");
        out
    }
}

impl KmsProvider for LocalKmsProvider {
    fn provider_name(&self) -> &str {
        "local"
    }

    fn kdf_metadata(&self) -> Option<PasswordKdfParams> {
        self.kdf_params()
    }

    fn bind_envelope_kdf(
        &self,
        stored_kdf: Option<&PasswordKdfParams>,
        has_legacy_envelopes: bool,
    ) -> Result<()> {
        let mut g = self
            .state
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if let Some(stored) = stored_kdf {
            stored.validate()?;
            if let Some(ref secret) = g.secret_for_rebind
                && g.kdf_params.as_ref() != Some(stored)
            {
                let derived = stored.derive(secret.as_bytes())?;
                g.master_keys.insert(1, derived);
                g.kdf_params = Some(stored.clone());
            }
        }
        if has_legacy_envelopes
            && let Some(ref secret) = g.secret_for_rebind
        {
            g.legacy_unwrap_key = Some(derive_key_with_salt(secret, LEGACY_KMS_UNWRAP_SALT));
        }
        Ok(())
    }

    fn generate_data_key(&self, key_id: &str) -> Result<(Vec<u8>, Vec<u8>)> {
        let (ver, master) = {
            let g = self
                .state
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let mk = *g
                .master_keys
                .get(&g.active_version)
                .ok_or_else(|| DbError::Corruption("active local KMS master key missing".into()))?;
            (g.active_version, mk)
        };
        let dek = generate_random_key()?;
        let kek = Self::derive_kek(&master, key_id, ver);
        let wrapped = encrypt_aead_with_kid(ver, &kek, key_id.as_bytes(), &dek)?;
        Ok((dek.to_vec(), wrapped))
    }

    fn decrypt_data_key(&self, key_id: &str, wrapped: &[u8]) -> Result<Vec<u8>> {
        let ver = envelope_key_id(wrapped)
            .ok_or_else(|| DbError::Corruption("invalid local KMS wrapped DEK envelope".into()))?;
        let (master, legacy_master) = {
            let g = self
                .state
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let mk = *g.master_keys.get(&ver).ok_or_else(|| {
                DbError::Corruption(format!("local KMS master key version {ver} not found"))
            })?;
            (mk, if ver == 1 { g.legacy_unwrap_key } else { None })
        };
        let kek = Self::derive_kek(&master, key_id, ver);
        let pt = match decrypt_aead(&kek, key_id.as_bytes(), wrapped) {
            Ok(pt) => pt,
            Err(primary_err) => {
                if let Some(legacy_mk) = legacy_master {
                    let legacy_kek = Self::derive_kek(&legacy_mk, key_id, 1);
                    decrypt_aead(&legacy_kek, key_id.as_bytes(), wrapped).map_err(|_| primary_err)?
                } else {
                    return Err(primary_err);
                }
            }
        };
        if pt.len() != 32 {
            return Err(DbError::Corruption(format!(
                "unwrapped DEK length mismatch: expected 32, got {}",
                pt.len()
            )));
        }
        Ok(pt)
    }
}

// ---- Shared Pure-Rust HTTP/1.1 + TLS 1.3 Client for Cloud KMS APIs ----

#[derive(Debug, Clone)]
struct ParsedEndpoint {
    use_tls: bool,
    host: String,
    port: u16,
    base_path: String,
}

impl ParsedEndpoint {
    fn scope_id(&self) -> String {
        let scheme = if self.use_tls { "https" } else { "http" };
        format!("{scheme}://{}:{}{}", self.host, self.port, self.base_path)
    }
}

/// Strictly validate an AWS region identifier before interpolating into `*.{region}.amazonaws.com`
/// endpoints (blocks hostname/path/query/fragment SSRF injection).
fn validate_aws_region(region: &str) -> Result<()> {
    if region.is_empty() || region.len() > 64 {
        return Err(DbError::InvalidArgument(format!(
            "invalid AWS region '{region}': must be 1..=64 ASCII characters [a-z0-9-]"
        )));
    }
    if region.starts_with('-') || region.ends_with('-') {
        return Err(DbError::InvalidArgument(format!(
            "invalid AWS region '{region}': must not start or end with '-'"
        )));
    }
    if !region
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(DbError::InvalidArgument(format!(
            "invalid AWS region '{region}': only lowercase ASCII [a-z0-9-] allowed"
        )));
    }
    Ok(())
}

fn validate_http_header_value(label: &str, value: &str) -> Result<()> {
    if value
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == 0 || b < 0x20 || b == 0x7f)
    {
        return Err(DbError::InvalidArgument(format!(
            "invalid control or CR/LF character in KMS {label}"
        )));
    }
    Ok(())
}

fn validate_kms_path_segment(label: &str, value: &str, allow_slashes: bool) -> Result<()> {
    if value.is_empty() {
        return Err(DbError::InvalidArgument(format!(
            "KMS {label} must not be empty"
        )));
    }
    if value.bytes().any(|b| {
        b <= 0x20
            || b == 0x7f
            || matches!(b, b'\r' | b'\n' | b'?' | b'#' | b'\\' | b'%')
    }) {
        return Err(DbError::InvalidArgument(format!(
            "invalid character in KMS {label}"
        )));
    }
    if !allow_slashes && value.contains('/') {
        return Err(DbError::InvalidArgument(format!(
            "KMS {label} must not contain '/'"
        )));
    }
    for seg in value.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(DbError::InvalidArgument(format!(
                "invalid path segment in KMS {label}"
            )));
        }
    }
    Ok(())
}

fn parse_kms_endpoint(raw: &str) -> Result<ParsedEndpoint> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'?' | b'#')) {
        return Err(DbError::InvalidArgument(
            "KMS endpoint contains invalid control, whitespace, or query/fragment characters"
                .into(),
        ));
    }
    let (use_tls, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(DbError::InvalidArgument(format!(
            "KMS endpoint '{raw}' must start with https:// or http://"
        )));
    };
    let (authority, base_path) = match rest.split_once('/') {
        Some((a, p)) => {
            let clean_p = p.trim_end_matches('/');
            if !clean_p.is_empty() {
                validate_kms_path_segment("endpoint base_path", clean_p, true)?;
            }
            (a, if clean_p.is_empty() { String::new() } else { format!("/{clean_p}") })
        }
        None => (rest, String::new()),
    };
    let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let (h, tail) = after_bracket.split_once(']').ok_or_else(|| {
            DbError::InvalidArgument(format!("invalid IPv6 host in endpoint '{raw}'"))
        })?;
        let p = if tail.is_empty() {
            if use_tls { 443 } else { 80 }
        } else if let Some(ps) = tail.strip_prefix(':') {
            ps.parse::<u16>().map_err(|_| {
                DbError::InvalidArgument(format!("invalid port in endpoint '{raw}'"))
            })?
        } else {
            return Err(DbError::InvalidArgument(format!(
                "invalid trailing characters '{tail}' after IPv6 host in endpoint '{raw}'"
            )));
        };
        (h.to_string(), p)
    } else if let Some((h, ps)) = authority.rsplit_once(':') {
        let p = ps.parse::<u16>().map_err(|_| {
            DbError::InvalidArgument(format!("invalid port in endpoint '{raw}'"))
        })?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), if use_tls { 443 } else { 80 })
    };
    if host.is_empty() {
        return Err(DbError::InvalidArgument(format!(
            "missing host in KMS endpoint '{raw}'"
        )));
    }
    Ok(ParsedEndpoint {
        use_tls,
        host,
        port,
        base_path,
    })
}

/// Maximum accepted TTL (30 days) for OAuth2 / IMDS / STS dynamic credentials so malicious or
/// corrupted `expires_in` values (`u64::MAX`) can never panic `Instant + Duration` or pin stale tokens.
const MAX_CREDENTIAL_TTL_SECS: u64 = 30 * 86_400;

fn safe_instant_after(now: Instant, dur: Duration) -> Instant {
    now.checked_add(dur)
        .or_else(|| now.checked_add(Duration::from_secs(MAX_CREDENTIAL_TTL_SECS)))
        .unwrap_or(now)
}

fn zeroize_string(s: &mut String) {
    // SAFETY: replacing UTF-8 bytes with 0x00 keeps valid UTF-8 before clearing/dropping.
    unsafe { zeroize_bytes(s.as_bytes_mut()) };
    s.clear();
}

/// Recursively volatile-zeroize all string buffers inside a [`JsonValue`] tree (for KMS/OAuth
/// request & response payloads carrying plaintext DEKs, bearer tokens, or temporary credentials).
fn zeroize_json_value(v: &mut JsonValue) {
    match v {
        JsonValue::String(s) => zeroize_string(s),
        JsonValue::Array(arr) => {
            for item in arr.iter_mut() {
                zeroize_json_value(item);
            }
            arr.clear();
        }
        JsonValue::Object(map) => {
            for val in map.values_mut() {
                zeroize_json_value(val);
            }
            map.clear();
        }
        _ => {}
    }
}

struct ZeroizingJsonValue(JsonValue);

impl Drop for ZeroizingJsonValue {
    fn drop(&mut self) {
        zeroize_json_value(&mut self.0);
    }
}

fn is_loopback_host(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

fn is_imds_host(host: &str) -> bool {
    host == "169.254.169.254" || host.eq_ignore_ascii_case("metadata.google.internal")
}

fn is_link_local_imds_ip(ip: std::net::IpAddr) -> bool {
    matches!(ip, std::net::IpAddr::V4(v4) if v4.octets() == [169, 254, 169, 254])
}

fn percent_encode_component(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len() + 16);
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

fn validate_http_query(q: &str) -> Result<()> {
    let bytes = q.as_bytes();
    if bytes.is_empty() {
        return Err(DbError::InvalidArgument(
            "invalid KMS HTTP query string".into(),
        ));
    }
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            if i + 2 >= bytes.len() {
                return Err(DbError::InvalidArgument(
                    "truncated percent-escape in KMS HTTP query string".into(),
                ));
            }
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            let (Some(h), Some(l)) = (hi, lo) else {
                return Err(DbError::InvalidArgument(
                    "invalid hex percent-escape in KMS HTTP query string".into(),
                ));
            };
            let decoded = ((h << 4) | l) as u8;
            if decoded < 0x20 || decoded == 0x7f {
                return Err(DbError::InvalidArgument(
                    "forbidden control byte escape in KMS HTTP query string".into(),
                ));
            }
            i += 3;
            continue;
        }
        if !(b.is_ascii_alphanumeric()
            || matches!(b, b'_' | b'-' | b'=' | b'&' | b'.' | b'+' | b':' | b'/' | b'~'))
        {
            return Err(DbError::InvalidArgument(
                "invalid KMS HTTP query string".into(),
            ));
        }
        i += 1;
    }
    Ok(())
}

/// Parse an RFC 3339 / ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SS[.frac](Z|+00:00)`) to UNIX seconds.
/// Enforces `year in 1970..=9999` and checked integer arithmetic to prevent overflow panics.
fn parse_iso8601_utc_to_unix_secs(raw: &str) -> Option<u64> {
    let s = raw.trim();
    let core = s
        .strip_suffix('Z')
        .or_else(|| s.strip_suffix('z'))
        .or_else(|| s.strip_suffix("+00:00"))?;
    let (date_part, time_part_raw) = core.split_once('T')?;
    let time_part = time_part_raw.split('.').next().unwrap_or(time_part_raw);
    let mut dp = date_part.split('-');
    let year: i64 = dp.next()?.parse().ok()?;
    let month: u32 = dp.next()?.parse().ok()?;
    let day: u32 = dp.next()?.parse().ok()?;
    if dp.next().is_some()
        || !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
    {
        return None;
    }
    let mut tp = time_part.split(':');
    let hour: u64 = tp.next()?.parse().ok()?;
    let min: u64 = tp.next()?.parse().ok()?;
    let sec: u64 = tp.next()?.parse().ok()?;
    if tp.next().is_some() || hour >= 24 || min >= 60 || sec > 60 {
        return None;
    }
    // Howard Hinnant days-from-civil algorithm with checked arithmetic (year in 1970..=9999).
    let y = year.checked_sub(if month <= 2 { 1 } else { 0 })?;
    let era = y.div_euclid(400);
    let yoe = u64::try_from(y.checked_sub(era.checked_mul(400)?)?).ok()?;
    let m_adj = if month > 2 { month - 3 } else { month + 9 } as u64;
    let doy = (153u64.checked_mul(m_adj)?.checked_add(2)? / 5)
        .checked_add(day as u64)?
        .checked_sub(1)?;
    let doe = yoe
        .checked_mul(365)?
        .checked_add(yoe / 4)?
        .checked_sub(yoe / 100)?
        .checked_add(doy)?;
    let days = era
        .checked_mul(146_097)?
        .checked_add(i64::try_from(doe).ok()?)?
        .checked_sub(719_468)?;
    if days < 0 {
        return None;
    }
    let secs = (days as u64)
        .checked_mul(86_400)?
        .checked_add(hour * 3600 + min * 60 + sec.min(59))?;
    Some(secs)
}

/// Extract text inside `<tag>...</tag>` from an AWS STS XML response body.
fn extract_xml_tag_value(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let rest = &xml[start..];
    let end = rest.find(&close)?;
    let raw = rest[..end].trim();
    Some(
        raw.replace("&amp;", "&")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&apos;", "'"),
    )
}

fn kms_http_post(
    ep: &ParsedEndpoint,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
    tls_cfg: Option<&TlsClientConfig>,
    timeout_secs: u64,
) -> Result<(u16, Vec<u8>)> {
    kms_http_request_inner("POST", ep, path, None, headers, body, tls_cfg, timeout_secs, false)
}

fn kms_http_post_with_query(
    ep: &ParsedEndpoint,
    path: &str,
    query: Option<&str>,
    headers: &[(&str, &str)],
    body: &[u8],
    tls_cfg: Option<&TlsClientConfig>,
    timeout_secs: u64,
) -> Result<(u16, Vec<u8>)> {
    kms_http_request_inner("POST", ep, path, query, headers, body, tls_cfg, timeout_secs, false)
}

fn kms_http_get(
    ep: &ParsedEndpoint,
    path: &str,
    query: Option<&str>,
    headers: &[(&str, &str)],
    tls_cfg: Option<&TlsClientConfig>,
    timeout_secs: u64,
) -> Result<(u16, Vec<u8>)> {
    kms_http_request_inner("GET", ep, path, query, headers, &[], tls_cfg, timeout_secs, false)
}

#[allow(clippy::too_many_arguments)]
fn imds_http_request(
    method: &str,
    ep: &ParsedEndpoint,
    path: &str,
    query: Option<&str>,
    headers: &[(&str, &str)],
    body: &[u8],
    tls_cfg: Option<&TlsClientConfig>,
    timeout_secs: u64,
) -> Result<(u16, Vec<u8>)> {
    kms_http_request_inner(method, ep, path, query, headers, body, tls_cfg, timeout_secs, true)
}

#[allow(clippy::too_many_arguments)]
fn kms_http_request_inner(
    method: &str,
    ep: &ParsedEndpoint,
    path: &str,
    query: Option<&str>,
    headers: &[(&str, &str)],
    body: &[u8],
    tls_cfg: Option<&TlsClientConfig>,
    timeout_secs: u64,
    allow_imds_link_local: bool,
) -> Result<(u16, Vec<u8>)> {
    use std::net::ToSocketAddrs;

    if !ep.use_tls {
        let host_allowed =
            is_loopback_host(&ep.host) || (allow_imds_link_local && is_imds_host(&ep.host));
        if !host_allowed {
            return Err(DbError::InvalidArgument(format!(
                "refusing plaintext HTTP KMS call to non-loopback host '{}'; use https://",
                ep.host
            )));
        }
    }
    let full_path = if ep.base_path.is_empty() {
        path.to_string()
    } else {
        format!("{}{}", ep.base_path, path)
    };
    if !full_path.starts_with('/')
        || full_path.bytes().any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'?' | b'#' | b'\\'))
        || full_path.split('/').any(|seg| seg == "..")
    {
        return Err(DbError::InvalidArgument(
            "invalid KMS HTTP request path".into(),
        ));
    }
    let request_target = if let Some(q) = query {
        validate_http_query(q)?;
        format!("{full_path}?{q}")
    } else {
        full_path
    };
    for (k, v) in headers {
        validate_http_header_value("header name", k)?;
        if k.contains(':') || k.is_empty() || k.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(DbError::InvalidArgument("invalid KMS HTTP header name".into()));
        }
        validate_http_header_value("header value", v)?;
    }
    let connect_addr = if ep.host.contains(':') {
        format!("[{}]:{}", ep.host, ep.port)
    } else {
        format!("{}:{}", ep.host, ep.port)
    };
    let dur = Duration::from_secs(timeout_secs.max(1));
    let deadline = safe_instant_after(Instant::now(), dur);
    let addrs: Vec<_> = connect_addr
        .to_socket_addrs()
        .map_err(|e| DbError::Http(format!("KMS DNS resolve for {connect_addr} failed: {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(DbError::Http(format!(
            "KMS DNS resolve returned no addresses for {connect_addr}"
        )));
    }
    let ip_plaintext_allowed = |ip: std::net::IpAddr| -> bool {
        ip.is_loopback() || (allow_imds_link_local && is_link_local_imds_ip(ip))
    };
    if !ep.use_tls && addrs.iter().any(|sa| !ip_plaintext_allowed(sa.ip())) {
        return Err(DbError::InvalidArgument(format!(
            "refusing plaintext HTTP KMS call: '{}' resolved to disallowed non-loopback address; use https://",
            ep.host
        )));
    }
    let mut tcp_opt = None;
    let mut last_err = None;
    for sock_addr in addrs {
        if !ep.use_tls && !ip_plaintext_allowed(sock_addr.ip()) {
            return Err(DbError::InvalidArgument(format!(
                "refusing plaintext HTTP KMS connection to disallowed address {sock_addr}; use https://"
            )));
        }
        let rem = deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_millis(1));
        match TcpStream::connect_timeout(&sock_addr, rem) {
            Ok(s) => {
                tcp_opt = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
        if Instant::now() >= deadline {
            break;
        }
    }
    let tcp = tcp_opt.ok_or_else(|| {
        DbError::Http(format!(
            "KMS TCP connect to {connect_addr} failed: {}",
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "timeout".into())
        ))
    })?;
    let _ = tcp.set_read_timeout(Some(dur));
    let _ = tcp.set_write_timeout(Some(dur));

    let mut stream = if ep.use_tls {
        let tls = match tls_cfg {
            Some(t) => t.clone(),
            None => TlsClientConfig::from_pem_files(None, None, None)?,
        };
        tls.connect_with_deadline(&ep.host, tcp, deadline)?
    } else {
        MaybeTlsStream::Plain(tcp)
    };

    let host_header = if (ep.use_tls && ep.port == 443) || (!ep.use_tls && ep.port == 80) {
        ep.host.clone()
    } else {
        connect_addr
    };
    validate_http_header_value("Host header", &host_header)?;
    let mut req = format!("{method} {request_target} HTTP/1.1\r\nHost: {host_header}\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if method != "GET" || !body.is_empty() {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("Connection: close\r\n\r\n");
    let hdr_write_res = stream
        .write_all(req.as_bytes())
        .map_err(|e| DbError::Http(format!("KMS HTTP header write failed: {e}")));
    // SAFETY: replacing UTF-8 request headers (which may carry KMS bearer/Vault tokens)
    // with zero bytes preserves valid UTF-8 before drop.
    unsafe { zeroize_bytes(req.as_bytes_mut()) };
    hdr_write_res?;
    if !body.is_empty() {
        stream
            .write_all(body)
            .map_err(|e| DbError::Http(format!("KMS HTTP body write failed: {e}")))?;
    }
    stream
        .flush()
        .map_err(|e| DbError::Http(format!("KMS HTTP flush failed: {e}")))?;

    let mut raw = Vec::new();
    let parse_res: Result<(u16, Vec<u8>)> = (|| {
        (&mut stream)
            .take((MAX_KMS_HTTP_RESPONSE_BYTES + 1) as u64)
            .read_to_end(&mut raw)
            .map_err(|e| DbError::Http(format!("KMS HTTP read failed: {e}")))?;
        if raw.len() > MAX_KMS_HTTP_RESPONSE_BYTES {
            return Err(DbError::PayloadTooLarge(format!(
                "KMS HTTP response exceeded {MAX_KMS_HTTP_RESPONSE_BYTES}-byte limit"
            )));
        }

        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| {
                DbError::Http("malformed KMS HTTP response (missing header separator)".into())
            })?;
        let head = String::from_utf8_lossy(&raw[..split]);
        let status: u16 = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .ok_or_else(|| DbError::Http("malformed KMS HTTP status line".into()))?;
        let is_chunked = head
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked");
        let resp_body = if is_chunked {
            decode_http_chunked(&raw[split + 4..])?
        } else {
            raw[split + 4..].to_vec()
        };
        Ok((status, resp_body))
    })();
    zeroize_bytes(&mut raw);
    parse_res
}

fn decode_http_chunked(mut rest: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") {
        let size_line = std::str::from_utf8(&rest[..pos])
            .map_err(|_| DbError::Http("invalid UTF-8 in chunked size".into()))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let sz = usize::from_str_radix(size_line, 16)
            .map_err(|_| DbError::Http(format!("invalid chunk size '{size_line}'")))?;
        rest = &rest[pos + 2..];
        if sz == 0 {
            break;
        }
        let need = sz
            .checked_add(2)
            .ok_or_else(|| DbError::Http("chunk size overflow in KMS response".into()))?;
        if rest.len() < need {
            return Err(DbError::Http("truncated chunked KMS response".into()));
        }
        if &rest[sz..need] != b"\r\n" {
            return Err(DbError::Http(
                "malformed chunk terminator in KMS response".into(),
            ));
        }
        if out.len().saturating_add(sz) > MAX_KMS_HTTP_RESPONSE_BYTES {
            return Err(DbError::PayloadTooLarge(format!(
                "chunked KMS response exceeded {MAX_KMS_HTTP_RESPONSE_BYTES}-byte limit"
            )));
        }
        out.extend_from_slice(&rest[..sz]);
        rest = &rest[need..];
    }
    Ok(out)
}

/// Real HTTP/TLS HashiCorp Vault Transit Engine KMS provider (Enterprise & HCP Vault)
/// supporting `/v1/{mount}/encrypt/{key}`, `/v1/{mount}/decrypt/{key}`,
/// `/v1/{mount}/datakey/plaintext/{key}`, `/v1/{mount}/keys/{key}/rotate`,
/// `X-Vault-Token`, `X-Vault-Namespace`, and per-tenant/per-column derived `context`.
#[derive(Clone)]
pub struct VaultTransitKmsProvider {
    endpoint: ParsedEndpoint,
    token: String,
    mount: String,
    namespace: Option<String>,
    context_b64: Option<String>,
    use_remote_datakey: bool,
    tls: Option<TlsClientConfig>,
    timeout_secs: u64,
}

impl Drop for VaultTransitKmsProvider {
    fn drop(&mut self) {
        zeroize_string(&mut self.token);
    }
}

impl VaultTransitKmsProvider {
    pub fn new(addr: &str, token: impl Into<String>) -> Result<Self> {
        let token = token.into();
        if token.trim().is_empty() {
            return Err(DbError::InvalidArgument(
                "Vault Transit KMS requires non-empty token".into(),
            ));
        }
        validate_http_header_value("Vault token", &token)?;
        Ok(Self {
            endpoint: parse_kms_endpoint(addr)?,
            token,
            mount: "transit".into(),
            namespace: None,
            context_b64: None,
            use_remote_datakey: false,
            tls: None,
            timeout_secs: 15,
        })
    }

    pub fn with_mount(mut self, mount: impl Into<String>) -> Self {
        let m = mount.into();
        if !m.trim().is_empty() {
            self.mount = m.trim_matches('/').to_string();
        }
        self
    }

    /// Configure HashiCorp Vault Enterprise / HCP Vault `X-Vault-Namespace` header.
    pub fn with_namespace(mut self, ns: Option<String>) -> Self {
        self.namespace = ns.filter(|s| !s.trim().is_empty());
        self
    }

    /// Enable HashiCorp Vault Transit key derivation (`derived=true`) by attaching a per-tenant
    /// or per-column `context` (automatically base64-encoded for Vault Transit API calls).
    pub fn with_derived_context(mut self, context: &[u8]) -> Self {
        if context.is_empty() {
            self.context_b64 = None;
        } else {
            self.context_b64 = Some(base64_encode(context));
        }
        self
    }

    /// Configure pre-encoded Base64 `context` for Vault Transit derived keys.
    pub fn with_derived_context_b64(mut self, context_b64: Option<String>) -> Self {
        self.context_b64 = context_b64.filter(|s| !s.trim().is_empty());
        self
    }

    /// When enabled, `KmsProvider::generate_data_key` delegates directly to Vault's
    /// `POST /v1/<mount>/datakey/plaintext/<key_id>` endpoint instead of local DEK + `/encrypt/`.
    pub fn with_remote_datakey(mut self, enabled: bool) -> Self {
        self.use_remote_datakey = enabled;
        self
    }

    pub fn with_tls(mut self, tls: Option<TlsClientConfig>) -> Self {
        self.tls = tls;
        self
    }

    pub fn with_timeout_secs(mut self, secs: u64) -> Self {
        self.timeout_secs = secs.max(1);
        self
    }

    /// Generate a fresh 256-bit DEK directly inside HashiCorp Vault Transit via
    /// `POST /v1/<mount>/datakey/plaintext/<key_id>`.
    /// Returns `(wrapped_ciphertext_bytes, plaintext_dek_32)` and volatile-zeroizes temporary buffers!
    pub fn generate_data_key(&self, key_id: &str) -> Result<(Vec<u8>, [u8; 32])> {
        validate_kms_path_segment("Vault mount", &self.mount, true)?;
        let clean_key = key_id.trim_matches('/');
        validate_kms_path_segment("Vault key_id", clean_key, false)?;

        let mut req_obj = BTreeMap::new();
        req_obj.insert("bits".into(), JsonValue::Int(256));
        if let Some(ref ctx) = self.context_b64 {
            req_obj.insert("context".into(), JsonValue::String(ctx.clone()));
        }
        let body = JsonValue::Object(req_obj).to_canonical_string();
        let path = format!("/v1/{}/datakey/plaintext/{clean_key}", self.mount);
        let mut hdrs: Vec<(&str, &str)> = vec![
            ("Content-Type", "application/json"),
            ("X-Vault-Token", self.token.as_str()),
        ];
        if let Some(ref ns) = self.namespace {
            hdrs.push(("X-Vault-Namespace", ns.as_str()));
        }
        let (status, mut resp_bytes) = kms_http_post(
            &self.endpoint,
            &path,
            &hdrs,
            body.as_bytes(),
            self.tls.as_ref(),
            self.timeout_secs,
        )?;
        let parse_res = (|| -> Result<(Vec<u8>, [u8; 32])> {
            let resp_str = String::from_utf8_lossy(&resp_bytes);
            if !(200..300).contains(&status) {
                return Err(DbError::Http(format!(
                    "Vault Transit datakey failed (HTTP {status}): {}",
                    resp_str.chars().take(256).collect::<String>()
                )));
            }
            let parsed = ZeroizingJsonValue(json::parse(&resp_str)?);
            let ciphertext = parsed
                .0
                .get("data")
                .and_then(|d| d.get("ciphertext"))
                .and_then(|c| c.as_str())
                .ok_or_else(|| {
                    DbError::Http("Vault Transit datakey response missing data.ciphertext".into())
                })?;
            let pt_b64 = parsed
                .0
                .get("data")
                .and_then(|d| d.get("plaintext"))
                .and_then(|p| p.as_str())
                .ok_or_else(|| {
                    DbError::Http("Vault Transit datakey response missing data.plaintext".into())
                })?;
            let mut pt_vec = base64_decode(pt_b64)?;
            if pt_vec.len() != 32 {
                zeroize_bytes(&mut pt_vec);
                return Err(DbError::Corruption(format!(
                    "Vault Transit datakey plaintext invalid length: expected 32, got {}",
                    pt_vec.len()
                )));
            }
            let mut dek = [0u8; 32];
            dek.copy_from_slice(&pt_vec);
            zeroize_bytes(&mut pt_vec);
            Ok((ciphertext.as_bytes().to_vec(), dek))
        })();
        zeroize_bytes(&mut resp_bytes);
        parse_res
    }

    /// Rotate the remote Vault Transit encryption key via `POST /v1/<mount>/keys/<key_id>/rotate`.
    pub fn rotate_remote_key(&self, key_id: &str) -> Result<()> {
        validate_kms_path_segment("Vault mount", &self.mount, true)?;
        let clean_key = key_id.trim_matches('/');
        validate_kms_path_segment("Vault key_id", clean_key, false)?;
        let path = format!("/v1/{}/keys/{clean_key}/rotate", self.mount);
        let mut hdrs: Vec<(&str, &str)> = vec![
            ("Content-Type", "application/json"),
            ("X-Vault-Token", self.token.as_str()),
        ];
        if let Some(ref ns) = self.namespace {
            hdrs.push(("X-Vault-Namespace", ns.as_str()));
        }
        let (status, resp_bytes) = kms_http_post(
            &self.endpoint,
            &path,
            &hdrs,
            b"{}",
            self.tls.as_ref(),
            self.timeout_secs,
        )?;
        if !(200..300).contains(&status) {
            let resp_str = String::from_utf8_lossy(&resp_bytes);
            return Err(DbError::Http(format!(
                "Vault Transit key rotation failed (HTTP {status}): {}",
                resp_str.chars().take(256).collect::<String>()
            )));
        }
        Ok(())
    }
}

impl KmsProvider for VaultTransitKmsProvider {
    fn provider_name(&self) -> &str {
        "vault_transit"
    }

    fn cache_scope(&self) -> String {
        let ns = self.namespace.as_deref().unwrap_or("");
        format!(
            "vault_transit:{}:{}:{}",
            self.endpoint.scope_id(),
            self.mount,
            ns
        )
    }

    fn generate_data_key(&self, key_id: &str) -> Result<(Vec<u8>, Vec<u8>)> {
        if self.use_remote_datakey {
            let (wrapped, mut dek) = VaultTransitKmsProvider::generate_data_key(self, key_id)?;
            let dek_vec = dek.to_vec();
            zeroize_bytes(&mut dek);
            return Ok((dek_vec, wrapped));
        }
        validate_kms_path_segment("Vault mount", &self.mount, true)?;
        let clean_key = key_id.trim_matches('/');
        validate_kms_path_segment("Vault key_id", clean_key, false)?;
        let mut dek = generate_random_key()?;
        let mut req_obj = BTreeMap::new();
        req_obj.insert("plaintext".into(), JsonValue::String(base64_encode(&dek)));
        if let Some(ref ctx) = self.context_b64 {
            req_obj.insert("context".into(), JsonValue::String(ctx.clone()));
        }
        let req_val = ZeroizingJsonValue(JsonValue::Object(req_obj));
        let mut body_bytes = req_val.0.to_canonical_string().into_bytes();
        drop(req_val);
        let path = format!("/v1/{}/encrypt/{clean_key}", self.mount);
        let mut hdrs: Vec<(&str, &str)> = vec![
            ("Content-Type", "application/json"),
            ("X-Vault-Token", self.token.as_str()),
        ];
        if let Some(ref ns) = self.namespace {
            hdrs.push(("X-Vault-Namespace", ns.as_str()));
        }
        let http_res = kms_http_post(
            &self.endpoint,
            &path,
            &hdrs,
            &body_bytes,
            self.tls.as_ref(),
            self.timeout_secs,
        );
        zeroize_bytes(&mut body_bytes);
        let (status, mut resp_bytes) = match http_res {
            Ok(v) => v,
            Err(e) => {
                zeroize_bytes(&mut dek);
                return Err(e);
            }
        };
        let ct_res = (|| -> Result<Vec<u8>> {
            let resp_str = String::from_utf8_lossy(&resp_bytes);
            if !(200..300).contains(&status) {
                return Err(DbError::Http(format!(
                    "Vault Transit encrypt failed (HTTP {status}): {}",
                    resp_str.chars().take(256).collect::<String>()
                )));
            }
            let parsed = ZeroizingJsonValue(json::parse(&resp_str)?);
            parsed
                .0
                .get("data")
                .and_then(|d| d.get("ciphertext"))
                .and_then(|c| c.as_str())
                .map(|c| c.as_bytes().to_vec())
                .ok_or_else(|| {
                    DbError::Http("Vault Transit encrypt response missing data.ciphertext".into())
                })
        })();
        zeroize_bytes(&mut resp_bytes);
        let ciphertext = match ct_res {
            Ok(c) => c,
            Err(e) => {
                zeroize_bytes(&mut dek);
                return Err(e);
            }
        };
        let dek_vec = dek.to_vec();
        zeroize_bytes(&mut dek);
        Ok((dek_vec, ciphertext))
    }

    fn decrypt_data_key(&self, key_id: &str, wrapped: &[u8]) -> Result<Vec<u8>> {
        validate_kms_path_segment("Vault mount", &self.mount, true)?;
        let clean_key = key_id.trim_matches('/');
        validate_kms_path_segment("Vault key_id", clean_key, false)?;
        let ct_str = std::str::from_utf8(wrapped)
            .map_err(|_| DbError::Corruption("Vault wrapped ciphertext is not valid UTF-8".into()))?;
        let mut req_obj = BTreeMap::new();
        req_obj.insert("ciphertext".into(), JsonValue::String(ct_str.to_string()));
        if let Some(ref ctx) = self.context_b64 {
            req_obj.insert("context".into(), JsonValue::String(ctx.clone()));
        }
        let body = JsonValue::Object(req_obj).to_canonical_string();
        let path = format!("/v1/{}/decrypt/{clean_key}", self.mount);
        let mut hdrs: Vec<(&str, &str)> = vec![
            ("Content-Type", "application/json"),
            ("X-Vault-Token", self.token.as_str()),
        ];
        if let Some(ref ns) = self.namespace {
            hdrs.push(("X-Vault-Namespace", ns.as_str()));
        }
        let (status, mut resp_bytes) = kms_http_post(
            &self.endpoint,
            &path,
            &hdrs,
            body.as_bytes(),
            self.tls.as_ref(),
            self.timeout_secs,
        )?;
        let res = (|| -> Result<Vec<u8>> {
            let resp_str = String::from_utf8_lossy(&resp_bytes);
            if !(200..300).contains(&status) {
                return Err(DbError::Http(format!(
                    "Vault Transit decrypt failed (HTTP {status}): {}",
                    resp_str.chars().take(256).collect::<String>()
                )));
            }
            let parsed = ZeroizingJsonValue(json::parse(&resp_str)?);
            let pt_b64 = parsed
                .0
                .get("data")
                .and_then(|d| d.get("plaintext"))
                .and_then(|p| p.as_str())
                .ok_or_else(|| {
                    DbError::Http("Vault Transit decrypt response missing data.plaintext".into())
                })?;
            let mut pt = base64_decode(pt_b64)?;
            if pt.len() != 32 {
                zeroize_bytes(&mut pt);
                return Err(DbError::Corruption(format!(
                    "Vault unwrapped DEK invalid length: expected 32, got {}",
                    pt.len()
                )));
            }
            Ok(pt)
        })();
        zeroize_bytes(&mut resp_bytes);
        res
    }
}

/// Real HTTP/TLS HashiCorp Vault KV v2 Secrets Engine KMS provider
/// (`/v1/{mount}/data/{secret_path}` with `X-Vault-Token` & optional `X-Vault-Namespace`).
///
/// Stores versioned 256-bit master KEKs in Vault KV v2 and wraps/unwraps DEKs using HKDF-SHA512 +
/// NIST AES-256-GCM bound to the KV v2 secret version (`?version=<v>`), enabling zero-downtime
/// master key rotation in Vault KV v2 without re-encrypting historical DEK envelopes!
#[derive(Clone)]
pub struct VaultKv2KmsProvider {
    endpoint: ParsedEndpoint,
    token: String,
    mount: String,
    secret_path: String,
    namespace: Option<String>,
    tls: Option<TlsClientConfig>,
    timeout_secs: u64,
}

impl Drop for VaultKv2KmsProvider {
    fn drop(&mut self) {
        zeroize_string(&mut self.token);
    }
}

impl VaultKv2KmsProvider {
    pub fn new(
        addr: &str,
        token: impl Into<String>,
        secret_path: impl Into<String>,
    ) -> Result<Self> {
        let token = token.into();
        if token.trim().is_empty() {
            return Err(DbError::InvalidArgument(
                "Vault KV v2 KMS requires non-empty token".into(),
            ));
        }
        validate_http_header_value("Vault token", &token)?;
        let raw_secret = secret_path.into();
        let clean_secret = raw_secret.trim_matches('/').to_string();
        validate_kms_path_segment("Vault KV v2 secret_path", &clean_secret, true)?;
        Ok(Self {
            endpoint: parse_kms_endpoint(addr)?,
            token,
            mount: "secret".into(),
            secret_path: clean_secret,
            namespace: None,
            tls: None,
            timeout_secs: 15,
        })
    }

    pub fn with_mount(mut self, mount: impl Into<String>) -> Self {
        let m = mount.into();
        if !m.trim().is_empty() {
            self.mount = m.trim_matches('/').to_string();
        }
        self
    }

    pub fn with_namespace(mut self, ns: Option<String>) -> Self {
        self.namespace = ns.filter(|s| !s.trim().is_empty());
        self
    }

    pub fn with_tls(mut self, tls: Option<TlsClientConfig>) -> Self {
        self.tls = tls;
        self
    }

    pub fn with_timeout_secs(mut self, secs: u64) -> Self {
        self.timeout_secs = secs.max(1);
        self
    }

    fn derive_kv2_kek(master_key: &[u8; 32], key_id: &str, version: u32) -> [u8; 32] {
        let mut info = Vec::with_capacity(key_id.len() + 8);
        info.extend_from_slice(&version.to_le_bytes());
        info.extend_from_slice(key_id.as_bytes());
        hkdf_sha512_derive_256(master_key, b"trajectdb-vault-kv2-kek-v1", &info)
    }

    /// Write a new 256-bit master KEK version to Vault KV v2 (`POST /v1/<mount>/data/<secret_path>`).
    /// Returns the Vault KV v2 secret version number (`>= 1`).
    pub fn write_master_key(&self, master_key: &[u8; 32]) -> Result<u32> {
        validate_kms_path_segment("Vault KV v2 mount", &self.mount, true)?;
        validate_kms_path_segment("Vault KV v2 secret_path", &self.secret_path, true)?;
        let mut inner = BTreeMap::new();
        inner.insert(
            "master_key_b64".into(),
            JsonValue::String(base64_encode(master_key)),
        );
        let mut req_obj = BTreeMap::new();
        req_obj.insert("data".into(), JsonValue::Object(inner));
        let req_val = ZeroizingJsonValue(JsonValue::Object(req_obj));
        let mut body_bytes = req_val.0.to_canonical_string().into_bytes();
        drop(req_val);
        let path = format!("/v1/{}/data/{}", self.mount, self.secret_path);
        let mut hdrs: Vec<(&str, &str)> = vec![
            ("Content-Type", "application/json"),
            ("X-Vault-Token", self.token.as_str()),
        ];
        if let Some(ref ns) = self.namespace {
            hdrs.push(("X-Vault-Namespace", ns.as_str()));
        }
        let http_res = kms_http_post(
            &self.endpoint,
            &path,
            &hdrs,
            &body_bytes,
            self.tls.as_ref(),
            self.timeout_secs,
        );
        zeroize_bytes(&mut body_bytes);
        let (status, mut resp_bytes) = http_res?;
        let ver_res = (|| -> Result<u32> {
            let resp_str = String::from_utf8_lossy(&resp_bytes);
            if !(200..300).contains(&status) {
                return Err(DbError::Http(format!(
                    "Vault KV v2 write failed (HTTP {status}): {}",
                    resp_str.chars().take(256).collect::<String>()
                )));
            }
            let parsed = ZeroizingJsonValue(json::parse(&resp_str)?);
            let ver = parsed
                .0
                .get("data")
                .and_then(|d| d.get("version"))
                .and_then(|v| v.as_u64())
                .unwrap_or(1) as u32;
            Ok(ver.max(1))
        })();
        zeroize_bytes(&mut resp_bytes);
        ver_res
    }

    /// Read a 256-bit master KEK from Vault KV v2 (`GET /v1/<mount>/data/<secret_path>[?version=<v>]`).
    pub fn read_master_key(&self, version: Option<u32>) -> Result<(u32, [u8; 32])> {
        validate_kms_path_segment("Vault KV v2 mount", &self.mount, true)?;
        validate_kms_path_segment("Vault KV v2 secret_path", &self.secret_path, true)?;
        let path = format!("/v1/{}/data/{}", self.mount, self.secret_path);
        let query_owned = version.map(|v| format!("version={v}"));
        let mut hdrs: Vec<(&str, &str)> = vec![("X-Vault-Token", self.token.as_str())];
        if let Some(ref ns) = self.namespace {
            hdrs.push(("X-Vault-Namespace", ns.as_str()));
        }
        let (status, mut resp_bytes) = kms_http_get(
            &self.endpoint,
            &path,
            query_owned.as_deref(),
            &hdrs,
            self.tls.as_ref(),
            self.timeout_secs,
        )?;
        let res = (|| -> Result<(u32, [u8; 32])> {
            let resp_str = String::from_utf8_lossy(&resp_bytes);
            if status == 404 {
                return Err(DbError::NotFound(format!(
                    "Vault KV v2 secret '{}/{}' not found",
                    self.mount, self.secret_path
                )));
            }
            if !(200..300).contains(&status) {
                return Err(DbError::Http(format!(
                    "Vault KV v2 read failed (HTTP {status}): {}",
                    resp_str.chars().take(256).collect::<String>()
                )));
            }
            let parsed = ZeroizingJsonValue(json::parse(&resp_str)?);
            let outer_data = parsed
                .0
                .get("data")
                .ok_or_else(|| DbError::Http("Vault KV v2 response missing 'data'".into()))?;
            let secret_data = outer_data
                .get("data")
                .ok_or_else(|| DbError::Http("Vault KV v2 response missing 'data.data'".into()))?;
            let ver = outer_data
                .get("metadata")
                .and_then(|m| m.get("version"))
                .and_then(|v| v.as_u64())
                .map(|v| v as u32)
                .or(version)
                .unwrap_or(1)
                .max(1);
            let mut raw = if let Some(b64) = secret_data
                .get("master_key_b64")
                .or_else(|| secret_data.get("key_b64"))
                .and_then(|v| v.as_str())
            {
                base64_decode(b64.trim())?
            } else if let Some(hex) = secret_data
                .get("master_key_hex")
                .or_else(|| secret_data.get("key"))
                .and_then(|v| v.as_str())
            {
                hex_decode(hex.trim())?
            } else {
                return Err(DbError::Http(
                    "Vault KV v2 secret missing 'master_key_b64' or 'master_key_hex'".into(),
                ));
            };
            if raw.len() != 32 {
                zeroize_bytes(&mut raw);
                return Err(DbError::Corruption(format!(
                    "Vault KV v2 master key invalid length: expected 32, got {}",
                    raw.len()
                )));
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(&raw);
            zeroize_bytes(&mut raw);
            Ok((ver, key))
        })();
        zeroize_bytes(&mut resp_bytes);
        res
    }

    /// Read the active KV v2 master key, or initialize one automatically if the path returns HTTP 404.
    pub fn ensure_master_key(&self) -> Result<(u32, [u8; 32])> {
        match self.read_master_key(None) {
            Ok(v) => Ok(v),
            Err(DbError::NotFound(_)) => {
                let mut key = generate_random_key()?;
                match self.write_master_key(&key) {
                    Ok(ver) => Ok((ver, key)),
                    Err(e) => {
                        zeroize_bytes(&mut key);
                        Err(e)
                    }
                }
            }
            Err(e) => Err(e),
        }
    }
}

impl KmsProvider for VaultKv2KmsProvider {
    fn provider_name(&self) -> &str {
        "vault_kv2"
    }

    fn cache_scope(&self) -> String {
        let ns = self.namespace.as_deref().unwrap_or("");
        format!(
            "vault_kv2:{}:{}:{}:{}",
            self.endpoint.scope_id(),
            self.mount,
            self.secret_path,
            ns
        )
    }

    fn generate_data_key(&self, key_id: &str) -> Result<(Vec<u8>, Vec<u8>)> {
        let (ver, mut master) = self.ensure_master_key()?;
        let mut kek = Self::derive_kv2_kek(&master, key_id, ver);
        zeroize_bytes(&mut master);
        let mut dek = generate_random_key()?;
        let wrapped_res = encrypt_aead_with_kid(ver, &kek, key_id.as_bytes(), &dek);
        zeroize_bytes(&mut kek);
        let wrapped = match wrapped_res {
            Ok(w) => w,
            Err(e) => {
                zeroize_bytes(&mut dek);
                return Err(e);
            }
        };
        let dek_vec = dek.to_vec();
        zeroize_bytes(&mut dek);
        Ok((dek_vec, wrapped))
    }

    fn decrypt_data_key(&self, key_id: &str, wrapped: &[u8]) -> Result<Vec<u8>> {
        let ver = envelope_key_id(wrapped)
            .filter(|&v| v >= 1)
            .ok_or_else(|| DbError::Corruption("invalid Vault KV v2 wrapped DEK envelope".into()))?;
        let (_, mut master) = self.read_master_key(Some(ver))?;
        let mut kek = Self::derive_kv2_kek(&master, key_id, ver);
        zeroize_bytes(&mut master);
        let pt_res = decrypt_aead(&kek, key_id.as_bytes(), wrapped);
        zeroize_bytes(&mut kek);
        let mut pt = pt_res?;
        if pt.len() != 32 {
            zeroize_bytes(&mut pt);
            return Err(DbError::Corruption(format!(
                "Vault KV v2 unwrapped DEK invalid length: expected 32, got {}",
                pt.len()
            )));
        }
        Ok(pt)
    }
}

/// Zero-Single-Point-of-Trust Multi-Vault / Multi-Cloud Quorum Split-Key KMS Provider (`TQSK1`).
///
/// Splits every 256-bit DEK into `N` (`N >= 2`) information-theoretic secret shares:
/// `S_1, ..., S_{N-1} <- OS CSPRNG`, `S_N = DEK XOR S_1 XOR ... XOR S_{N-1}`.
/// Each share `S_i` is wrapped independently under a distinct `KmsProvider` (e.g., Share 1 in
/// HashiCorp Vault Transit + Share 2 in AWS KMS / GCP KMS / Apple Keychain / Local HSM).
/// Unwrapping requires ALL `N` providers to unwrap their respective shares and XORs them back in
/// constant time, volatile-zeroizing every share immediately. Compromising ANY `N - 1` providers
/// yields mathematically 0 bits of information about the DEK!
pub struct QuorumSplitKmsProvider {
    members: Vec<(Arc<dyn KmsProvider>, Option<String>)>,
}

impl QuorumSplitKmsProvider {
    /// Construct an `N`-of-`N` quorum split KMS provider from `N >= 2` independent providers.
    pub fn new(providers: Vec<Arc<dyn KmsProvider>>) -> Result<Self> {
        Self::with_key_ids(providers.into_iter().map(|p| (p, None)).collect())
    }

    /// Construct an `N`-of-`N` quorum split KMS provider with optional per-provider key IDs.
    pub fn with_key_ids(members: Vec<(Arc<dyn KmsProvider>, Option<String>)>) -> Result<Self> {
        if members.len() < 2 {
            return Err(DbError::InvalidArgument(
                "QuorumSplitKmsProvider requires at least 2 independent KMS providers".into(),
            ));
        }
        Ok(Self { members })
    }

    pub fn quorum_size(&self) -> usize {
        self.members.len()
    }

    pub fn provider_names(&self) -> Vec<String> {
        self.members
            .iter()
            .map(|(p, _)| p.provider_name().to_string())
            .collect()
    }

    fn share_aad(idx: usize, key_id: &str) -> Vec<u8> {
        format!("trajectdb-quorum-share-v1:{idx}:{key_id}").into_bytes()
    }

    fn compute_envelope_mac(dek: &[u8; 32], key_id: &str, shares_canonical: &str) -> [u8; 32] {
        let mut h = Blake3Hasher::new();
        h.update(b"trajectdb-quorum-split-mac-v1\0");
        h.update(dek);
        h.update(&(key_id.len() as u64).to_le_bytes());
        h.update(key_id.as_bytes());
        h.update(&(shares_canonical.len() as u64).to_le_bytes());
        h.update(shares_canonical.as_bytes());
        h.finalize()
    }

    /// Split an explicit 256-bit `dek` across all `N` providers and seal the authenticated `TQSK1` envelope.
    pub fn wrap_dek(&self, key_id: &str, dek: &[u8; 32]) -> Result<Vec<u8>> {
        let n = self.members.len();
        let mut shares: Vec<[u8; 32]> = Vec::with_capacity(n);
        let mut last_share = *dek;
        for _ in 0..(n - 1) {
            let s = generate_random_key()?;
            for b in 0..32 {
                last_share[b] ^= s[b];
            }
            shares.push(s);
        }
        shares.push(last_share);

        let mut share_entries = Vec::with_capacity(n);
        let wrap_res: Result<()> = (|| {
            for (idx, ((provider, override_kid), share)) in
                self.members.iter().zip(shares.iter()).enumerate()
            {
                let eff_kid = override_kid.as_deref().unwrap_or(key_id);
                let (mut wrap_key_vec, wrapped_wrap_key) = provider.generate_data_key(eff_kid)?;
                if wrap_key_vec.len() != 32 {
                    zeroize_bytes(&mut wrap_key_vec);
                    return Err(DbError::Corruption(format!(
                        "quorum member {} ({}) returned {}-byte wrapping key (expected 32)",
                        idx,
                        provider.provider_name(),
                        wrap_key_vec.len()
                    )));
                }
                let mut wrap_key = [0u8; 32];
                wrap_key.copy_from_slice(&wrap_key_vec);
                zeroize_bytes(&mut wrap_key_vec);

                let aad = Self::share_aad(idx, eff_kid);
                let sealed_share_res = encrypt_aead_with_suite(
                    1,
                    CipherSuite::Aes256Gcm,
                    &wrap_key,
                    &aad,
                    share,
                );
                zeroize_bytes(&mut wrap_key);
                let sealed_share = sealed_share_res?;

                let mut sm = BTreeMap::new();
                sm.insert("idx".into(), JsonValue::Int(idx as i64));
                sm.insert(
                    "provider".into(),
                    JsonValue::String(provider.provider_name().to_string()),
                );
                sm.insert("key_id".into(), JsonValue::String(eff_kid.to_string()));
                sm.insert(
                    "wrapped_key_b64".into(),
                    JsonValue::String(base64_encode(&wrapped_wrap_key)),
                );
                sm.insert(
                    "sealed_share_b64".into(),
                    JsonValue::String(base64_encode(&sealed_share)),
                );
                share_entries.push(JsonValue::Object(sm));
            }
            Ok(())
        })();

        // Volatile-zeroize EVERY share immediately regardless of success or error!
        for s in &mut shares {
            zeroize_bytes(s);
        }
        zeroize_bytes(&mut last_share);
        wrap_res?;

        let shares_val = JsonValue::Array(share_entries);
        let shares_canonical = shares_val.to_canonical_string();
        let mac = Self::compute_envelope_mac(dek, key_id, &shares_canonical);

        let mut root = BTreeMap::new();
        root.insert("magic".into(), JsonValue::String("TQSK1".into()));
        root.insert("quorum".into(), JsonValue::Int(n as i64));
        root.insert("shares".into(), shares_val);
        root.insert("mac_hex".into(), JsonValue::String(hex_encode(&mac)));
        Ok(JsonValue::Object(root).to_canonical_string().into_bytes())
    }

    /// Unwrap a `TQSK1` envelope by querying ALL `N` providers and reconstructing the DEK via XOR.
    pub fn unwrap_dek(&self, key_id: &str, wrapped: &[u8]) -> Result<[u8; 32]> {
        let text = std::str::from_utf8(wrapped)
            .map_err(|_| DbError::Corruption("quorum split envelope is not valid UTF-8".into()))?;
        let parsed = json::parse(text)?;
        if parsed.get("magic").and_then(|v| v.as_str()) != Some("TQSK1") {
            return Err(DbError::Corruption(
                "invalid quorum split envelope magic (expected TQSK1)".into(),
            ));
        }
        let quorum = parsed
            .get("quorum")
            .and_then(|v| v.as_u64())
            .and_then(|v| usize::try_from(v).ok())
            .ok_or_else(|| {
                DbError::Corruption("quorum split envelope missing or invalid quorum".into())
            })?;
        let shares_val = parsed
            .get("shares")
            .ok_or_else(|| DbError::Corruption("quorum split envelope missing shares".into()))?;
        let shares_arr = shares_val.as_array().ok_or_else(|| {
            DbError::Corruption("quorum split envelope shares must be array".into())
        })?;
        if quorum != self.members.len() || shares_arr.len() != self.members.len() {
            return Err(DbError::PermissionDenied(format!(
                "quorum split unwrap failed: envelope requires {quorum} shares (found {}), but {} providers are configured",
                shares_arr.len(),
                self.members.len()
            )));
        }
        let mac_hex = parsed
            .get("mac_hex")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DbError::Corruption("quorum split envelope missing mac_hex".into()))?;
        let expected_mac = hex_decode(mac_hex)?;
        if expected_mac.len() != 32 {
            return Err(DbError::Corruption(
                "quorum split envelope mac_hex must be 32 bytes".into(),
            ));
        }

        let mut dek = [0u8; 32];
        let unwrap_res: Result<()> = (|| {
            for (idx, ((provider, override_kid), item)) in
                self.members.iter().zip(shares_arr.iter()).enumerate()
            {
                let item_idx = item
                    .get("idx")
                    .and_then(|v| v.as_u64())
                    .and_then(|v| usize::try_from(v).ok())
                    .ok_or_else(|| {
                        DbError::Corruption("quorum share missing or invalid idx".into())
                    })?;
                if item_idx != idx {
                    return Err(DbError::Corruption(format!(
                        "quorum share index mismatch: expected {idx}, got {item_idx}"
                    )));
                }
                let expected_kid = override_kid.as_deref().unwrap_or(key_id);
                if item.get("key_id").and_then(|v| v.as_str()) != Some(expected_kid) {
                    return Err(DbError::Corruption(format!(
                        "quorum share {idx} key_id mismatch: expected '{expected_kid}'"
                    )));
                }
                if item.get("provider").and_then(|v| v.as_str()) != Some(provider.provider_name()) {
                    return Err(DbError::Corruption(format!(
                        "quorum share {idx} provider mismatch: expected '{}'",
                        provider.provider_name()
                    )));
                }
                let wrapped_key_b64 = item
                    .get("wrapped_key_b64")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        DbError::Corruption("quorum share missing wrapped_key_b64".into())
                    })?;
                let sealed_share_b64 = item
                    .get("sealed_share_b64")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        DbError::Corruption("quorum share missing sealed_share_b64".into())
                    })?;
                let wrapped_wrap_key = base64_decode(wrapped_key_b64)?;
                let sealed_share = base64_decode(sealed_share_b64)?;

                let mut wrap_key_vec = provider.decrypt_data_key(expected_kid, &wrapped_wrap_key)?;
                if wrap_key_vec.len() != 32 {
                    zeroize_bytes(&mut wrap_key_vec);
                    return Err(DbError::Corruption(format!(
                        "quorum member {} unwrapped invalid key length {}",
                        idx,
                        wrap_key_vec.len()
                    )));
                }
                let mut wrap_key = [0u8; 32];
                wrap_key.copy_from_slice(&wrap_key_vec);
                zeroize_bytes(&mut wrap_key_vec);

                let aad = Self::share_aad(idx, expected_kid);
                let share_res = decrypt_aead(&wrap_key, &aad, &sealed_share);
                zeroize_bytes(&mut wrap_key);
                let mut share = share_res?;
                if share.len() != 32 {
                    zeroize_bytes(&mut share);
                    return Err(DbError::Corruption(format!(
                        "quorum share {idx} decrypted to invalid length {}",
                        share.len()
                    )));
                }
                // Constant-time XOR share into reconstructed DEK
                for b in 0..32 {
                    dek[b] ^= std::hint::black_box(share[b]);
                }
                zeroize_bytes(&mut share);
            }
            Ok(())
        })();

        if let Err(e) = unwrap_res {
            zeroize_bytes(&mut dek);
            return Err(e);
        }

        let shares_canonical = shares_val.to_canonical_string();
        let actual_mac = Self::compute_envelope_mac(&dek, key_id, &shares_canonical);
        if !ct_bytes_eq(&actual_mac, &expected_mac) {
            zeroize_bytes(&mut dek);
            return Err(DbError::Corruption(
                "quorum split KMS envelope MAC mismatch (share substitution or tampering)".into(),
            ));
        }
        Ok(dek)
    }
}

impl KmsProvider for QuorumSplitKmsProvider {
    fn provider_name(&self) -> &str {
        "quorum_split"
    }

    fn cache_scope(&self) -> String {
        let parts: Vec<String> = self
            .members
            .iter()
            .map(|(p, kid)| format!("{}({})", p.cache_scope(), kid.as_deref().unwrap_or("*")))
            .collect();
        format!("quorum_split:[{}]", parts.join(","))
    }

    fn generate_data_key(&self, key_id: &str) -> Result<(Vec<u8>, Vec<u8>)> {
        let mut dek = generate_random_key()?;
        let wrapped = match self.wrap_dek(key_id, &dek) {
            Ok(w) => w,
            Err(e) => {
                zeroize_bytes(&mut dek);
                return Err(e);
            }
        };
        let dek_vec = dek.to_vec();
        zeroize_bytes(&mut dek);
        Ok((dek_vec, wrapped))
    }

    fn decrypt_data_key(&self, key_id: &str, wrapped: &[u8]) -> Result<Vec<u8>> {
        let mut dek = self.unwrap_dek(key_id, wrapped)?;
        let out = dek.to_vec();
        zeroize_bytes(&mut dek);
        Ok(out)
    }
}

// ============================================================================
// B2. Apple Keychain KMS Provider & Data Protection Class Manager (Classes A/B/C)
// ============================================================================

fn validate_keychain_ident(label: &str, value: &str) -> Result<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(DbError::InvalidArgument(format!(
            "Apple Keychain {label} must be 1..=128 ASCII characters"
        )));
    }
    if trimmed.starts_with('-') {
        return Err(DbError::InvalidArgument(format!(
            "Apple Keychain {label} must not start with '-'"
        )));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
    {
        return Err(DbError::InvalidArgument(format!(
            "Apple Keychain {label} contains invalid character (only [A-Za-z0-9_.:-] allowed)"
        )));
    }
    Ok(trimmed.to_string())
}

#[cfg(target_os = "macos")]
const MACOS_SECURITY_BIN: &str = "/usr/bin/security";

#[cfg(target_os = "macos")]
fn validate_keychain_path(path: &Path) -> Result<PathBuf> {
    let raw = path.to_str().ok_or_else(|| {
        DbError::InvalidArgument("macOS keychain path must be valid UTF-8".into())
    })?;
    if raw.is_empty() {
        return Err(DbError::InvalidArgument(
            "macOS keychain path must not be empty".into(),
        ));
    }
    if raw.starts_with('-') {
        return Err(DbError::InvalidArgument(
            "macOS keychain path must not start with '-'".into(),
        ));
    }
    if raw.chars().any(|c| {
        c.is_whitespace() || c.is_control() || matches!(c, '\'' | '"' | '\\' | '\0')
    }) {
        return Err(DbError::InvalidArgument(
            "macOS keychain path contains forbidden whitespace, quote, backslash, or control character"
                .into(),
        ));
    }
    Ok(path.to_path_buf())
}

/// Binary header prefix for persisted portable Apple Keychain stores carrying KDF metadata:
/// `[b"TAKC2" (5B)][kdf_id: u8 (1 = pbkdf2-hmac-sha256)][iterations: u32 LE][salt_len: u8][salt][TAE3]`
const APPLE_KEYCHAIN_KDF_MAGIC: &[u8; 5] = b"TAKC2";
const APPLE_KEYCHAIN_KDF_ID_PBKDF2_SHA256: u8 = 1;

enum AppleKeychainBackend {
    /// Native macOS Keychain via hardcoded `/usr/bin/security` CLI (`Command::new("/usr/bin/security")`,
    /// interactive stdin secret delivery, ZERO shell interpolation, strictly validated identifiers & paths).
    #[cfg(target_os = "macos")]
    MacOsKeychain {
        service: String,
        keychain_path: Option<PathBuf>,
    },
    /// Portable software-backed Keychain store for Linux, headless CI, and non-interactive tests.
    Software {
        service: String,
        root_kek: [u8; 32],
        kdf_params: PasswordKdfParams,
        items: RwLock<HashMap<String, [u8; 32]>>,
        persist_path: Option<PathBuf>,
    },
}

impl Drop for AppleKeychainBackend {
    fn drop(&mut self) {
        match self {
            AppleKeychainBackend::Software {
                root_kek, items, ..
            } => {
                zeroize_bytes(root_kek);
                if let Ok(mut g) = items.write() {
                    for key in g.values_mut() {
                        zeroize_bytes(key);
                    }
                    g.clear();
                }
            }
            #[cfg(target_os = "macos")]
            AppleKeychainBackend::MacOsKeychain { .. } => {}
        }
    }
}

/// Apple Secure Enclave / macOS Keychain KMS provider with portable software fallback for Linux/CI.
///
/// - On macOS (`new_macos_keychain` / `new_macos_keychain_at`), interacts with the native macOS
///   Keychain through `std::process::Command::new("security").args([...])` with ZERO shell interpolation.
/// - On Linux / headless CI (`new_portable` / `new_portable_persisted`), provides an identical
///   HKDF-SHA512 + `CipherSuite::AppleDataProtectionHybrid` (`TAE3`) envelope wrapping API.
pub struct AppleKeychainKmsProvider {
    backend: AppleKeychainBackend,
}

impl AppleKeychainKmsProvider {
    /// Create a native macOS Keychain KMS provider backed by `/usr/bin/security` (macOS only).
    #[cfg(target_os = "macos")]
    pub fn new_macos_keychain(service: impl Into<String>) -> Result<Self> {
        let svc = validate_keychain_ident("service", &service.into())?;
        Ok(Self {
            backend: AppleKeychainBackend::MacOsKeychain {
                service: svc,
                keychain_path: None,
            },
        })
    }

    #[cfg(not(target_os = "macos"))]
    pub fn new_macos_keychain(_service: impl Into<String>) -> Result<Self> {
        Err(DbError::InvalidArgument(
            "native macOS Keychain requires macOS; use AppleKeychainKmsProvider::new_portable on Linux/CI"
                .into(),
        ))
    }

    /// Create a native macOS Keychain KMS provider targeting a specific `.keychain-db` path (macOS only).
    #[cfg(target_os = "macos")]
    pub fn new_macos_keychain_at(
        service: impl Into<String>,
        keychain_path: impl AsRef<Path>,
    ) -> Result<Self> {
        let svc = validate_keychain_ident("service", &service.into())?;
        let kp = validate_keychain_path(keychain_path.as_ref())?;
        Ok(Self {
            backend: AppleKeychainBackend::MacOsKeychain {
                service: svc,
                keychain_path: Some(kp),
            },
        })
    }

    #[cfg(not(target_os = "macos"))]
    pub fn new_macos_keychain_at(
        _service: impl Into<String>,
        _keychain_path: impl AsRef<Path>,
    ) -> Result<Self> {
        Err(DbError::InvalidArgument(
            "native macOS Keychain requires macOS; use AppleKeychainKmsProvider::new_portable on Linux/CI"
                .into(),
        ))
    }

    fn derive_portable_root_kek(
        svc: &str,
        root_secret: &str,
        kdf: &PasswordKdfParams,
    ) -> Result<[u8; 32]> {
        let mut seed = kdf.derive(root_secret.as_bytes())?;
        let root_kek = hkdf_sha512_derive_256(
            &seed,
            b"trajectdb-apple-keychain-portable-v2",
            svc.as_bytes(),
        );
        zeroize_bytes(&mut seed);
        Ok(root_kek)
    }

    fn encode_portable_kdf_header(kdf: &PasswordKdfParams) -> Result<Vec<u8>> {
        kdf.validate()?;
        let salt_len = u8::try_from(kdf.salt.len())
            .map_err(|_| DbError::InvalidArgument("KDF salt exceeds 255 bytes".into()))?;
        let mut hdr = Vec::with_capacity(APPLE_KEYCHAIN_KDF_MAGIC.len() + 6 + kdf.salt.len());
        hdr.extend_from_slice(APPLE_KEYCHAIN_KDF_MAGIC);
        hdr.push(APPLE_KEYCHAIN_KDF_ID_PBKDF2_SHA256);
        hdr.extend_from_slice(&kdf.iterations.to_le_bytes());
        hdr.push(salt_len);
        hdr.extend_from_slice(&kdf.salt);
        Ok(hdr)
    }

    fn parse_portable_kdf_header(raw: &[u8]) -> Result<(PasswordKdfParams, &[u8], &[u8])> {
        let min_hdr = APPLE_KEYCHAIN_KDF_MAGIC.len() + 6;
        if raw.len() < min_hdr || &raw[..5] != APPLE_KEYCHAIN_KDF_MAGIC {
            return Err(DbError::Corruption("missing TAKC2 header".into()));
        }
        let kdf_id = raw[5];
        if kdf_id != APPLE_KEYCHAIN_KDF_ID_PBKDF2_SHA256 {
            return Err(DbError::Corruption(format!(
                "unsupported Apple Keychain KDF id {kdf_id}"
            )));
        }
        let iterations = u32::from_le_bytes(raw[6..10].try_into().unwrap());
        let salt_len = raw[10] as usize;
        let hdr_len = 11 + salt_len;
        if raw.len() <= hdr_len {
            return Err(DbError::Corruption("truncated TAKC2 header".into()));
        }
        let kdf = PasswordKdfParams {
            algorithm: PASSWORD_KDF_ID_PBKDF2_SHA256.to_string(),
            iterations,
            salt: raw[11..hdr_len].to_vec(),
        };
        kdf.validate()?;
        Ok((kdf, &raw[..hdr_len], &raw[hdr_len..]))
    }

    /// Create a portable software-backed Apple Keychain KMS provider (works on macOS, Linux, and CI)
    /// using `PBKDF2-HMAC-SHA256` (`>= 600,000` rounds) with a fresh 16-byte OS-CSPRNG salt.
    pub fn new_portable(service: impl Into<String>, root_secret: &str) -> Result<Self> {
        let svc = validate_keychain_ident("service", &service.into())?;
        if root_secret.is_empty() {
            return Err(DbError::InvalidArgument(
                "portable Apple Keychain provider requires non-empty root_secret".into(),
            ));
        }
        let kdf_params = PasswordKdfParams::generate_pbkdf2_sha256()?;
        let root_kek = Self::derive_portable_root_kek(&svc, root_secret, &kdf_params)?;
        Ok(Self {
            backend: AppleKeychainBackend::Software {
                service: svc,
                root_kek,
                kdf_params,
                items: RwLock::new(HashMap::new()),
                persist_path: None,
            },
        })
    }

    /// Create a persisted portable software-backed Apple Keychain KMS provider sealed under `root_secret`
    /// using `PBKDF2-HMAC-SHA256` (`>= 600,000` rounds) and a persisted 16-byte OS-CSPRNG salt.
    /// Existing pre-upgrade stores without a `TAKC2` KDF header are unwrapped read-only with the legacy
    /// HKDF derivation and immediately upgraded to `TAKC2` on save.
    pub fn new_portable_persisted(
        service: impl Into<String>,
        root_secret: &str,
        persist_path: impl AsRef<Path>,
    ) -> Result<Self> {
        let svc = validate_keychain_ident("service", &service.into())?;
        if root_secret.is_empty() {
            return Err(DbError::InvalidArgument(
                "portable Apple Keychain provider requires non-empty root_secret".into(),
            ));
        }
        let path = persist_path.as_ref().to_path_buf();
        let mut loaded = HashMap::new();
        let (kdf_params, root_kek, needs_upgrade_save) = if path.exists() {
            let file_bytes = fs::read(&path)?;
            let (kdf_params, root_kek, mut plain, upgraded) =
                if file_bytes.starts_with(APPLE_KEYCHAIN_KDF_MAGIC) {
                    let (kdf, hdr, sealed) = Self::parse_portable_kdf_header(&file_bytes)?;
                    let rk = Self::derive_portable_root_kek(&svc, root_secret, &kdf)?;
                    let mut aad = format!("apple-keychain-store-v2:{svc}:").into_bytes();
                    aad.extend_from_slice(hdr);
                    let pt = decrypt_aead(&rk, &aad, sealed)?;
                    (kdf, rk, pt, false)
                } else {
                    // Legacy pre-upgrade unwrap only; immediately upgrade to PBKDF2-HMAC-SHA256 + random salt.
                    let mut legacy_seed = derive_key_with_salt(root_secret, LEGACY_KMS_UNWRAP_SALT);
                    let mut legacy_kek = hkdf_sha512_derive_256(
                        &legacy_seed,
                        b"trajectdb-apple-keychain-portable-v1",
                        svc.as_bytes(),
                    );
                    zeroize_bytes(&mut legacy_seed);
                    let legacy_aad = format!("apple-keychain-store:{svc}");
                    let pt = decrypt_aead(&legacy_kek, legacy_aad.as_bytes(), &file_bytes);
                    zeroize_bytes(&mut legacy_kek);
                    let pt = pt?;
                    let fresh_kdf = PasswordKdfParams::generate_pbkdf2_sha256()?;
                    let fresh_rk = Self::derive_portable_root_kek(&svc, root_secret, &fresh_kdf)?;
                    (fresh_kdf, fresh_rk, pt, true)
                };
            let parsed = std::str::from_utf8(&plain)
                .map_err(|_| DbError::Corruption("invalid UTF-8 in Apple Keychain store".into()))
                .and_then(json::parse);
            zeroize_bytes(&mut plain);
            let doc = ZeroizingJsonValue(parsed?);
            if let Some(obj) = doc.0.as_object() {
                for (k, v) in obj {
                    let clean_k = validate_keychain_ident("account", k)?;
                    let hex_s = v.as_str().ok_or_else(|| {
                        DbError::Corruption("Apple Keychain item must be hex string".into())
                    })?;
                    let mut raw = hex_decode(hex_s)?;
                    if raw.len() != 32 {
                        zeroize_bytes(&mut raw);
                        return Err(DbError::Corruption(
                            "Apple Keychain item must be 32 bytes".into(),
                        ));
                    }
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(&raw);
                    zeroize_bytes(&mut raw);
                    loaded.insert(clean_k, arr);
                }
            }
            (kdf_params, root_kek, upgraded)
        } else {
            let kdf = PasswordKdfParams::generate_pbkdf2_sha256()?;
            let rk = Self::derive_portable_root_kek(&svc, root_secret, &kdf)?;
            (kdf, rk, false)
        };
        if needs_upgrade_save {
            Self::persist_software_items(&svc, &root_kek, &kdf_params, &loaded, &path)?;
        }
        Ok(Self {
            backend: AppleKeychainBackend::Software {
                service: svc,
                root_kek,
                kdf_params,
                items: RwLock::new(loaded),
                persist_path: Some(path),
            },
        })
    }

    /// Return the active password-KDF parameters when backed by the portable software backend.
    pub fn kdf_params(&self) -> Option<PasswordKdfParams> {
        match &self.backend {
            #[cfg(target_os = "macos")]
            AppleKeychainBackend::MacOsKeychain { .. } => None,
            AppleKeychainBackend::Software { kdf_params, .. } => Some(kdf_params.clone()),
        }
    }

    pub fn backend_name(&self) -> &'static str {
        match self.backend {
            #[cfg(target_os = "macos")]
            AppleKeychainBackend::MacOsKeychain { .. } => "macos_keychain",
            AppleKeychainBackend::Software { .. } => "portable_software",
        }
    }

    fn persist_software_items(
        service: &str,
        root_kek: &[u8; 32],
        kdf_params: &PasswordKdfParams,
        items: &HashMap<String, [u8; 32]>,
        path: &Path,
    ) -> Result<()> {
        let hdr = Self::encode_portable_kdf_header(kdf_params)?;
        let mut root = BTreeMap::new();
        for (k, v) in items {
            root.insert(k.clone(), JsonValue::String(hex_encode(v)));
        }
        let doc = ZeroizingJsonValue(JsonValue::Object(root));
        let mut pt = doc.0.to_canonical_string().into_bytes();
        drop(doc);
        let mut aad = format!("apple-keychain-store-v2:{service}:").into_bytes();
        aad.extend_from_slice(&hdr);
        let sealed_res = encrypt_aead_with_suite(
            1,
            CipherSuite::AppleDataProtectionHybrid,
            root_kek,
            &aad,
            &pt,
        );
        zeroize_bytes(&mut pt);
        let sealed = sealed_res?;
        let mut out = Vec::with_capacity(hdr.len() + sealed.len());
        out.extend_from_slice(&hdr);
        out.extend_from_slice(&sealed);
        atomic_write_file(path, &out)
    }

    fn load_or_create_kek(&self, key_id: &str, create_if_missing: bool) -> Result<[u8; 32]> {
        let account = validate_keychain_ident("key_id", key_id)?;
        match &self.backend {
            #[cfg(target_os = "macos")]
            AppleKeychainBackend::MacOsKeychain {
                service,
                keychain_path,
            } => {
                use std::process::{Command, Stdio};

                const ERR_SEC_ITEM_NOT_FOUND: i32 = 44;
                const ERR_SEC_DUPLICATE_ITEM: i32 = 45;

                let run_find = || -> Result<std::process::Output> {
                    let mut find_cmd = Command::new(MACOS_SECURITY_BIN);
                    find_cmd.args([
                        "find-generic-password",
                        "-a",
                        account.as_str(),
                        "-s",
                        service.as_str(),
                        "-w",
                    ]);
                    if let Some(kp) = keychain_path {
                        find_cmd.arg(kp);
                    }
                    find_cmd.output().map_err(|e| {
                        DbError::Io(std::io::Error::other(format!(
                            "failed to invoke {MACOS_SECURITY_BIN}: {e}"
                        )))
                    })
                };

                let parse_kek_stdout = |mut stdout: Vec<u8>| -> Result<[u8; 32]> {
                    let mut trimmed = String::from_utf8_lossy(&stdout).trim().to_string();
                    zeroize_bytes(&mut stdout);
                    let decoded = hex_decode(&trimmed);
                    // SAFETY: overwriting UTF-8 bytes with zeros keeps valid UTF-8 before drop.
                    unsafe { zeroize_bytes(trimmed.as_bytes_mut()) };
                    let mut raw = decoded?;
                    if raw.len() != 32 {
                        let len = raw.len();
                        zeroize_bytes(&mut raw);
                        return Err(DbError::Corruption(format!(
                            "macOS Keychain item '{service}/{account}' invalid length {len}"
                        )));
                    }
                    let mut kek = [0u8; 32];
                    kek.copy_from_slice(&raw);
                    zeroize_bytes(&mut raw);
                    Ok(kek)
                };

                let output = run_find()?;
                if output.status.success() {
                    return parse_kek_stdout(output.stdout);
                }
                let exit_code = output.status.code();
                if exit_code != Some(ERR_SEC_ITEM_NOT_FOUND) {
                    return Err(DbError::PermissionDenied(format!(
                        "macOS Keychain find-generic-password failed (exit {exit_code:?}): {}",
                        String::from_utf8_lossy(&output.stderr).trim()
                    )));
                }
                if !create_if_missing {
                    return Err(DbError::NotFound(format!(
                        "macOS Keychain item '{service}/{account}' not found"
                    )));
                }

                let kp_str = match keychain_path {
                    Some(kp) => Some(validate_keychain_path(kp)?.into_os_string().into_string().map_err(
                        |_| DbError::InvalidArgument("macOS keychain path must be valid UTF-8".into()),
                    )?),
                    None => None,
                };

                let mut kek = generate_random_key()?;
                let mut hex_secret = hex_encode(&kek);
                let mut stdin_cmd = String::with_capacity(160);
                stdin_cmd.push_str("add-generic-password -a ");
                stdin_cmd.push_str(account.as_str());
                stdin_cmd.push_str(" -s ");
                stdin_cmd.push_str(service.as_str());
                stdin_cmd.push_str(" -w ");
                stdin_cmd.push_str(hex_secret.as_str());
                if let Some(ref kp) = kp_str {
                    stdin_cmd.push(' ');
                    stdin_cmd.push_str(kp.as_str());
                }
                stdin_cmd.push('\n');
                // SAFETY: zeroize the temporary hex secret buffer before dropping.
                unsafe { zeroize_bytes(hex_secret.as_bytes_mut()) };

                let add_res: Result<std::process::Output> = (|| {
                    let mut child = Command::new(MACOS_SECURITY_BIN)
                        .arg("-i")
                        .stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped())
                        .spawn()
                        .map_err(|e| {
                            DbError::Io(std::io::Error::other(format!(
                                "failed to spawn {MACOS_SECURITY_BIN} -i: {e}"
                            )))
                        })?;
                    let write_res = if let Some(mut stdin) = child.stdin.take() {
                        let r = stdin.write_all(stdin_cmd.as_bytes()).and_then(|()| stdin.flush());
                        drop(stdin);
                        r
                    } else {
                        Err(std::io::Error::other(
                            "macOS security -i child stdin pipe unavailable",
                        ))
                    };
                    // SAFETY: immediately volatile-zeroize interactive command buffer carrying KEK.
                    unsafe { zeroize_bytes(stdin_cmd.as_bytes_mut()) };
                    write_res.map_err(|e| {
                        let _ = child.wait();
                        DbError::Io(std::io::Error::other(format!(
                            "failed to write command to {MACOS_SECURITY_BIN} -i: {e}"
                        )))
                    })?;
                    child.wait_with_output().map_err(|e| {
                        DbError::Io(std::io::Error::other(format!(
                            "failed to wait on {MACOS_SECURITY_BIN} -i: {e}"
                        )))
                    })
                })();
                // Defense-in-depth zeroize in case spawn failed before inner zeroize ran.
                unsafe { zeroize_bytes(stdin_cmd.as_bytes_mut()) };
                drop(stdin_cmd);

                let add_out = match add_res {
                    Ok(o) => o,
                    Err(e) => {
                        zeroize_bytes(&mut kek);
                        return Err(e);
                    }
                };
                if add_out.status.success() {
                    return Ok(kek);
                }
                if add_out.status.code() == Some(ERR_SEC_DUPLICATE_ITEM) {
                    // Concurrent first-boot creation race: discard our unused KEK and load the winner.
                    zeroize_bytes(&mut kek);
                    let retry_out = run_find()?;
                    if retry_out.status.success() {
                        return parse_kek_stdout(retry_out.stdout);
                    }
                    return Err(DbError::PermissionDenied(format!(
                        "macOS Keychain retry find-generic-password failed after duplicate item (exit {:?}): {}",
                        retry_out.status.code(),
                        String::from_utf8_lossy(&retry_out.stderr).trim()
                    )));
                }
                zeroize_bytes(&mut kek);
                Err(DbError::PermissionDenied(format!(
                    "macOS Keychain add-generic-password failed (exit {:?}): {}",
                    add_out.status.code(),
                    String::from_utf8_lossy(&add_out.stderr).trim()
                )))
            }
            AppleKeychainBackend::Software {
                service,
                root_kek,
                kdf_params,
                items,
                persist_path,
            } => {
                {
                    let g = items
                        .read()
                        .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                    if let Some(existing) = g.get(&account) {
                        return Ok(*existing);
                    }
                }
                if !create_if_missing {
                    return Err(DbError::NotFound(format!(
                        "Apple Keychain item '{service}/{account}' not found"
                    )));
                }
                let mut g = items
                    .write()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                if let Some(existing) = g.get(&account) {
                    return Ok(*existing);
                }
                let mut kek = generate_random_key()?;
                g.insert(account.clone(), kek);
                if let Some(p) = persist_path
                    && let Err(e) =
                        Self::persist_software_items(service, root_kek, kdf_params, &g, p)
                {
                    if let Some(mut removed) = g.remove(&account) {
                        zeroize_bytes(&mut removed);
                    }
                    zeroize_bytes(&mut kek);
                    return Err(e);
                }
                Ok(kek)
            }
        }
    }

    /// Delete and zeroize a stored Keychain item (`key_id`).
    pub fn delete_key_item(&self, key_id: &str) -> Result<bool> {
        let account = validate_keychain_ident("key_id", key_id)?;
        match &self.backend {
            #[cfg(target_os = "macos")]
            AppleKeychainBackend::MacOsKeychain {
                service,
                keychain_path,
            } => {
                use std::process::Command;
                let mut del_cmd = Command::new(MACOS_SECURITY_BIN);
                del_cmd.args([
                    "delete-generic-password",
                    "-a",
                    account.as_str(),
                    "-s",
                    service.as_str(),
                ]);
                if let Some(kp) = keychain_path {
                    del_cmd.arg(kp);
                }
                let out = del_cmd.output().map_err(|e| {
                    DbError::Io(std::io::Error::other(format!(
                        "failed to invoke {MACOS_SECURITY_BIN} delete-generic-password: {e}"
                    )))
                })?;
                Ok(out.status.success())
            }
            AppleKeychainBackend::Software {
                service,
                root_kek,
                kdf_params,
                items,
                persist_path,
            } => {
                let mut g = items
                    .write()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                let existed = if let Some(mut old) = g.remove(&account) {
                    zeroize_bytes(&mut old);
                    true
                } else {
                    false
                };
                if existed && let Some(p) = persist_path {
                    Self::persist_software_items(service, root_kek, kdf_params, &g, p)?;
                }
                Ok(existed)
            }
        }
    }
}

impl KmsProvider for AppleKeychainKmsProvider {
    fn provider_name(&self) -> &str {
        "apple_keychain"
    }

    fn generate_data_key(&self, key_id: &str) -> Result<(Vec<u8>, Vec<u8>)> {
        let account = validate_keychain_ident("key_id", key_id)?;
        let mut kek = self.load_or_create_kek(&account, true)?;
        let mut dek = generate_random_key()?;
        let aad = format!("apple-keychain-dek:{account}");
        let wrapped_res = encrypt_aead_with_suite(
            1,
            CipherSuite::AppleDataProtectionHybrid,
            &kek,
            aad.as_bytes(),
            &dek,
        );
        zeroize_bytes(&mut kek);
        let wrapped = match wrapped_res {
            Ok(w) => w,
            Err(e) => {
                zeroize_bytes(&mut dek);
                return Err(e);
            }
        };
        let dek_vec = dek.to_vec();
        zeroize_bytes(&mut dek);
        Ok((dek_vec, wrapped))
    }

    fn decrypt_data_key(&self, key_id: &str, wrapped: &[u8]) -> Result<Vec<u8>> {
        let account = validate_keychain_ident("key_id", key_id)?;
        let mut kek = self.load_or_create_kek(&account, false)?;
        let aad = format!("apple-keychain-dek:{account}");
        let pt_res = decrypt_aead(&kek, aad.as_bytes(), wrapped);
        zeroize_bytes(&mut kek);
        let mut pt = pt_res?;
        if pt.len() != 32 {
            zeroize_bytes(&mut pt);
            return Err(DbError::Corruption(format!(
                "Apple Keychain unwrapped DEK invalid length: expected 32, got {}",
                pt.len()
            )));
        }
        Ok(pt)
    }
}

/// Apple iOS/macOS Data Protection inspired storage protection classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DataProtectionClass {
    /// Class A (`NSFileProtectionComplete`): Keys are immediately volatile-zeroized from RAM on
    /// `lock_class(Complete)` — every decrypt/encrypt fails closed until explicitly unlocked.
    Complete,
    /// Class B (`NSFileProtectionCompleteUnlessOpen`): Active open sessions may finish while
    /// locked, whereas new operations fail closed until explicitly unlocked.
    CompleteUnlessOpen,
    /// Class C (`NSFileProtectionCompleteUntilFirstAuth`): Locked at cold boot prior to first
    /// authentication, then remains available until explicitly locked or shredded.
    CompleteUntilFirstAuth,
}

impl DataProtectionClass {
    pub const ALL: [Self; 3] = [
        Self::Complete,
        Self::CompleteUnlessOpen,
        Self::CompleteUntilFirstAuth,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Complete => "Complete",
            Self::CompleteUnlessOpen => "CompleteUnlessOpen",
            Self::CompleteUntilFirstAuth => "CompleteUntilFirstAuth",
        }
    }

    pub fn class_code(&self) -> &'static str {
        match self {
            Self::Complete => "NSFileProtectionComplete",
            Self::CompleteUnlessOpen => "NSFileProtectionCompleteUnlessOpen",
            Self::CompleteUntilFirstAuth => "NSFileProtectionCompleteUntilFirstAuth",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "A" | "CLASS_A" | "COMPLETE" | "NSFILEPROTECTIONCOMPLETE" => Ok(Self::Complete),
            "B" | "CLASS_B" | "COMPLETE_UNLESS_OPEN" | "COMPLETEUNLESSOPEN"
            | "NSFILEPROTECTIONCOMPLETEUNLESSOPEN" => Ok(Self::CompleteUnlessOpen),
            "C"
            | "CLASS_C"
            | "UNTIL_FIRST_AUTH"
            | "COMPLETE_UNTIL_FIRST_AUTH"
            | "COMPLETEUNTILFIRSTAUTH"
            | "NSFILEPROTECTIONCOMPLETEUNTILFIRSTAUTH" => Ok(Self::CompleteUntilFirstAuth),
            other => Err(DbError::InvalidArgument(format!(
                "unknown Apple DataProtectionClass '{other}'"
            ))),
        }
    }
}

struct ClassKeySlot {
    wrapped_envelope: Vec<u8>,
    ring: KeyRing,
    unlocked: bool,
    shredded: bool,
    lock_epoch: u64,
    class_b_handles: Vec<KeyRing>,
}

impl Drop for ClassKeySlot {
    fn drop(&mut self) {
        let _ = self.ring.lock_and_zeroize();
        for h in &self.class_b_handles {
            let _ = h.lock_and_zeroize();
        }
        self.class_b_handles.clear();
        zeroize_bytes(&mut self.wrapped_envelope);
        self.wrapped_envelope.clear();
    }
}

/// Apple Data Protection Class-Key Manager managing isolated `Complete` (Class A),
/// `CompleteUnlessOpen` (Class B), and `CompleteUntilFirstAuth` (Class C) `KeyRing`s backed by
/// any root `KmsProvider` (e.g., `AppleKeychainKmsProvider`, `VaultTransitKmsProvider`, or
/// `QuorumSplitKmsProvider`).
pub struct DataProtectionClassManager {
    root_kms: Arc<dyn KmsProvider>,
    key_prefix: String,
    cipher_suite: CipherSuite,
    state_path: Option<PathBuf>,
    slots: RwLock<BTreeMap<DataProtectionClass, ClassKeySlot>>,
}

impl DataProtectionClassManager {
    /// Provision a new in-memory `DataProtectionClassManager` with all 3 protection classes
    /// initialized (using `CipherSuite::AppleDataProtectionHybrid` by default).
    pub fn new(root_kms: Arc<dyn KmsProvider>, key_prefix: impl Into<String>) -> Result<Self> {
        let prefix = validate_keychain_ident("key_prefix", &key_prefix.into())?;
        let suite = CipherSuite::AppleDataProtectionHybrid;
        let slots = Self::provision_fresh_slots(root_kms.as_ref(), &prefix, suite)?;
        Ok(Self {
            root_kms,
            key_prefix: prefix,
            cipher_suite: suite,
            state_path: None,
            slots: RwLock::new(slots),
        })
    }

    /// Open (or initialize on first boot) a durable `DataProtectionClassManager` persisted at `state_path`.
    ///
    /// - On first creation: generates wrapped class keys via `root_kms`, persists ONLY wrapped envelopes
    ///   (never plaintext keys!), and starts unlocked.
    /// - On subsequent cold boots: loads wrapped class envelopes in the **LOCKED** state so callers
    ///   must explicitly call `unlock_class(class)` / `unlock_all()` to unwrap class keys from KMS/Keychain!
    pub fn open(
        root_kms: Arc<dyn KmsProvider>,
        key_prefix: impl Into<String>,
        state_path: impl AsRef<Path>,
    ) -> Result<Self> {
        let prefix = validate_keychain_ident("key_prefix", &key_prefix.into())?;
        let suite = CipherSuite::AppleDataProtectionHybrid;
        let path = state_path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        if path.exists() {
            let text = fs::read_to_string(&path)?;
            let doc = json::parse(&text)?;
            let mut slots = BTreeMap::new();
            let classes_obj = doc
                .get("classes")
                .and_then(|v| v.as_object())
                .ok_or_else(|| {
                    DbError::Corruption("DataProtectionClassManager state missing 'classes'".into())
                })?;
            for class in DataProtectionClass::ALL {
                let entry = classes_obj.get(class.as_str()).ok_or_else(|| {
                    DbError::Corruption(format!(
                        "DataProtectionClassManager state missing class {}",
                        class.as_str()
                    ))
                })?;
                let shredded = entry
                    .get("shredded")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let wrapped_envelope = if shredded {
                    Vec::new()
                } else {
                    let b64 = entry
                        .get("wrapped_b64")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| {
                            DbError::Corruption(format!(
                                "DataProtectionClassManager class {} missing wrapped_b64",
                                class.as_str()
                            ))
                        })?;
                    base64_decode(b64)?
                };
                let ring = KeyRing::new_named_vault_only().with_cipher_suite(suite);
                slots.insert(
                    class,
                    ClassKeySlot {
                        wrapped_envelope,
                        ring,
                        unlocked: false,
                        shredded,
                        lock_epoch: 0,
                        class_b_handles: Vec::new(),
                    },
                );
            }
            Ok(Self {
                root_kms,
                key_prefix: prefix,
                cipher_suite: suite,
                state_path: Some(path),
                slots: RwLock::new(slots),
            })
        } else {
            let slots = Self::provision_fresh_slots(root_kms.as_ref(), &prefix, suite)?;
            Self::persist_slots(&path, &prefix, &slots)?;
            Ok(Self {
                root_kms,
                key_prefix: prefix,
                cipher_suite: suite,
                state_path: Some(path),
                slots: RwLock::new(slots),
            })
        }
    }

    /// Configure the `CipherSuite` used by all per-class `KeyRing`s (default `AppleDataProtectionHybrid`).
    pub fn with_cipher_suite(mut self, suite: CipherSuite) -> Self {
        self.cipher_suite = suite;
        if let Ok(g) = self.slots.read() {
            for slot in g.values() {
                let _ = slot.ring.set_cipher_suite(suite);
            }
        }
        self
    }

    fn class_kms_key_id(prefix: &str, class: DataProtectionClass) -> String {
        format!("{prefix}:{}", class.as_str())
    }

    fn provision_fresh_slots(
        root_kms: &dyn KmsProvider,
        prefix: &str,
        suite: CipherSuite,
    ) -> Result<BTreeMap<DataProtectionClass, ClassKeySlot>> {
        let mut slots = BTreeMap::new();
        for class in DataProtectionClass::ALL {
            let kid_name = Self::class_kms_key_id(prefix, class);
            let (mut pt, wrapped) = root_kms.generate_data_key(&kid_name)?;
            if pt.len() != 32 {
                zeroize_bytes(&mut pt);
                return Err(DbError::Corruption(format!(
                    "root KMS returned {}-byte key for class {}",
                    pt.len(),
                    class.as_str()
                )));
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(&pt);
            zeroize_bytes(&mut pt);
            let ring = KeyRing::new(1, key).with_cipher_suite(suite);
            zeroize_bytes(&mut key);
            slots.insert(
                class,
                ClassKeySlot {
                    wrapped_envelope: wrapped,
                    ring,
                    unlocked: true,
                    shredded: false,
                    lock_epoch: 0,
                    class_b_handles: Vec::new(),
                },
            );
        }
        Ok(slots)
    }

    fn persist_slots(
        path: &Path,
        prefix: &str,
        slots: &BTreeMap<DataProtectionClass, ClassKeySlot>,
    ) -> Result<()> {
        let mut classes = BTreeMap::new();
        for (&class, slot) in slots {
            let mut entry = BTreeMap::new();
            entry.insert("shredded".into(), JsonValue::Bool(slot.shredded));
            if !slot.shredded {
                entry.insert(
                    "wrapped_b64".into(),
                    JsonValue::String(base64_encode(&slot.wrapped_envelope)),
                );
            }
            classes.insert(class.as_str().to_string(), JsonValue::Object(entry));
        }
        let mut root = BTreeMap::new();
        root.insert("version".into(), JsonValue::Int(1));
        root.insert("key_prefix".into(), JsonValue::String(prefix.to_string()));
        root.insert("classes".into(), JsonValue::Object(classes));
        let data = JsonValue::Object(root).to_canonical_string();
        atomic_write_file(path, data.as_bytes())
    }

    pub fn is_unlocked(&self, class: DataProtectionClass) -> Result<bool> {
        let g = self
            .slots
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(g.get(&class).is_some_and(|s| s.unlocked && !s.shredded))
    }

    pub fn is_shredded(&self, class: DataProtectionClass) -> Result<bool> {
        let g = self
            .slots
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(g.get(&class).is_some_and(|s| s.shredded))
    }

    /// Retrieve the live `KeyRing` for `class` (fails closed if locked or shredded).
    /// Note: For Class A (`Complete`), calling `lock_class(Complete)` immediately volatile-zeroizes
    /// the returned `KeyRing` handle too!
    pub fn class_keyring(&self, class: DataProtectionClass) -> Result<KeyRing> {
        let g = self
            .slots
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let slot = g
            .get(&class)
            .ok_or_else(|| DbError::NotFound(format!("protection class {} missing", class.as_str())))?;
        if slot.shredded {
            return Err(DbError::PermissionDenied(format!(
                "protection class {} has been cryptographically shredded and is permanently irrecoverable",
                class.as_str()
            )));
        }
        if !slot.unlocked || !slot.ring.has_master_key() {
            return Err(DbError::PermissionDenied(format!(
                "protection class {} ({}) is LOCKED; call unlock_class() first",
                class.as_str(),
                class.class_code()
            )));
        }
        Ok(slot.ring.clone())
    }

    /// Open a session handle for `class`:
    /// - Class A (`Complete`): shares the live class `KeyRing` (immediately zeroized on `lock_class(Complete)`!).
    /// - Class B (`CompleteUnlessOpen`): returns an isolated snapshot `KeyRing` so an already-open file
    ///   session may complete after `lock_class(CompleteUnlessOpen)` while new manager accesses fail closed!
    /// - Class C (`CompleteUntilFirstAuth`): shares the live class `KeyRing`.
    pub fn open_class_session(&self, class: DataProtectionClass) -> Result<KeyRing> {
        match class {
            DataProtectionClass::CompleteUnlessOpen => {
                let mut g = self
                    .slots
                    .write()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                let slot = g.get_mut(&class).ok_or_else(|| {
                    DbError::NotFound(format!("protection class {} missing", class.as_str()))
                })?;
                if slot.shredded {
                    return Err(DbError::PermissionDenied(format!(
                        "protection class {} has been cryptographically shredded and is permanently irrecoverable",
                        class.as_str()
                    )));
                }
                if !slot.unlocked || !slot.ring.has_master_key() {
                    return Err(DbError::PermissionDenied(format!(
                        "protection class {} ({}) is LOCKED; call unlock_class() first",
                        class.as_str(),
                        class.class_code()
                    )));
                }
                let session = slot.ring.snapshot_active_key()?;
                slot.class_b_handles.push(session.clone());
                Ok(session)
            }
            DataProtectionClass::Complete | DataProtectionClass::CompleteUntilFirstAuth => {
                self.class_keyring(class)
            }
        }
    }

    fn class_aad(class: DataProtectionClass, aad: &[u8]) -> Vec<u8> {
        let tag = class.class_code().as_bytes();
        let mut out = Vec::with_capacity(tag.len() + 1 + aad.len());
        out.extend_from_slice(tag);
        out.push(b':');
        out.extend_from_slice(aad);
        out
    }

    /// Encrypt `plaintext` under `class`'s active `KeyRing` (bound to class code + `aad`).
    pub fn encrypt(
        &self,
        class: DataProtectionClass,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        let kr = self.class_keyring(class)?;
        let bound = Self::class_aad(class, aad);
        kr.encrypt(&bound, plaintext)
    }

    /// Decrypt `sealed` under `class`'s active `KeyRing` (fails closed when locked or shredded!).
    pub fn decrypt(
        &self,
        class: DataProtectionClass,
        aad: &[u8],
        sealed: &[u8],
    ) -> Result<Vec<u8>> {
        let kr = self.class_keyring(class)?;
        let bound = Self::class_aad(class, aad);
        kr.decrypt(&bound, sealed)
    }

    /// Lock `class`: immediately volatile-zeroizes that class's keys in RAM so every decrypt/encrypt
    /// (including through previously cloned `KeyRing` handles!) fails closed until unlocked!
    pub fn lock_class(&self, class: DataProtectionClass) -> Result<()> {
        let mut g = self
            .slots
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let slot = g
            .get_mut(&class)
            .ok_or_else(|| DbError::NotFound(format!("protection class {} missing", class.as_str())))?;
        slot.lock_epoch = slot.lock_epoch.wrapping_add(1);
        slot.ring.lock_and_zeroize()?;
        // Replace the slot's KeyRing with a brand-new empty vault so any retained pre-lock
        // KeyRing Arc stays permanently dead even after a subsequent unlock_class()!
        slot.ring = KeyRing::new_named_vault_only().with_cipher_suite(self.cipher_suite);
        slot.unlocked = false;
        Ok(())
    }

    /// Lock and volatile-zeroize ALL 3 protection classes immediately.
    pub fn lock_all(&self) -> Result<()> {
        for class in DataProtectionClass::ALL {
            self.lock_class(class)?;
        }
        Ok(())
    }

    /// Unlock `class` by unwrapping its sealed class key envelope through the root `KmsProvider`
    /// (e.g. macOS Keychain, HashiCorp Vault, or Quorum Split KMS). Fails permanently if shredded!
    pub fn unlock_class(&self, class: DataProtectionClass) -> Result<()> {
        let (wrapped_copy, shredded, already_unlocked, start_epoch) = {
            let g = self
                .slots
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let slot = g.get(&class).ok_or_else(|| {
                DbError::NotFound(format!("protection class {} missing", class.as_str()))
            })?;
            (
                slot.wrapped_envelope.clone(),
                slot.shredded,
                slot.unlocked,
                slot.lock_epoch,
            )
        };
        if shredded {
            return Err(DbError::PermissionDenied(format!(
                "protection class {} was cryptographically shredded and cannot be unlocked",
                class.as_str()
            )));
        }
        if already_unlocked {
            return Ok(());
        }
        let kid_name = Self::class_kms_key_id(&self.key_prefix, class);
        let mut pt = self.root_kms.decrypt_data_key(&kid_name, &wrapped_copy)?;
        if pt.len() != 32 {
            zeroize_bytes(&mut pt);
            return Err(DbError::Corruption(format!(
                "unwrapped class key for {} has invalid length {}",
                class.as_str(),
                pt.len()
            )));
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&pt);
        zeroize_bytes(&mut pt);

        let mut g = self
            .slots
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let slot = g
            .get_mut(&class)
            .ok_or_else(|| DbError::NotFound(format!("protection class {} missing", class.as_str())))?;
        if slot.shredded {
            zeroize_bytes(&mut key);
            return Err(DbError::PermissionDenied(format!(
                "protection class {} was cryptographically shredded during unlock",
                class.as_str()
            )));
        }
        if slot.lock_epoch != start_epoch {
            zeroize_bytes(&mut key);
            return Err(DbError::PermissionDenied(format!(
                "protection class {} lock state changed concurrently during unlock; refusing stale unlock",
                class.as_str()
            )));
        }
        // Install a brand-new KeyRing so stale pre-lock Arc handles are never revived.
        let fresh_ring = KeyRing::new(1, key).with_cipher_suite(self.cipher_suite);
        zeroize_bytes(&mut key);
        slot.ring = fresh_ring;
        slot.unlocked = true;
        Ok(())
    }

    /// Unlock all non-shredded protection classes.
    pub fn unlock_all(&self) -> Result<()> {
        for class in DataProtectionClass::ALL {
            if !self.is_shredded(class)? {
                self.unlock_class(class)?;
            }
        }
        Ok(())
    }

    /// Cryptographically shred `class`: permanently volatile-zeroizes all RAM keys (including
    /// every live Class B session handle!) AND wipes the wrapped class envelope in RAM and on disk
    /// so all data under `class` is permanently irrecoverable!
    pub fn shred_class(&self, class: DataProtectionClass) -> Result<()> {
        let mut g = self
            .slots
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let slot = g
            .get_mut(&class)
            .ok_or_else(|| DbError::NotFound(format!("protection class {} missing", class.as_str())))?;
        slot.lock_epoch = slot.lock_epoch.wrapping_add(1);
        let mut first_err: Option<DbError> = None;
        if let Err(e) = slot.ring.lock_and_zeroize() {
            first_err = Some(e);
        }
        slot.ring = KeyRing::new_named_vault_only().with_cipher_suite(self.cipher_suite);
        for h in &slot.class_b_handles {
            if let Err(e) = h.lock_and_zeroize()
                && first_err.is_none()
            {
                first_err = Some(e);
            }
        }
        slot.class_b_handles.clear();
        zeroize_bytes(&mut slot.wrapped_envelope);
        slot.wrapped_envelope.clear();
        slot.unlocked = false;
        slot.shredded = true;
        if let Some(ref p) = self.state_path {
            Self::persist_slots(p, &self.key_prefix, &g)?;
        }
        if let Some(e) = first_err {
            return Err(e);
        }
        Ok(())
    }
}

/// Temporary or static AWS credentials with volatile zeroization on drop.
#[derive(Clone)]
pub struct AwsCredentials {
    pub access_key: String,
    pub secret_key: String,
    pub session_token: Option<String>,
    pub expires_at: Option<Instant>,
}

impl std::fmt::Debug for AwsCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AwsCredentials")
            .field("access_key", &self.access_key)
            .field("secret_key", &"<redacted>")
            .field("has_session_token", &self.session_token.is_some())
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl Drop for AwsCredentials {
    fn drop(&mut self) {
        zeroize_string(&mut self.access_key);
        zeroize_string(&mut self.secret_key);
        if let Some(ref mut tok) = self.session_token {
            zeroize_string(tok);
        }
    }
}

/// Shared SigV4 (`AWS4-HMAC-SHA256`) request signer used by both AWS KMS (`kms`) and AWS STS (`sts`).
#[allow(clippy::too_many_arguments)]
fn sign_aws_sigv4_request(
    ep: &ParsedEndpoint,
    region: &str,
    service: &str,
    access_key: &str,
    secret_key: &str,
    session_token: Option<&str>,
    content_type: &str,
    amz_target: Option<&str>,
    payload: &[u8],
    amz_date: &str,
    date_stamp: &str,
) -> String {
    let payload_hash = hex_encode(&sha256(payload));
    let host_header = if (ep.use_tls && ep.port == 443) || (!ep.use_tls && ep.port == 80) {
        ep.host.clone()
    } else if ep.host.contains(':') {
        format!("[{}]:{}", ep.host, ep.port)
    } else {
        format!("{}:{}", ep.host, ep.port)
    };
    let mut canonical_headers = format!(
        "content-type:{content_type}\nhost:{host_header}\nx-amz-date:{amz_date}\n"
    );
    let mut signed_parts = vec!["content-type", "host", "x-amz-date"];
    if let Some(tok) = session_token {
        canonical_headers.push_str(&format!("x-amz-security-token:{tok}\n"));
        signed_parts.push("x-amz-security-token");
    }
    if let Some(target) = amz_target {
        canonical_headers.push_str(&format!("x-amz-target:{target}\n"));
        signed_parts.push("x-amz-target");
    }
    let signed_headers = signed_parts.join(";");

    let mut canonical_request = format!(
        "POST\n/\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let canonical_hash = hex_encode(&sha256(canonical_request.as_bytes()));
    zeroize_string(&mut canonical_headers);
    zeroize_string(&mut canonical_request);
    let scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{canonical_hash}"
    );

    let mut k_secret = format!("AWS4{secret_key}");
    let mut k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
    zeroize_string(&mut k_secret);
    let mut k_region = hmac_sha256(&k_date, region.as_bytes());
    zeroize_bytes(&mut k_date);
    let mut k_service = hmac_sha256(&k_region, service.as_bytes());
    zeroize_bytes(&mut k_region);
    let mut k_signing = hmac_sha256(&k_service, b"aws4_request");
    zeroize_bytes(&mut k_service);
    let sig = hex_encode(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));
    zeroize_bytes(&mut k_signing);
    format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={sig}"
    )
}

enum AwsCredentialSource {
    ImdsV2 {
        endpoint: ParsedEndpoint,
        role_name: Option<String>,
        token_ttl_secs: u64,
        tls: Option<TlsClientConfig>,
        timeout_secs: u64,
    },
    StsAssumeRole {
        endpoint: ParsedEndpoint,
        region: String,
        base_access_key: String,
        base_secret_key: String,
        base_session_token: Option<String>,
        role_arn: String,
        role_session_name: String,
        external_id: Option<String>,
        duration_secs: u64,
        tls: Option<TlsClientConfig>,
        timeout_secs: u64,
    },
}

impl Drop for AwsCredentialSource {
    fn drop(&mut self) {
        if let Self::StsAssumeRole {
            base_access_key,
            base_secret_key,
            base_session_token,
            ..
        } = self
        {
            zeroize_string(base_access_key);
            zeroize_string(base_secret_key);
            if let Some(tok) = base_session_token {
                zeroize_string(tok);
            }
        }
    }
}

/// Thread-safe, expiry-aware dynamic AWS credential manager supporting:
/// - **AWS IMDSv2** (`PUT /latest/api/token` + `GET /latest/meta-data/iam/security-credentials/{role}`)
/// - **AWS STS `AssumeRole`** (`Action=AssumeRole&Version=2011-06-15`, SigV4 signed)
pub struct AwsStsImdsCredentialManager {
    source: AwsCredentialSource,
    refresh_margin_secs: u64,
    cached: RwLock<Option<AwsCredentials>>,
    refresh_count: AtomicU64,
}

impl AwsStsImdsCredentialManager {
    /// Configure dynamic credential refresh via EC2 IMDSv2 (default `http://169.254.169.254`).
    pub fn imds_v2(endpoint_url: Option<&str>, role_name: Option<String>) -> Result<Self> {
        let ep_str = endpoint_url.unwrap_or("http://169.254.169.254");
        let ep = parse_kms_endpoint(ep_str)?;
        if !ep.use_tls && !is_loopback_host(&ep.host) && !is_imds_host(&ep.host) {
            return Err(DbError::InvalidArgument(format!(
                "refusing plaintext AWS IMDSv2 endpoint '{}'; must be 169.254.169.254, loopback, or https://",
                ep.host
            )));
        }
        let clean_role = match role_name.filter(|s| !s.trim().is_empty()) {
            Some(r) => {
                validate_kms_path_segment("AWS IMDS role_name", &r, false)?;
                Some(r)
            }
            None => None,
        };
        Ok(Self {
            source: AwsCredentialSource::ImdsV2 {
                endpoint: ep,
                role_name: clean_role,
                token_ttl_secs: 21_600,
                tls: None,
                timeout_secs: 10,
            },
            refresh_margin_secs: 60,
            cached: RwLock::new(None),
            refresh_count: AtomicU64::new(0),
        })
    }

    /// Configure dynamic credential refresh via AWS STS `AssumeRole` (`Version=2011-06-15`, SigV4 signed).
    pub fn sts_assume_role(
        region: impl Into<String>,
        base_access_key: impl Into<String>,
        base_secret_key: impl Into<String>,
        role_arn: impl Into<String>,
        role_session_name: impl Into<String>,
    ) -> Result<Self> {
        let region = region.into();
        let mut base_access_key = base_access_key.into();
        let mut base_secret_key = base_secret_key.into();
        if let Err(e) = validate_aws_region(&region) {
            zeroize_string(&mut base_access_key);
            zeroize_string(&mut base_secret_key);
            return Err(e);
        }
        let default_ep = format!("https://sts.{region}.amazonaws.com");
        Self::sts_assume_role_with_endpoint(
            &default_ep,
            region,
            base_access_key,
            base_secret_key,
            role_arn,
            role_session_name,
        )
    }

    /// Configure AWS STS `AssumeRole` against a custom STS endpoint (e.g. VPC endpoint or local test server).
    pub fn sts_assume_role_with_endpoint(
        endpoint_url: &str,
        region: impl Into<String>,
        base_access_key: impl Into<String>,
        base_secret_key: impl Into<String>,
        role_arn: impl Into<String>,
        role_session_name: impl Into<String>,
    ) -> Result<Self> {
        let region = region.into();
        let mut base_access_key = base_access_key.into();
        let mut base_secret_key = base_secret_key.into();
        let role_arn = role_arn.into();
        let role_session_name = role_session_name.into();
        let validated = (|| -> Result<ParsedEndpoint> {
            validate_aws_region(&region)?;
            let ep = parse_kms_endpoint(endpoint_url)?;
            if !ep.use_tls && !is_loopback_host(&ep.host) {
                return Err(DbError::InvalidArgument(format!(
                    "refusing plaintext HTTP AWS STS endpoint '{}'; use https://",
                    ep.host
                )));
            }
            if base_access_key.trim().is_empty()
                || base_secret_key.trim().is_empty()
                || role_arn.trim().is_empty()
                || role_session_name.trim().is_empty()
            {
                return Err(DbError::InvalidArgument(
                    "AWS STS AssumeRole requires non-empty region, credentials, role_arn, and role_session_name"
                        .into(),
                ));
            }
            validate_http_header_value("AWS base_access_key", &base_access_key)?;
            validate_http_header_value("AWS base_secret_key", &base_secret_key)?;
            validate_http_header_value("AWS role_arn", &role_arn)?;
            validate_http_header_value("AWS role_session_name", &role_session_name)?;
            Ok(ep)
        })();
        let ep = match validated {
            Ok(ep) => ep,
            Err(e) => {
                zeroize_string(&mut base_access_key);
                zeroize_string(&mut base_secret_key);
                return Err(e);
            }
        };
        Ok(Self {
            source: AwsCredentialSource::StsAssumeRole {
                endpoint: ep,
                region,
                base_access_key,
                base_secret_key,
                base_session_token: None,
                role_arn,
                role_session_name,
                external_id: None,
                duration_secs: 3600,
                tls: None,
                timeout_secs: 15,
            },
            refresh_margin_secs: 60,
            cached: RwLock::new(None),
            refresh_count: AtomicU64::new(0),
        })
    }

    pub fn with_base_session_token(mut self, token: Option<String>) -> Result<Self> {
        if let Some(ref t) = token {
            validate_http_header_value("AWS base_session_token", t)?;
        }
        if let AwsCredentialSource::StsAssumeRole {
            ref mut base_session_token,
            ..
        } = self.source
        {
            *base_session_token = token.filter(|s| !s.trim().is_empty());
        }
        Ok(self)
    }

    pub fn with_external_id(mut self, ext_id: Option<String>) -> Self {
        if let AwsCredentialSource::StsAssumeRole {
            ref mut external_id,
            ..
        } = self.source
        {
            *external_id = ext_id.filter(|s| !s.trim().is_empty());
        }
        self
    }

    pub fn with_duration_secs(mut self, secs: u64) -> Self {
        if let AwsCredentialSource::StsAssumeRole {
            ref mut duration_secs,
            ..
        } = self.source
        {
            *duration_secs = secs.max(1);
        }
        self
    }

    pub fn with_refresh_margin_secs(mut self, secs: u64) -> Self {
        self.refresh_margin_secs = secs;
        self
    }

    pub fn with_tls(mut self, tls: Option<TlsClientConfig>) -> Self {
        match self.source {
            AwsCredentialSource::ImdsV2 {
                tls: ref mut t, ..
            }
            | AwsCredentialSource::StsAssumeRole {
                tls: ref mut t, ..
            } => *t = tls,
        }
        self
    }

    pub fn refresh_count(&self) -> u64 {
        self.refresh_count.load(AtomicOrdering::Relaxed)
    }

    /// Immediately zeroize and drop any cached temporary AWS credentials.
    pub fn invalidate(&self) {
        if let Ok(mut g) = self.cached.write() {
            *g = None; // AwsCredentials::drop zeroizes secrets
        }
    }

    fn compute_refresh_deadline(&self, expiration_iso: Option<&str>, fallback_ttl_secs: u64) -> Instant {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let remaining_secs = expiration_iso
            .and_then(parse_iso8601_utc_to_unix_secs)
            .map(|exp_unix| exp_unix.saturating_sub(now_unix))
            .unwrap_or(fallback_ttl_secs)
            .min(MAX_CREDENTIAL_TTL_SECS);
        let effective_secs = remaining_secs.saturating_sub(self.refresh_margin_secs);
        safe_instant_after(Instant::now(), Duration::from_secs(effective_secs))
    }

    fn fetch_fresh(&self) -> Result<AwsCredentials> {
        match &self.source {
            AwsCredentialSource::ImdsV2 {
                endpoint,
                role_name,
                token_ttl_secs,
                tls,
                timeout_secs,
            } => {
                // Step 1: PUT /latest/api/token to obtain IMDSv2 session token
                let ttl_hdr = token_ttl_secs.to_string();
                let (tok_status, mut tok_body) = imds_http_request(
                    "PUT",
                    endpoint,
                    "/latest/api/token",
                    None,
                    &[("X-aws-ec2-metadata-token-ttl-seconds", ttl_hdr.as_str())],
                    &[],
                    tls.as_ref(),
                    *timeout_secs,
                )?;
                let mut imds_token = String::from_utf8_lossy(&tok_body).trim().to_string();
                zeroize_bytes(&mut tok_body);
                if !(200..300).contains(&tok_status) || imds_token.is_empty() {
                    zeroize_string(&mut imds_token);
                    return Err(DbError::Http(format!(
                        "AWS IMDSv2 token acquisition failed (HTTP {tok_status})"
                    )));
                }
                if let Err(e) = validate_http_header_value("IMDSv2 token", &imds_token) {
                    zeroize_string(&mut imds_token);
                    return Err(e);
                }

                // Step 2: Discover IAM role if not explicitly configured
                let resolved_role = match role_name {
                    Some(r) => r.clone(),
                    None => {
                        let res = imds_http_request(
                            "GET",
                            endpoint,
                            "/latest/meta-data/iam/security-credentials/",
                            None,
                            &[("X-aws-ec2-metadata-token", imds_token.as_str())],
                            &[],
                            tls.as_ref(),
                            *timeout_secs,
                        );
                        let (r_status, r_body) = match res {
                            Ok(v) => v,
                            Err(e) => {
                                zeroize_string(&mut imds_token);
                                return Err(e);
                            }
                        };
                        if !(200..300).contains(&r_status) {
                            zeroize_string(&mut imds_token);
                            return Err(DbError::Http(format!(
                                "AWS IMDSv2 IAM role lookup failed (HTTP {r_status})"
                            )));
                        }
                        let role = String::from_utf8_lossy(&r_body)
                            .lines()
                            .map(str::trim)
                            .find(|l| !l.is_empty())
                            .unwrap_or("")
                            .to_string();
                        if let Err(e) = validate_kms_path_segment("AWS IMDS role", &role, false) {
                            zeroize_string(&mut imds_token);
                            return Err(e);
                        }
                        role
                    }
                };

                // Step 3: GET /latest/meta-data/iam/security-credentials/{role}
                let cred_path = format!("/latest/meta-data/iam/security-credentials/{resolved_role}");
                let cred_res = imds_http_request(
                    "GET",
                    endpoint,
                    &cred_path,
                    None,
                    &[("X-aws-ec2-metadata-token", imds_token.as_str())],
                    &[],
                    tls.as_ref(),
                    *timeout_secs,
                );
                zeroize_string(&mut imds_token);
                let (status, mut body) = cred_res?;
                let parsed_res = (|| -> Result<AwsCredentials> {
                    let body_str = String::from_utf8_lossy(&body);
                    if !(200..300).contains(&status) {
                        return Err(DbError::Http(format!(
                            "AWS IMDSv2 credentials fetch failed (HTTP {status}): {}",
                            body_str.chars().take(256).collect::<String>()
                        )));
                    }
                    let doc = ZeroizingJsonValue(json::parse(&body_str)?);
                    if let Some(code) = doc.0.get("Code").and_then(|v| v.as_str())
                        && !code.eq_ignore_ascii_case("Success")
                    {
                        return Err(DbError::Http(format!(
                            "AWS IMDSv2 returned non-Success code '{code}'"
                        )));
                    }
                    let access_key = doc
                        .0
                        .get("AccessKeyId")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.trim().is_empty())
                        .ok_or_else(|| {
                            DbError::Http("AWS IMDSv2 response missing AccessKeyId".into())
                        })?
                        .to_string();
                    let secret_key = doc
                        .0
                        .get("SecretAccessKey")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.trim().is_empty())
                        .ok_or_else(|| {
                            DbError::Http("AWS IMDSv2 response missing SecretAccessKey".into())
                        })?
                        .to_string();
                    let session_token = doc
                        .0
                        .get("Token")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.trim().is_empty())
                        .map(|s| s.to_string());
                    let exp_str = doc.0.get("Expiration").and_then(|v| v.as_str());
                    let refresh_at = self.compute_refresh_deadline(exp_str, 900);
                    // Wrap in AwsCredentials BEFORE validation so Drop zeroizes secrets on error!
                    let creds = AwsCredentials {
                        access_key,
                        secret_key,
                        session_token,
                        expires_at: Some(refresh_at),
                    };
                    validate_http_header_value("AWS IMDS AccessKeyId", &creds.access_key)?;
                    validate_http_header_value("AWS IMDS SecretAccessKey", &creds.secret_key)?;
                    if let Some(ref t) = creds.session_token {
                        validate_http_header_value("AWS IMDS Token", t)?;
                    }
                    Ok(creds)
                })();
                zeroize_bytes(&mut body);
                parsed_res
            }
            AwsCredentialSource::StsAssumeRole {
                endpoint,
                region,
                base_access_key,
                base_secret_key,
                base_session_token,
                role_arn,
                role_session_name,
                external_id,
                duration_secs,
                tls,
                timeout_secs,
            } => {
                let mut form = format!(
                    "Action=AssumeRole&DurationSeconds={}&RoleArn={}&RoleSessionName={}&Version=2011-06-15",
                    duration_secs,
                    percent_encode_component(role_arn),
                    percent_encode_component(role_session_name),
                );
                if let Some(ext) = external_id {
                    form.push_str("&ExternalId=");
                    form.push_str(&percent_encode_component(ext));
                }
                let (amz_date, date_stamp) = current_amz_dates();
                let auth = sign_aws_sigv4_request(
                    endpoint,
                    region,
                    "sts",
                    base_access_key,
                    base_secret_key,
                    base_session_token.as_deref(),
                    "application/x-www-form-urlencoded",
                    None,
                    form.as_bytes(),
                    &amz_date,
                    &date_stamp,
                );
                let mut hdrs: Vec<(&str, &str)> = vec![
                    ("Content-Type", "application/x-www-form-urlencoded"),
                    ("X-Amz-Date", amz_date.as_str()),
                    ("Authorization", auth.as_str()),
                ];
                if let Some(tok) = base_session_token {
                    hdrs.push(("X-Amz-Security-Token", tok.as_str()));
                }
                let (status, mut resp_bytes) = kms_http_post(
                    endpoint,
                    "/",
                    &hdrs,
                    form.as_bytes(),
                    tls.as_ref(),
                    *timeout_secs,
                )?;
                let parse_res = (|| -> Result<AwsCredentials> {
                    let body_str = String::from_utf8_lossy(&resp_bytes);
                    if !(200..300).contains(&status) {
                        return Err(DbError::Http(format!(
                            "AWS STS AssumeRole failed (HTTP {status}): {}",
                            body_str.chars().take(256).collect::<String>()
                        )));
                    }
                    let trimmed = body_str.trim();
                    let (access_key, secret_key, session_token, exp_opt) =
                        if trimmed.starts_with('{') {
                            let doc = ZeroizingJsonValue(json::parse(trimmed)?);
                            let creds = doc
                                .0
                                .get("AssumeRoleResponse")
                                .and_then(|r| r.get("AssumeRoleResult"))
                                .and_then(|r| r.get("Credentials"))
                                .or_else(|| doc.0.get("Credentials"))
                                .unwrap_or(&doc.0);
                            let ak = creds
                                .get("AccessKeyId")
                                .and_then(|v| v.as_str())
                                .filter(|s| !s.trim().is_empty())
                                .ok_or_else(|| {
                                    DbError::Http("AWS STS JSON response missing AccessKeyId".into())
                                })?
                                .to_string();
                            let sk = creds
                                .get("SecretAccessKey")
                                .and_then(|v| v.as_str())
                                .filter(|s| !s.trim().is_empty())
                                .ok_or_else(|| {
                                    DbError::Http(
                                        "AWS STS JSON response missing SecretAccessKey".into(),
                                    )
                                })?
                                .to_string();
                            let st = creds
                                .get("SessionToken")
                                .and_then(|v| v.as_str())
                                .filter(|s| !s.trim().is_empty())
                                .map(|s| s.to_string());
                            let exp = creds
                                .get("Expiration")
                                .and_then(|v| v.as_str())
                                .map(|s| s.to_string());
                            (ak, sk, st, exp)
                        } else {
                            let ak = extract_xml_tag_value(trimmed, "AccessKeyId")
                                .filter(|s| !s.trim().is_empty())
                                .ok_or_else(|| {
                                    DbError::Http("AWS STS XML response missing AccessKeyId".into())
                                })?;
                            let sk = extract_xml_tag_value(trimmed, "SecretAccessKey")
                                .filter(|s| !s.trim().is_empty())
                                .ok_or_else(|| {
                                    DbError::Http(
                                        "AWS STS XML response missing SecretAccessKey".into(),
                                    )
                                })?;
                            let st = extract_xml_tag_value(trimmed, "SessionToken")
                                .filter(|s| !s.trim().is_empty());
                            let exp = extract_xml_tag_value(trimmed, "Expiration");
                            (ak, sk, st, exp)
                        };
                    let refresh_at =
                        self.compute_refresh_deadline(exp_opt.as_deref(), *duration_secs);
                    // Wrap in AwsCredentials BEFORE validation so Drop zeroizes secrets on error!
                    let creds = AwsCredentials {
                        access_key,
                        secret_key,
                        session_token,
                        expires_at: Some(refresh_at),
                    };
                    validate_http_header_value("AWS STS AccessKeyId", &creds.access_key)?;
                    validate_http_header_value("AWS STS SecretAccessKey", &creds.secret_key)?;
                    if let Some(ref t) = creds.session_token {
                        validate_http_header_value("AWS STS SessionToken", t)?;
                    }
                    Ok(creds)
                })();
                zeroize_bytes(&mut resp_bytes);
                parse_res
            }
        }
    }

    /// Return valid AWS credentials, refreshing automatically when absent or within `refresh_margin_secs` of expiry.
    pub fn get_credentials(&self) -> Result<AwsCredentials> {
        let now = Instant::now();
        {
            let g = self
                .cached
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if let Some(ref creds) = *g
                && creds.expires_at.is_none_or(|exp| now < exp)
            {
                return Ok(creds.clone());
            }
        }
        let mut g = self
            .cached
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let now2 = Instant::now();
        if let Some(ref creds) = *g
            && creds.expires_at.is_none_or(|exp| now2 < exp)
        {
            return Ok(creds.clone());
        }
        let fresh = self.fetch_fresh()?;
        self.refresh_count.fetch_add(1, AtomicOrdering::Relaxed);
        *g = Some(fresh.clone());
        Ok(fresh)
    }
}

/// Real HTTP/TLS AWS KMS provider (`TrentService.GenerateDataKey` & `TrentService.Decrypt`)
/// with pure-Rust AWS SigV4 (`AWS4-HMAC-SHA256`) request signing and optional dynamic IMDSv2 / STS refresh.
#[derive(Clone)]
pub struct AwsKmsProvider {
    endpoint: ParsedEndpoint,
    region: String,
    access_key: String,
    secret_key: String,
    session_token: Option<String>,
    credential_manager: Option<Arc<AwsStsImdsCredentialManager>>,
    tls: Option<TlsClientConfig>,
    timeout_secs: u64,
}

impl Drop for AwsKmsProvider {
    fn drop(&mut self) {
        zeroize_string(&mut self.access_key);
        zeroize_string(&mut self.secret_key);
        if let Some(ref mut tok) = self.session_token {
            zeroize_string(tok);
        }
    }
}

impl AwsKmsProvider {
    pub fn new(
        region: impl Into<String>,
        access_key: impl Into<String>,
        secret_key: impl Into<String>,
    ) -> Result<Self> {
        let region = region.into();
        let mut access_key = access_key.into();
        let mut secret_key = secret_key.into();
        if let Err(e) = validate_aws_region(&region) {
            zeroize_string(&mut access_key);
            zeroize_string(&mut secret_key);
            return Err(e);
        }
        let default_ep = format!("https://kms.{region}.amazonaws.com");
        Self::with_endpoint(&default_ep, region, access_key, secret_key)
    }

    pub fn with_endpoint(
        endpoint_url: &str,
        region: impl Into<String>,
        access_key: impl Into<String>,
        secret_key: impl Into<String>,
    ) -> Result<Self> {
        let mut access_key = access_key.into();
        let mut secret_key = secret_key.into();
        let region = region.into();
        let validated = (|| -> Result<ParsedEndpoint> {
            validate_aws_region(&region)?;
            if access_key.trim().is_empty() || secret_key.trim().is_empty() {
                return Err(DbError::InvalidArgument(
                    "AWS KMS provider requires non-empty access_key and secret_key".into(),
                ));
            }
            validate_http_header_value("AWS access_key", &access_key)?;
            validate_http_header_value("AWS secret_key", &secret_key)?;
            parse_kms_endpoint(endpoint_url)
        })();
        let endpoint = match validated {
            Ok(ep) => ep,
            Err(e) => {
                zeroize_string(&mut access_key);
                zeroize_string(&mut secret_key);
                return Err(e);
            }
        };
        Ok(Self {
            endpoint,
            region,
            access_key,
            secret_key,
            session_token: None,
            credential_manager: None,
            tls: None,
            timeout_secs: 15,
        })
    }

    /// Construct an AWS KMS provider backed by dynamic IMDSv2 or STS `AssumeRole` credential refresh.
    pub fn with_credential_refresh(
        endpoint_url: &str,
        region: impl Into<String>,
        credentials: Arc<AwsStsImdsCredentialManager>,
    ) -> Result<Self> {
        let region = region.into();
        validate_aws_region(&region)?;
        let endpoint = parse_kms_endpoint(endpoint_url)?;
        if !endpoint.use_tls && !is_loopback_host(&endpoint.host) {
            return Err(DbError::InvalidArgument(format!(
                "refusing plaintext HTTP AWS KMS endpoint '{}'; use https://",
                endpoint.host
            )));
        }
        Ok(Self {
            endpoint,
            region,
            access_key: String::new(),
            secret_key: String::new(),
            session_token: None,
            credential_manager: Some(credentials),
            tls: None,
            timeout_secs: 15,
        })
    }

    /// Construct an AWS KMS provider for the regional `https://kms.{region}.amazonaws.com` endpoint
    /// backed by dynamic IMDSv2 / STS credential refresh.
    pub fn new_with_credential_refresh(
        region: impl Into<String>,
        credentials: Arc<AwsStsImdsCredentialManager>,
    ) -> Result<Self> {
        let region = region.into();
        validate_aws_region(&region)?;
        let default_ep = format!("https://kms.{region}.amazonaws.com");
        Self::with_credential_refresh(&default_ep, region, credentials)
    }

    pub fn with_session_token(mut self, token: Option<String>) -> Self {
        self.session_token = token.filter(|s| !s.trim().is_empty());
        self
    }

    pub fn with_tls(mut self, tls: Option<TlsClientConfig>) -> Self {
        self.tls = tls;
        self
    }

    pub fn with_timeout_secs(mut self, secs: u64) -> Self {
        self.timeout_secs = secs.max(1);
        self
    }

    /// Compute AWS SigV4 `Authorization` header for service `"kms"`.
    pub fn sign_kms_sigv4(
        &self,
        amz_target: &str,
        payload: &[u8],
        amz_date: &str,
        date_stamp: &str,
    ) -> String {
        sign_aws_sigv4_request(
            &self.endpoint,
            &self.region,
            "kms",
            &self.access_key,
            &self.secret_key,
            self.session_token.as_deref(),
            "application/x-amz-json-1.1",
            Some(amz_target),
            payload,
            amz_date,
            date_stamp,
        )
    }

    fn resolve_credentials(&self) -> Result<AwsCredentials> {
        if let Some(ref mgr) = self.credential_manager {
            mgr.get_credentials()
        } else {
            Ok(AwsCredentials {
                access_key: self.access_key.clone(),
                secret_key: self.secret_key.clone(),
                session_token: self.session_token.clone(),
                expires_at: None,
            })
        }
    }

    fn call_kms_rpc(&self, target: &str, body_json: &str) -> Result<JsonValue> {
        let creds = self.resolve_credentials()?;
        let (amz_date, date_stamp) = current_amz_dates();
        let auth = sign_aws_sigv4_request(
            &self.endpoint,
            &self.region,
            "kms",
            &creds.access_key,
            &creds.secret_key,
            creds.session_token.as_deref(),
            "application/x-amz-json-1.1",
            Some(target),
            body_json.as_bytes(),
            &amz_date,
            &date_stamp,
        );
        let mut hdrs: Vec<(&str, &str)> = vec![
            ("Content-Type", "application/x-amz-json-1.1"),
            ("X-Amz-Date", amz_date.as_str()),
            ("X-Amz-Target", target),
            ("Authorization", auth.as_str()),
        ];
        if let Some(ref tok) = creds.session_token {
            hdrs.push(("X-Amz-Security-Token", tok.as_str()));
        }
        let (status, mut resp_bytes) = kms_http_post(
            &self.endpoint,
            "/",
            &hdrs,
            body_json.as_bytes(),
            self.tls.as_ref(),
            self.timeout_secs,
        )?;
        let res = (|| -> Result<JsonValue> {
            let resp_str = String::from_utf8_lossy(&resp_bytes);
            if !(200..300).contains(&status) {
                return Err(DbError::Http(format!(
                    "AWS KMS {target} failed (HTTP {status}): {}",
                    resp_str.chars().take(256).collect::<String>()
                )));
            }
            json::parse(&resp_str)
        })();
        zeroize_bytes(&mut resp_bytes);
        res
    }
}

impl KmsProvider for AwsKmsProvider {
    fn provider_name(&self) -> &str {
        "aws_kms"
    }

    fn cache_scope(&self) -> String {
        format!("aws_kms:{}:{}", self.region, self.endpoint.scope_id())
    }

    fn generate_data_key(&self, key_id: &str) -> Result<(Vec<u8>, Vec<u8>)> {
        let mut req_obj = BTreeMap::new();
        req_obj.insert("KeyId".into(), JsonValue::String(key_id.to_string()));
        req_obj.insert("KeySpec".into(), JsonValue::String("AES_256".into()));
        let req_val = ZeroizingJsonValue(JsonValue::Object(req_obj));
        let parsed = ZeroizingJsonValue(self.call_kms_rpc(
            "TrentService.GenerateDataKey",
            &req_val.0.to_canonical_string(),
        )?);
        let pt_b64 = parsed
            .0
            .get("Plaintext")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DbError::Http("AWS KMS GenerateDataKey missing Plaintext".into()))?;
        let ct_b64 = parsed
            .0
            .get("CiphertextBlob")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DbError::Http("AWS KMS GenerateDataKey missing CiphertextBlob".into()))?;
        let mut pt = base64_decode(pt_b64)?;
        let ct = match base64_decode(ct_b64) {
            Ok(c) => c,
            Err(e) => {
                zeroize_bytes(&mut pt);
                return Err(e);
            }
        };
        if pt.len() != 32 {
            let len = pt.len();
            zeroize_bytes(&mut pt);
            return Err(DbError::Corruption(format!(
                "AWS KMS Plaintext DEK invalid length: {len}"
            )));
        }
        Ok((pt, ct))
    }

    fn decrypt_data_key(&self, key_id: &str, wrapped: &[u8]) -> Result<Vec<u8>> {
        let mut req_obj = BTreeMap::new();
        req_obj.insert("KeyId".into(), JsonValue::String(key_id.to_string()));
        req_obj.insert(
            "CiphertextBlob".into(),
            JsonValue::String(base64_encode(wrapped)),
        );
        let req_val = ZeroizingJsonValue(JsonValue::Object(req_obj));
        let parsed = ZeroizingJsonValue(self.call_kms_rpc(
            "TrentService.Decrypt",
            &req_val.0.to_canonical_string(),
        )?);
        let pt_b64 = parsed
            .0
            .get("Plaintext")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DbError::Http("AWS KMS Decrypt missing Plaintext".into()))?;
        let mut pt = base64_decode(pt_b64)?;
        if pt.len() != 32 {
            let len = pt.len();
            zeroize_bytes(&mut pt);
            return Err(DbError::Corruption(format!(
                "AWS KMS decrypted DEK invalid length: {len}"
            )));
        }
        Ok(pt)
    }
}

/// Cached OAuth2 / IMDS Bearer token with volatile zeroization on drop.
struct CachedBearerToken {
    token: String,
    refresh_at: Instant,
}

impl Drop for CachedBearerToken {
    fn drop(&mut self) {
        zeroize_string(&mut self.token);
    }
}

fn parse_expires_in_secs(v: Option<&JsonValue>, default_secs: u64) -> u64 {
    let parsed = match v {
        Some(JsonValue::Int(i)) if *i >= 0 => *i as u64,
        Some(JsonValue::String(s)) => s.trim().parse::<u64>().unwrap_or(default_secs),
        Some(JsonValue::Float(f)) if f.is_finite() && *f >= 0.0 => {
            if *f >= MAX_CREDENTIAL_TTL_SECS as f64 {
                MAX_CREDENTIAL_TTL_SECS
            } else {
                *f as u64
            }
        }
        _ => default_secs,
    };
    parsed.min(MAX_CREDENTIAL_TTL_SECS)
}

enum GcpAuthSource {
    MetadataServer {
        endpoint: ParsedEndpoint,
        service_account: String,
        tls: Option<TlsClientConfig>,
        timeout_secs: u64,
    },
    OAuth2RefreshToken {
        endpoint: ParsedEndpoint,
        token_path: String,
        client_id: String,
        client_secret: String,
        refresh_token: String,
        tls: Option<TlsClientConfig>,
        timeout_secs: u64,
    },
    ServiceAccountJwt {
        endpoint: ParsedEndpoint,
        token_path: String,
        token_uri: String,
        client_email: String,
        rsa_n: Vec<u8>,
        rsa_d: Vec<u8>,
        scope: String,
        tls: Option<TlsClientConfig>,
        timeout_secs: u64,
    },
}

impl Drop for GcpAuthSource {
    fn drop(&mut self) {
        match self {
            Self::OAuth2RefreshToken {
                client_secret,
                refresh_token,
                ..
            } => {
                zeroize_string(client_secret);
                zeroize_string(refresh_token);
            }
            Self::ServiceAccountJwt { rsa_d, .. } => {
                zeroize_bytes(rsa_d);
            }
            Self::MetadataServer { .. } => {}
        }
    }
}

/// Thread-safe, expiry-aware dynamic Google Cloud OAuth2 credential manager supporting:
/// - **GCP Metadata Server** (`GET /computeMetadata/v1/instance/service-accounts/{sa}/token` with `Metadata-Flavor: Google`)
/// - **OAuth2 Refresh Token** (`POST /token` with `grant_type=refresh_token`)
/// - **Google Service Account RS256 JWT Bearer Assertion** (RFC 7523 pure-Rust RSA-2048 signing!)
pub struct GcpOAuthCredentialManager {
    source: GcpAuthSource,
    refresh_margin_secs: u64,
    cached: RwLock<Option<CachedBearerToken>>,
    refresh_count: AtomicU64,
}

impl GcpOAuthCredentialManager {
    /// Configure dynamic token refresh via the GCE/GKE Metadata Server (default `http://metadata.google.internal`).
    pub fn metadata_server(
        endpoint_url: Option<&str>,
        service_account: Option<String>,
    ) -> Result<Self> {
        let ep_str = endpoint_url.unwrap_or("http://metadata.google.internal");
        let ep = parse_kms_endpoint(ep_str)?;
        if !ep.use_tls && !is_loopback_host(&ep.host) && !is_imds_host(&ep.host) {
            return Err(DbError::InvalidArgument(format!(
                "refusing plaintext GCP Metadata endpoint '{}'; must be metadata.google.internal, 169.254.169.254, loopback, or https://",
                ep.host
            )));
        }
        let sa = service_account
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "default".into());
        validate_kms_path_segment("GCP service_account", &sa, false)?;
        Ok(Self {
            source: GcpAuthSource::MetadataServer {
                endpoint: ep,
                service_account: sa,
                tls: None,
                timeout_secs: 10,
            },
            refresh_margin_secs: 60,
            cached: RwLock::new(None),
            refresh_count: AtomicU64::new(0),
        })
    }

    /// Configure dynamic token refresh via OAuth2 `refresh_token` (`POST https://oauth2.googleapis.com/token`).
    pub fn oauth2_refresh(
        token_endpoint_url: Option<&str>,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        refresh_token: impl Into<String>,
    ) -> Result<Self> {
        let ep_str = token_endpoint_url.unwrap_or("https://oauth2.googleapis.com");
        let client_id = client_id.into();
        let mut client_secret = client_secret.into();
        let mut refresh_token = refresh_token.into();
        let ep = match (|| -> Result<ParsedEndpoint> {
            let ep = parse_kms_endpoint(ep_str)?;
            if !ep.use_tls && !is_loopback_host(&ep.host) {
                return Err(DbError::InvalidArgument(format!(
                    "refusing plaintext HTTP GCP OAuth2 endpoint '{}'; use https://",
                    ep.host
                )));
            }
            if client_id.trim().is_empty()
                || client_secret.trim().is_empty()
                || refresh_token.trim().is_empty()
            {
                return Err(DbError::InvalidArgument(
                    "GCP OAuth2 refresh requires non-empty client_id, client_secret, and refresh_token"
                        .into(),
                ));
            }
            Ok(ep)
        })() {
            Ok(ep) => ep,
            Err(e) => {
                zeroize_string(&mut client_secret);
                zeroize_string(&mut refresh_token);
                return Err(e);
            }
        };
        Ok(Self {
            source: GcpAuthSource::OAuth2RefreshToken {
                endpoint: ep,
                token_path: "/token".into(),
                client_id,
                client_secret,
                refresh_token,
                tls: None,
                timeout_secs: 15,
            },
            refresh_margin_secs: 60,
            cached: RwLock::new(None),
            refresh_count: AtomicU64::new(0),
        })
    }

    /// Configure dynamic token acquisition via Google Service Account RS256 JWT Bearer Assertion
    /// (`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`).
    pub fn service_account_jwt(
        token_endpoint_url: Option<&str>,
        client_email: impl Into<String>,
        rsa_n: Vec<u8>,
        mut rsa_d: Vec<u8>,
        scope: Option<String>,
    ) -> Result<Self> {
        let ep_str = token_endpoint_url.unwrap_or("https://oauth2.googleapis.com");
        let client_email = client_email.into();
        let ep = match (|| -> Result<ParsedEndpoint> {
            let ep = parse_kms_endpoint(ep_str)?;
            if !ep.use_tls && !is_loopback_host(&ep.host) {
                return Err(DbError::InvalidArgument(format!(
                    "refusing plaintext HTTP GCP OAuth2 token endpoint '{}'; use https://",
                    ep.host
                )));
            }
            if client_email.trim().is_empty() {
                return Err(DbError::InvalidArgument(
                    "GCP service account requires non-empty client_email".into(),
                ));
            }
            let _ = validate_rsa_modulus_bits(&rsa_n, "GCP service account")?;
            if rsa_d.is_empty() {
                return Err(DbError::InvalidArgument(
                    "GCP service account RSA private exponent d must not be empty".into(),
                ));
            }
            Ok(ep)
        })() {
            Ok(ep) => ep,
            Err(e) => {
                zeroize_bytes(&mut rsa_d);
                return Err(e);
            }
        };
        let token_uri = format!("{}/token", ep_str.trim_end_matches('/'));
        Ok(Self {
            source: GcpAuthSource::ServiceAccountJwt {
                endpoint: ep,
                token_path: "/token".into(),
                token_uri,
                client_email,
                rsa_n,
                rsa_d,
                scope: scope
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| "https://www.googleapis.com/auth/cloudkms".into()),
                tls: None,
                timeout_secs: 15,
            },
            refresh_margin_secs: 60,
            cached: RwLock::new(None),
            refresh_count: AtomicU64::new(0),
        })
    }

    pub fn with_refresh_margin_secs(mut self, secs: u64) -> Self {
        self.refresh_margin_secs = secs;
        self
    }

    pub fn with_tls(mut self, tls: Option<TlsClientConfig>) -> Self {
        match self.source {
            GcpAuthSource::MetadataServer {
                tls: ref mut t, ..
            }
            | GcpAuthSource::OAuth2RefreshToken {
                tls: ref mut t, ..
            }
            | GcpAuthSource::ServiceAccountJwt {
                tls: ref mut t, ..
            } => *t = tls,
        }
        self
    }

    pub fn refresh_count(&self) -> u64 {
        self.refresh_count.load(AtomicOrdering::Relaxed)
    }

    pub fn invalidate(&self) {
        if let Ok(mut g) = self.cached.write() {
            *g = None;
        }
    }

    fn fetch_fresh(&self) -> Result<CachedBearerToken> {
        let (status, mut resp_bytes) = match &self.source {
            GcpAuthSource::MetadataServer {
                endpoint,
                service_account,
                tls,
                timeout_secs,
            } => {
                let path = format!(
                    "/computeMetadata/v1/instance/service-accounts/{service_account}/token"
                );
                imds_http_request(
                    "GET",
                    endpoint,
                    &path,
                    None,
                    &[("Metadata-Flavor", "Google")],
                    &[],
                    tls.as_ref(),
                    *timeout_secs,
                )?
            }
            GcpAuthSource::OAuth2RefreshToken {
                endpoint,
                token_path,
                client_id,
                client_secret,
                refresh_token,
                tls,
                timeout_secs,
            } => {
                let mut body = format!(
                    "grant_type=refresh_token&client_id={}&client_secret={}&refresh_token={}",
                    percent_encode_component(client_id),
                    percent_encode_component(client_secret),
                    percent_encode_component(refresh_token),
                );
                let res = kms_http_post(
                    endpoint,
                    token_path,
                    &[("Content-Type", "application/x-www-form-urlencoded")],
                    body.as_bytes(),
                    tls.as_ref(),
                    *timeout_secs,
                );
                zeroize_string(&mut body);
                res?
            }
            GcpAuthSource::ServiceAccountJwt {
                endpoint,
                token_path,
                token_uri,
                client_email,
                rsa_n,
                rsa_d,
                scope,
                tls,
                timeout_secs,
            } => {
                let now_secs = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                let mut claims = BTreeMap::new();
                claims.insert("iss".into(), JsonValue::String(client_email.clone()));
                claims.insert("scope".into(), JsonValue::String(scope.clone()));
                claims.insert("aud".into(), JsonValue::String(token_uri.clone()));
                claims.insert("iat".into(), JsonValue::Int(now_secs as i64));
                claims.insert("exp".into(), JsonValue::Int((now_secs + 3600) as i64));
                let mut jwt = sign_jwt_rs256(None, &claims, rsa_n, rsa_d)?;
                let mut body = format!(
                    "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion={}",
                    percent_encode_component(&jwt)
                );
                zeroize_string(&mut jwt);
                let res = kms_http_post(
                    endpoint,
                    token_path,
                    &[("Content-Type", "application/x-www-form-urlencoded")],
                    body.as_bytes(),
                    tls.as_ref(),
                    *timeout_secs,
                );
                zeroize_string(&mut body);
                res?
            }
        };

        let parse_res = (|| -> Result<CachedBearerToken> {
            let resp_str = String::from_utf8_lossy(&resp_bytes);
            if !(200..300).contains(&status) {
                return Err(DbError::Http(format!(
                    "GCP OAuth2 token acquisition failed (HTTP {status}): {}",
                    resp_str.chars().take(256).collect::<String>()
                )));
            }
            let doc = ZeroizingJsonValue(json::parse(&resp_str)?);
            let mut access_token = doc
                .0
                .get("access_token")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    DbError::Http("GCP OAuth2 token response missing access_token".into())
                })?
                .to_string();
            if let Err(e) = validate_http_header_value("GCP access_token", &access_token) {
                zeroize_string(&mut access_token);
                return Err(e);
            }
            let expires_in = parse_expires_in_secs(doc.0.get("expires_in"), 3600);
            let refresh_at = safe_instant_after(
                Instant::now(),
                Duration::from_secs(expires_in.saturating_sub(self.refresh_margin_secs)),
            );
            Ok(CachedBearerToken {
                token: access_token,
                refresh_at,
            })
        })();
        zeroize_bytes(&mut resp_bytes);
        parse_res
    }

    /// Return a live GCP OAuth2 Bearer access token, automatically refreshing before expiry.
    pub fn get_access_token(&self) -> Result<String> {
        let now = Instant::now();
        {
            let g = self
                .cached
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if let Some(ref c) = *g
                && now < c.refresh_at
            {
                return Ok(c.token.clone());
            }
        }
        let mut g = self
            .cached
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let now2 = Instant::now();
        if let Some(ref c) = *g
            && now2 < c.refresh_at
        {
            return Ok(c.token.clone());
        }
        let fresh = self.fetch_fresh()?;
        let out = fresh.token.clone();
        self.refresh_count.fetch_add(1, AtomicOrdering::Relaxed);
        *g = Some(fresh);
        Ok(out)
    }
}

/// Real HTTP/TLS Google Cloud KMS v1 provider (`:encrypt` & `:decrypt` with static or dynamically
/// refreshed Bearer OAuth token).
#[derive(Clone)]
pub struct GcpKmsProvider {
    endpoint: ParsedEndpoint,
    access_token: String,
    credential_manager: Option<Arc<GcpOAuthCredentialManager>>,
    tls: Option<TlsClientConfig>,
    timeout_secs: u64,
}

impl Drop for GcpKmsProvider {
    fn drop(&mut self) {
        zeroize_string(&mut self.access_token);
    }
}

impl GcpKmsProvider {
    pub fn new(access_token: impl Into<String>) -> Result<Self> {
        Self::with_endpoint("https://cloudkms.googleapis.com", access_token)
    }

    pub fn with_endpoint(endpoint_url: &str, access_token: impl Into<String>) -> Result<Self> {
        let access_token = access_token.into();
        if access_token.trim().is_empty() {
            return Err(DbError::InvalidArgument(
                "GCP KMS provider requires non-empty OAuth Bearer access_token".into(),
            ));
        }
        validate_http_header_value("GCP access_token", &access_token)?;
        Ok(Self {
            endpoint: parse_kms_endpoint(endpoint_url)?,
            access_token,
            credential_manager: None,
            tls: None,
            timeout_secs: 15,
        })
    }

    /// Construct a GCP KMS provider backed by dynamic Metadata Server or OAuth2 token refresh.
    pub fn with_credential_refresh(
        endpoint_url: &str,
        credentials: Arc<GcpOAuthCredentialManager>,
    ) -> Result<Self> {
        let endpoint = parse_kms_endpoint(endpoint_url)?;
        if !endpoint.use_tls && !is_loopback_host(&endpoint.host) {
            return Err(DbError::InvalidArgument(format!(
                "refusing plaintext HTTP GCP KMS endpoint '{}'; use https://",
                endpoint.host
            )));
        }
        Ok(Self {
            endpoint,
            access_token: String::new(),
            credential_manager: Some(credentials),
            tls: None,
            timeout_secs: 15,
        })
    }

    /// Construct a GCP KMS provider targeting `https://cloudkms.googleapis.com` with dynamic token refresh.
    pub fn new_with_credential_refresh(
        credentials: Arc<GcpOAuthCredentialManager>,
    ) -> Result<Self> {
        Self::with_credential_refresh("https://cloudkms.googleapis.com", credentials)
    }

    pub fn with_tls(mut self, tls: Option<TlsClientConfig>) -> Self {
        self.tls = tls;
        self
    }

    pub fn with_timeout_secs(mut self, secs: u64) -> Self {
        self.timeout_secs = secs.max(1);
        self
    }

    fn resolve_access_token(&self) -> Result<String> {
        if let Some(ref mgr) = self.credential_manager {
            mgr.get_access_token()
        } else {
            Ok(self.access_token.clone())
        }
    }
}

impl KmsProvider for GcpKmsProvider {
    fn provider_name(&self) -> &str {
        "gcp_kms"
    }

    fn cache_scope(&self) -> String {
        format!("gcp_kms:{}", self.endpoint.scope_id())
    }

    fn generate_data_key(&self, key_id: &str) -> Result<(Vec<u8>, Vec<u8>)> {
        let clean_key = key_id.trim_start_matches('/');
        validate_kms_path_segment("GCP key_id", clean_key, true)?;
        let mut dek = generate_random_key()?;
        let mut req_obj = BTreeMap::new();
        req_obj.insert("plaintext".into(), JsonValue::String(base64_encode(&dek)));
        let req_val = ZeroizingJsonValue(JsonValue::Object(req_obj));
        let mut body_bytes = req_val.0.to_canonical_string().into_bytes();
        drop(req_val);
        let path = format!("/v1/{clean_key}:encrypt");
        let mut tok = match self.resolve_access_token() {
            Ok(t) => t,
            Err(e) => {
                zeroize_bytes(&mut body_bytes);
                zeroize_bytes(&mut dek);
                return Err(e);
            }
        };
        let mut auth_hdr = format!("Bearer {tok}");
        zeroize_string(&mut tok);
        let hdrs = [
            ("Content-Type", "application/json"),
            ("Authorization", auth_hdr.as_str()),
        ];
        let http_res = kms_http_post(
            &self.endpoint,
            &path,
            &hdrs,
            &body_bytes,
            self.tls.as_ref(),
            self.timeout_secs,
        );
        zeroize_bytes(&mut body_bytes);
        zeroize_string(&mut auth_hdr);
        let (status, mut resp_bytes) = match http_res {
            Ok(v) => v,
            Err(e) => {
                zeroize_bytes(&mut dek);
                return Err(e);
            }
        };
        let ct_res = (|| -> Result<Vec<u8>> {
            let resp_str = String::from_utf8_lossy(&resp_bytes);
            if !(200..300).contains(&status) {
                return Err(DbError::Http(format!(
                    "GCP KMS encrypt failed (HTTP {status}): {}",
                    resp_str.chars().take(256).collect::<String>()
                )));
            }
            let parsed = ZeroizingJsonValue(json::parse(&resp_str)?);
            let ct_b64 = parsed
                .0
                .get("ciphertext")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    DbError::Http("GCP KMS encrypt response missing ciphertext".into())
                })?;
            base64_decode(ct_b64)
        })();
        zeroize_bytes(&mut resp_bytes);
        let ct = match ct_res {
            Ok(c) => c,
            Err(e) => {
                zeroize_bytes(&mut dek);
                return Err(e);
            }
        };
        let dek_vec = dek.to_vec();
        zeroize_bytes(&mut dek);
        Ok((dek_vec, ct))
    }

    fn decrypt_data_key(&self, key_id: &str, wrapped: &[u8]) -> Result<Vec<u8>> {
        let clean_key = key_id.trim_start_matches('/');
        validate_kms_path_segment("GCP key_id", clean_key, true)?;
        let mut req_obj = BTreeMap::new();
        req_obj.insert(
            "ciphertext".into(),
            JsonValue::String(base64_encode(wrapped)),
        );
        let req_val = ZeroizingJsonValue(JsonValue::Object(req_obj));
        let body = req_val.0.to_canonical_string();
        drop(req_val);
        let path = format!("/v1/{clean_key}:decrypt");
        let mut tok = self.resolve_access_token()?;
        let mut auth_hdr = format!("Bearer {tok}");
        zeroize_string(&mut tok);
        let hdrs = [
            ("Content-Type", "application/json"),
            ("Authorization", auth_hdr.as_str()),
        ];
        let http_res = kms_http_post(
            &self.endpoint,
            &path,
            &hdrs,
            body.as_bytes(),
            self.tls.as_ref(),
            self.timeout_secs,
        );
        zeroize_string(&mut auth_hdr);
        let (status, mut resp_bytes) = http_res?;
        let res = (|| -> Result<Vec<u8>> {
            let resp_str = String::from_utf8_lossy(&resp_bytes);
            if !(200..300).contains(&status) {
                return Err(DbError::Http(format!(
                    "GCP KMS decrypt failed (HTTP {status}): {}",
                    resp_str.chars().take(256).collect::<String>()
                )));
            }
            let parsed = ZeroizingJsonValue(json::parse(&resp_str)?);
            let pt_b64 = parsed
                .0
                .get("plaintext")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    DbError::Http("GCP KMS decrypt response missing plaintext".into())
                })?;
            let mut pt = base64_decode(pt_b64)?;
            if pt.len() != 32 {
                let len = pt.len();
                zeroize_bytes(&mut pt);
                return Err(DbError::Corruption(format!(
                    "GCP KMS decrypted DEK invalid length: {len}"
                )));
            }
            Ok(pt)
        })();
        zeroize_bytes(&mut resp_bytes);
        res
    }
}

// ============================================================================
// B3. Azure Key Vault REST API 7.4 KMS Provider (Static / IMDS / Entra OAuth2)
// ============================================================================

/// Azure Key Vault REST API version supported by [`AzureKeyVaultKmsProvider`].
pub const AZURE_KEY_VAULT_API_VERSION: &str = "7.4";
/// Default Azure IMDS endpoint (`http://169.254.169.254`).
pub const AZURE_IMDS_DEFAULT_ENDPOINT: &str = "http://169.254.169.254";
/// Default Azure AD / Entra ID OAuth2 authority (`https://login.microsoftonline.com`).
pub const AZURE_AD_DEFAULT_AUTHORITY: &str = "https://login.microsoftonline.com";
/// Default Azure Key Vault resource URI for Managed Identity & OAuth2 scopes.
pub const AZURE_VAULT_RESOURCE: &str = "https://vault.azure.net";

/// Supported Azure Key Vault 7.4 key-wrap algorithms (`wrapkey` / `unwrapkey`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AzureKeyWrapAlgorithm {
    #[default]
    RsaOaep256,
    RsaOaep,
    A256Kw,
}

impl AzureKeyWrapAlgorithm {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::RsaOaep256 => "RSA-OAEP-256",
            Self::RsaOaep => "RSA-OAEP",
            Self::A256Kw => "A256KW",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "RSA-OAEP-256" | "RSA_OAEP_256" => Ok(Self::RsaOaep256),
            "RSA-OAEP" | "RSA_OAEP" => Ok(Self::RsaOaep),
            "A256KW" => Ok(Self::A256Kw),
            other => Err(DbError::InvalidArgument(format!(
                "unsupported Azure Key Vault wrap algorithm '{other}' (expected RSA-OAEP-256, RSA-OAEP, or A256KW)"
            ))),
        }
    }
}

enum AzureAuthSource {
    StaticBearer(String),
    Imds {
        endpoint: ParsedEndpoint,
        resource: String,
        client_id: Option<String>,
        tls: Option<TlsClientConfig>,
        timeout_secs: u64,
    },
    OAuth2ClientCredentials {
        authority_endpoint: ParsedEndpoint,
        tenant_id: String,
        client_id: String,
        client_secret: String,
        scope: String,
        tls: Option<TlsClientConfig>,
        timeout_secs: u64,
    },
}

impl Drop for AzureAuthSource {
    fn drop(&mut self) {
        match self {
            Self::StaticBearer(tok) => zeroize_string(tok),
            Self::OAuth2ClientCredentials { client_secret, .. } => zeroize_string(client_secret),
            Self::Imds { .. } => {}
        }
    }
}

/// Thread-safe, expiry-aware Azure Key Vault Bearer token manager supporting:
/// - Static Bearer token
/// - Azure IMDS (`GET /metadata/identity/oauth2/token` with `Metadata: true`)
/// - Azure AD / Entra ID OAuth2 Client Credentials (`POST /{tenant}/oauth2/v2.0/token`)
pub struct AzureTokenManager {
    source: AzureAuthSource,
    refresh_margin_secs: u64,
    cached: RwLock<Option<CachedBearerToken>>,
    refresh_count: AtomicU64,
}

impl AzureTokenManager {
    pub fn static_token(token: impl Into<String>) -> Result<Self> {
        let mut token = token.into();
        if token.trim().is_empty() {
            zeroize_string(&mut token);
            return Err(DbError::InvalidArgument(
                "Azure Key Vault static bearer token must not be empty".into(),
            ));
        }
        if let Err(e) = validate_http_header_value("Azure bearer token", &token) {
            zeroize_string(&mut token);
            return Err(e);
        }
        Ok(Self {
            source: AzureAuthSource::StaticBearer(token),
            refresh_margin_secs: 60,
            cached: RwLock::new(None),
            refresh_count: AtomicU64::new(0),
        })
    }

    pub fn imds(
        imds_endpoint_url: Option<&str>,
        resource: Option<String>,
        client_id: Option<String>,
    ) -> Result<Self> {
        let ep_str = imds_endpoint_url.unwrap_or(AZURE_IMDS_DEFAULT_ENDPOINT);
        let ep = parse_kms_endpoint(ep_str)?;
        if !ep.use_tls && !is_loopback_host(&ep.host) && !is_imds_host(&ep.host) {
            return Err(DbError::InvalidArgument(format!(
                "refusing plaintext Azure IMDS endpoint '{}'; must be 169.254.169.254, loopback, or https://",
                ep.host
            )));
        }
        let res = resource
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| AZURE_VAULT_RESOURCE.into());
        Ok(Self {
            source: AzureAuthSource::Imds {
                endpoint: ep,
                resource: res,
                client_id: client_id.filter(|s| !s.trim().is_empty()),
                tls: None,
                timeout_secs: 10,
            },
            refresh_margin_secs: 60,
            cached: RwLock::new(None),
            refresh_count: AtomicU64::new(0),
        })
    }

    pub fn client_credentials(
        authority_url: Option<&str>,
        tenant_id: impl Into<String>,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
    ) -> Result<Self> {
        let auth_str = authority_url.unwrap_or(AZURE_AD_DEFAULT_AUTHORITY);
        let tenant_id = tenant_id.into();
        let client_id = client_id.into();
        let mut client_secret = client_secret.into();
        let ep = match (|| -> Result<ParsedEndpoint> {
            let ep = parse_kms_endpoint(auth_str)?;
            if !ep.use_tls && !is_loopback_host(&ep.host) {
                return Err(DbError::InvalidArgument(format!(
                    "refusing plaintext HTTP Azure AD authority '{}'; use https://",
                    ep.host
                )));
            }
            validate_kms_path_segment("Azure tenant_id", &tenant_id, false)?;
            if client_id.trim().is_empty() || client_secret.trim().is_empty() {
                return Err(DbError::InvalidArgument(
                    "Azure AD client-credentials auth requires non-empty client_id and client_secret"
                        .into(),
                ));
            }
            Ok(ep)
        })() {
            Ok(ep) => ep,
            Err(e) => {
                zeroize_string(&mut client_secret);
                return Err(e);
            }
        };
        Ok(Self {
            source: AzureAuthSource::OAuth2ClientCredentials {
                authority_endpoint: ep,
                tenant_id,
                client_id,
                client_secret,
                scope: format!("{AZURE_VAULT_RESOURCE}/.default"),
                tls: None,
                timeout_secs: 15,
            },
            refresh_margin_secs: 60,
            cached: RwLock::new(None),
            refresh_count: AtomicU64::new(0),
        })
    }

    pub fn with_refresh_margin_secs(mut self, secs: u64) -> Self {
        self.refresh_margin_secs = secs;
        self
    }

    pub fn with_tls(mut self, tls: Option<TlsClientConfig>) -> Self {
        match self.source {
            AzureAuthSource::Imds {
                tls: ref mut t, ..
            }
            | AzureAuthSource::OAuth2ClientCredentials {
                tls: ref mut t, ..
            } => *t = tls,
            AzureAuthSource::StaticBearer(_) => {}
        }
        self
    }

    pub fn refresh_count(&self) -> u64 {
        self.refresh_count.load(AtomicOrdering::Relaxed)
    }

    pub fn invalidate(&self) {
        if let Ok(mut g) = self.cached.write() {
            *g = None;
        }
    }

    fn fetch_fresh(&self) -> Result<CachedBearerToken> {
        let (status, mut resp_bytes) = match &self.source {
            AzureAuthSource::StaticBearer(tok) => {
                return Ok(CachedBearerToken {
                    token: tok.clone(),
                    refresh_at: safe_instant_after(
                        Instant::now(),
                        Duration::from_secs(MAX_CREDENTIAL_TTL_SECS),
                    ),
                });
            }
            AzureAuthSource::Imds {
                endpoint,
                resource,
                client_id,
                tls,
                timeout_secs,
            } => {
                let mut query = format!(
                    "api-version=2018-02-01&resource={}",
                    percent_encode_component(resource)
                );
                if let Some(cid) = client_id {
                    query.push_str("&client_id=");
                    query.push_str(&percent_encode_component(cid));
                }
                imds_http_request(
                    "GET",
                    endpoint,
                    "/metadata/identity/oauth2/token",
                    Some(&query),
                    &[("Metadata", "true")],
                    &[],
                    tls.as_ref(),
                    *timeout_secs,
                )?
            }
            AzureAuthSource::OAuth2ClientCredentials {
                authority_endpoint,
                tenant_id,
                client_id,
                client_secret,
                scope,
                tls,
                timeout_secs,
            } => {
                validate_kms_path_segment("Azure tenant_id", tenant_id, false)?;
                let path = format!("/{tenant_id}/oauth2/v2.0/token");
                let mut form = format!(
                    "grant_type=client_credentials&client_id={}&client_secret={}&scope={}",
                    percent_encode_component(client_id),
                    percent_encode_component(client_secret),
                    percent_encode_component(scope),
                );
                let res = kms_http_post(
                    authority_endpoint,
                    &path,
                    &[("Content-Type", "application/x-www-form-urlencoded")],
                    form.as_bytes(),
                    tls.as_ref(),
                    *timeout_secs,
                );
                zeroize_string(&mut form);
                res?
            }
        };

        let parse_res = (|| -> Result<CachedBearerToken> {
            let resp_str = String::from_utf8_lossy(&resp_bytes);
            if !(200..300).contains(&status) {
                return Err(DbError::Http(format!(
                    "Azure token acquisition failed (HTTP {status}): {}",
                    resp_str.chars().take(256).collect::<String>()
                )));
            }
            let doc = ZeroizingJsonValue(json::parse(&resp_str)?);
            let mut access_token = doc
                .0
                .get("access_token")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    DbError::Http("Azure token response missing access_token".into())
                })?
                .to_string();
            if let Err(e) = validate_http_header_value("Azure access_token", &access_token) {
                zeroize_string(&mut access_token);
                return Err(e);
            }
            let expires_in = parse_expires_in_secs(doc.0.get("expires_in"), 3600);
            let refresh_at = safe_instant_after(
                Instant::now(),
                Duration::from_secs(expires_in.saturating_sub(self.refresh_margin_secs)),
            );
            Ok(CachedBearerToken {
                token: access_token,
                refresh_at,
            })
        })();
        zeroize_bytes(&mut resp_bytes);
        parse_res
    }

    /// Return a live Azure Bearer token, refreshing automatically before `expires_in - refresh_margin_secs`.
    pub fn get_token(&self) -> Result<String> {
        if let AzureAuthSource::StaticBearer(ref tok) = self.source {
            return Ok(tok.clone());
        }
        let now = Instant::now();
        {
            let g = self
                .cached
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if let Some(ref c) = *g
                && now < c.refresh_at
            {
                return Ok(c.token.clone());
            }
        }
        let mut g = self
            .cached
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let now2 = Instant::now();
        if let Some(ref c) = *g
            && now2 < c.refresh_at
        {
            return Ok(c.token.clone());
        }
        let fresh = self.fetch_fresh()?;
        let out = fresh.token.clone();
        self.refresh_count.fetch_add(1, AtomicOrdering::Relaxed);
        *g = Some(fresh);
        Ok(out)
    }
}

/// Real HTTPS/TLS Azure Key Vault REST API 7.4 KMS Provider (`wrapkey` / `unwrapkey`).
///
/// - Wire format: `POST /keys/{name}/{version}/wrapkey?api-version=7.4` & `/unwrapkey?api-version=7.4`
/// - JSON payload: `{"alg":"RSA-OAEP-256","value":"<base64url-no-padding>"}` (also `RSA-OAEP`, `A256KW`)
/// - Authentication: Static Bearer token, Azure IMDS Managed Identity, or Azure AD OAuth2 Client Credentials
/// - Security: strict path-segment & header validation, HTTPS-by-default (loopback tests only),
///   volatile zeroization of DEKs, tokens, and request/response buffers!
#[derive(Clone)]
pub struct AzureKeyVaultKmsProvider {
    endpoint: ParsedEndpoint,
    token_manager: Arc<AzureTokenManager>,
    algorithm: AzureKeyWrapAlgorithm,
    default_key_version: Option<String>,
    tls: Option<TlsClientConfig>,
    timeout_secs: u64,
}

impl AzureKeyVaultKmsProvider {
    /// Construct an Azure Key Vault 7.4 KMS provider authenticated with a static Bearer token.
    pub fn new(vault_url: &str, bearer_token: impl Into<String>) -> Result<Self> {
        let tm = Arc::new(AzureTokenManager::static_token(bearer_token)?);
        Self::with_token_manager(vault_url, tm)
    }

    /// Construct an Azure Key Vault 7.4 KMS provider authenticating via Azure IMDS Managed Identity.
    pub fn with_imds(
        vault_url: &str,
        imds_endpoint_url: Option<&str>,
        client_id: Option<String>,
    ) -> Result<Self> {
        let tm = Arc::new(AzureTokenManager::imds(imds_endpoint_url, None, client_id)?);
        Self::with_token_manager(vault_url, tm)
    }

    /// Construct an Azure Key Vault 7.4 KMS provider authenticating via Azure AD / Entra ID OAuth2 Client Credentials.
    pub fn with_client_credentials(
        vault_url: &str,
        authority_url: Option<&str>,
        tenant_id: impl Into<String>,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
    ) -> Result<Self> {
        let tm = Arc::new(AzureTokenManager::client_credentials(
            authority_url,
            tenant_id,
            client_id,
            client_secret,
        )?);
        Self::with_token_manager(vault_url, tm)
    }

    /// Construct an Azure Key Vault 7.4 KMS provider backed by a custom [`AzureTokenManager`].
    pub fn with_token_manager(
        vault_url: &str,
        token_manager: Arc<AzureTokenManager>,
    ) -> Result<Self> {
        let endpoint = parse_kms_endpoint(vault_url)?;
        if !endpoint.use_tls && !is_loopback_host(&endpoint.host) {
            return Err(DbError::InvalidArgument(format!(
                "refusing plaintext HTTP Azure Key Vault endpoint '{}'; use https://",
                endpoint.host
            )));
        }
        Ok(Self {
            endpoint,
            token_manager,
            algorithm: AzureKeyWrapAlgorithm::RsaOaep256,
            default_key_version: None,
            tls: None,
            timeout_secs: 15,
        })
    }

    pub fn with_algorithm(mut self, algorithm: AzureKeyWrapAlgorithm) -> Self {
        self.algorithm = algorithm;
        self
    }

    /// Set a default Azure Key Vault key version used when `key_id` omits `/{version}`.
    pub fn with_key_version(mut self, version: impl Into<String>) -> Result<Self> {
        let ver = version.into();
        validate_kms_path_segment("Azure key version", &ver, false)?;
        self.default_key_version = Some(ver);
        Ok(self)
    }

    pub fn with_tls(mut self, tls: Option<TlsClientConfig>) -> Self {
        self.tls = tls;
        self
    }

    pub fn with_timeout_secs(mut self, secs: u64) -> Self {
        self.timeout_secs = secs.max(1);
        self
    }

    pub fn token_manager(&self) -> &Arc<AzureTokenManager> {
        &self.token_manager
    }

    fn resolve_key_op_path(&self, key_id: &str, op: &str) -> Result<String> {
        if key_id.is_empty() || key_id.starts_with('/') || key_id.ends_with('/') {
            return Err(DbError::InvalidArgument(
                "Azure Key Vault key_id must be '{name}' or '{name}/{version}' without leading/trailing '/'"
                    .into(),
            ));
        }
        let parts: Vec<&str> = key_id.split('/').collect();
        match parts.as_slice() {
            [name] => {
                validate_kms_path_segment("Azure key name", name, false)?;
                if let Some(ref ver) = self.default_key_version {
                    validate_kms_path_segment("Azure key version", ver, false)?;
                    Ok(format!("/keys/{name}/{ver}/{op}"))
                } else {
                    Ok(format!("/keys/{name}/{op}"))
                }
            }
            [name, ver] => {
                validate_kms_path_segment("Azure key name", name, false)?;
                validate_kms_path_segment("Azure key version", ver, false)?;
                Ok(format!("/keys/{name}/{ver}/{op}"))
            }
            _ => Err(DbError::InvalidArgument(
                "Azure Key Vault key_id must contain at most '{name}/{version}'".into(),
            )),
        }
    }

    fn call_key_op(&self, key_id: &str, op: &str, value_bytes: &[u8]) -> Result<Vec<u8>> {
        let path = self.resolve_key_op_path(key_id, op)?;
        let query = format!("api-version={AZURE_KEY_VAULT_API_VERSION}");
        let mut req_obj = BTreeMap::new();
        req_obj.insert(
            "alg".into(),
            JsonValue::String(self.algorithm.as_str().into()),
        );
        req_obj.insert(
            "value".into(),
            JsonValue::String(base64url_encode(value_bytes)),
        );
        let req_val = ZeroizingJsonValue(JsonValue::Object(req_obj));
        let mut body_bytes = req_val.0.to_canonical_string().into_bytes();
        drop(req_val);

        let mut token = match self.token_manager.get_token() {
            Ok(t) => t,
            Err(e) => {
                zeroize_bytes(&mut body_bytes);
                return Err(e);
            }
        };
        let mut auth_hdr = format!("Bearer {token}");
        zeroize_string(&mut token);
        let hdrs = [
            ("Content-Type", "application/json"),
            ("Authorization", auth_hdr.as_str()),
        ];
        let http_res = kms_http_post_with_query(
            &self.endpoint,
            &path,
            Some(&query),
            &hdrs,
            &body_bytes,
            self.tls.as_ref(),
            self.timeout_secs,
        );
        zeroize_bytes(&mut body_bytes);
        zeroize_string(&mut auth_hdr);
        let (status, mut resp_bytes) = http_res?;
        let parse_res = (|| -> Result<Vec<u8>> {
            let resp_str = String::from_utf8_lossy(&resp_bytes);
            if !(200..300).contains(&status) {
                return Err(DbError::Http(format!(
                    "Azure Key Vault {op} failed (HTTP {status}): {}",
                    resp_str.chars().take(256).collect::<String>()
                )));
            }
            let doc = ZeroizingJsonValue(json::parse(&resp_str)?);
            let val_b64u = doc
                .0
                .get("value")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    DbError::Http(format!(
                        "Azure Key Vault {op} response missing base64url 'value'"
                    ))
                })?;
            base64url_decode(val_b64u)
        })();
        zeroize_bytes(&mut resp_bytes);
        parse_res
    }
}

impl KmsProvider for AzureKeyVaultKmsProvider {
    fn provider_name(&self) -> &str {
        "azure_key_vault"
    }

    fn cache_scope(&self) -> String {
        format!("azure_key_vault:{}", self.endpoint.scope_id())
    }

    fn generate_data_key(&self, key_id: &str) -> Result<(Vec<u8>, Vec<u8>)> {
        let mut dek = generate_random_key()?;
        let wrapped = match self.call_key_op(key_id, "wrapkey", &dek) {
            Ok(w) => w,
            Err(e) => {
                zeroize_bytes(&mut dek);
                return Err(e);
            }
        };
        let dek_vec = dek.to_vec();
        zeroize_bytes(&mut dek);
        Ok((dek_vec, wrapped))
    }

    fn decrypt_data_key(&self, key_id: &str, wrapped: &[u8]) -> Result<Vec<u8>> {
        if wrapped.is_empty() {
            return Err(DbError::Corruption(
                "Azure Key Vault wrapped DEK ciphertext must not be empty".into(),
            ));
        }
        let mut pt = self.call_key_op(key_id, "unwrapkey", wrapped)?;
        if pt.len() != 32 {
            let len = pt.len();
            zeroize_bytes(&mut pt);
            return Err(DbError::Corruption(format!(
                "Azure Key Vault unwrapped DEK invalid length: expected 32, got {len}"
            )));
        }
        Ok(pt)
    }
}

// ============================================================================
// B4. OASIS KMIP 2.0/2.1 Binary TTLV Protocol & HSM KMS Provider over mTLS
// ============================================================================

/// Hard recursion depth cap for OASIS KMIP TTLV structures (prevents stack-overflow DoS).
pub const MAX_TTLV_DEPTH: usize = 16;
/// Hard wire byte-size cap for OASIS KMIP TTLV messages (1 MiB; prevents OOM DoS).
pub const MAX_TTLV_BYTES: usize = 1024 * 1024;

// Official OASIS KMIP 2.0/2.1 TTLV Type identifiers (1 byte)
pub const KMIP_TYPE_STRUCTURE: u8 = 0x01;
pub const KMIP_TYPE_INTEGER: u8 = 0x02;
pub const KMIP_TYPE_LONG_INTEGER: u8 = 0x03;
pub const KMIP_TYPE_BIG_INTEGER: u8 = 0x04;
pub const KMIP_TYPE_ENUMERATION: u8 = 0x05;
pub const KMIP_TYPE_BOOLEAN: u8 = 0x06;
pub const KMIP_TYPE_TEXT_STRING: u8 = 0x07;
pub const KMIP_TYPE_BYTE_STRING: u8 = 0x08;
pub const KMIP_TYPE_DATE_TIME: u8 = 0x09;
pub const KMIP_TYPE_INTERVAL: u8 = 0x0A;

// Official OASIS KMIP 2.0/2.1 Tag constants (3-byte big-endian)
pub const KMIP_TAG_BATCH_COUNT: u32 = 0x42000D;
pub const KMIP_TAG_BATCH_ITEM: u32 = 0x42000F;
pub const KMIP_TAG_BLOCK_CIPHER_MODE: u32 = 0x420011;
pub const KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM: u32 = 0x420028;
pub const KMIP_TAG_CRYPTOGRAPHIC_PARAMETERS: u32 = 0x420036;
pub const KMIP_TAG_IV_COUNTER_NONCE: u32 = 0x42003D;
pub const KMIP_TAG_OPERATION: u32 = 0x42005C;
pub const KMIP_TAG_PADDING_METHOD: u32 = 0x42005F;
pub const KMIP_TAG_PROTOCOL_VERSION: u32 = 0x420069;
pub const KMIP_TAG_PROTOCOL_VERSION_MAJOR: u32 = 0x42006A;
pub const KMIP_TAG_PROTOCOL_VERSION_MINOR: u32 = 0x42006B;
pub const KMIP_TAG_REQUEST_HEADER: u32 = 0x420077;
pub const KMIP_TAG_REQUEST_MESSAGE: u32 = 0x420078;
pub const KMIP_TAG_REQUEST_PAYLOAD: u32 = 0x420079;
pub const KMIP_TAG_RESPONSE_HEADER: u32 = 0x42007A;
pub const KMIP_TAG_RESPONSE_MESSAGE: u32 = 0x42007B;
pub const KMIP_TAG_RESPONSE_PAYLOAD: u32 = 0x42007C;
pub const KMIP_TAG_RESULT_MESSAGE: u32 = 0x42007D;
pub const KMIP_TAG_RESULT_REASON: u32 = 0x42007E;
pub const KMIP_TAG_RESULT_STATUS: u32 = 0x42007F;
pub const KMIP_TAG_TIME_STAMP: u32 = 0x420092;
pub const KMIP_TAG_UNIQUE_IDENTIFIER: u32 = 0x420094;
pub const KMIP_TAG_DATA: u32 = 0x4200C2;
pub const KMIP_TAG_AUTHENTICATED_ENCRYPTION_TAG: u32 = 0x420137;
pub const KMIP_TAG_TAG_LENGTH: u32 = 0x42013A;

// Official OASIS KMIP 2.0/2.1 Operation enumerations
pub const KMIP_OP_GET: u32 = 0x0000000A;
pub const KMIP_OP_ENCRYPT: u32 = 0x0000001F;
pub const KMIP_OP_DECRYPT: u32 = 0x00000020;

// Official OASIS KMIP ResultStatus enumerations
pub const KMIP_RESULT_SUCCESS: u32 = 0x00000000;
pub const KMIP_RESULT_OPERATION_FAILED: u32 = 0x00000001;
pub const KMIP_RESULT_OPERATION_PENDING: u32 = 0x00000002;
pub const KMIP_RESULT_OPERATION_UNDONE: u32 = 0x00000003;

// Official OASIS KMIP Cryptographic Algorithm, Mode & Padding enumerations
pub const KMIP_ALG_AES: u32 = 0x00000003;
pub const KMIP_MODE_CBC: u32 = 0x00000001;
pub const KMIP_MODE_GCM: u32 = 0x00000009;
pub const KMIP_PADDING_NONE: u32 = 0x00000001;
pub const KMIP_PADDING_PKCS5: u32 = 0x00000003;

const KMIP_WRAPPED_MAGIC: &[u8; 5] = b"KMIP1";

struct KmipWrappedParts {
    mode: KmipCipherMode,
    iv: Vec<u8>,
    auth_tag: Vec<u8>,
    ciphertext: Vec<u8>,
}

/// Typed OASIS KMIP 2.0/2.1 TTLV item value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KmipTtlvValue {
    Structure(Vec<KmipTtlvItem>),
    Integer(i32),
    LongInteger(i64),
    BigInteger(Vec<u8>),
    Enumeration(u32),
    Boolean(bool),
    TextString(String),
    ByteString(Vec<u8>),
    DateTime(i64),
    Interval(u32),
}

/// Single OASIS KMIP TTLV binary wire item (`[Tag: 3B][Type: 1B][Length: 4B BE][Value + 8B pad]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KmipTtlvItem {
    pub tag: u32,
    pub value: KmipTtlvValue,
}

impl Drop for KmipTtlvItem {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl KmipTtlvItem {
    pub fn structure(tag: u32, children: Vec<KmipTtlvItem>) -> Self {
        Self {
            tag,
            value: KmipTtlvValue::Structure(children),
        }
    }

    pub fn integer(tag: u32, v: i32) -> Self {
        Self {
            tag,
            value: KmipTtlvValue::Integer(v),
        }
    }

    pub fn enumeration(tag: u32, v: u32) -> Self {
        Self {
            tag,
            value: KmipTtlvValue::Enumeration(v),
        }
    }

    pub fn text(tag: u32, s: impl Into<String>) -> Self {
        Self {
            tag,
            value: KmipTtlvValue::TextString(s.into()),
        }
    }

    pub fn bytes(tag: u32, b: impl Into<Vec<u8>>) -> Self {
        Self {
            tag,
            value: KmipTtlvValue::ByteString(b.into()),
        }
    }

    pub fn datetime(tag: u32, secs: i64) -> Self {
        Self {
            tag,
            value: KmipTtlvValue::DateTime(secs),
        }
    }

    pub fn find_child(&self, tag: u32) -> Option<&KmipTtlvItem> {
        match &self.value {
            KmipTtlvValue::Structure(children) => children.iter().find(|c| c.tag == tag),
            _ => None,
        }
    }

    pub fn as_structure(&self) -> Option<&[KmipTtlvItem]> {
        match &self.value {
            KmipTtlvValue::Structure(children) => Some(children),
            _ => None,
        }
    }

    pub fn as_integer(&self) -> Option<i32> {
        match self.value {
            KmipTtlvValue::Integer(v) => Some(v),
            _ => None,
        }
    }

    pub fn as_enumeration(&self) -> Option<u32> {
        match self.value {
            KmipTtlvValue::Enumeration(v) => Some(v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match &self.value {
            KmipTtlvValue::TextString(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match &self.value {
            KmipTtlvValue::ByteString(b) => Some(b.as_slice()),
            _ => None,
        }
    }

    /// Recursively volatile-zeroize any secret byte/string payloads carried inside this TTLV tree.
    pub fn zeroize(&mut self) {
        match &mut self.value {
            KmipTtlvValue::Structure(children) => {
                for child in children {
                    child.zeroize();
                }
            }
            KmipTtlvValue::ByteString(b) | KmipTtlvValue::BigInteger(b) => zeroize_bytes(b),
            KmipTtlvValue::TextString(s) => zeroize_string(s),
            _ => {}
        }
    }

    /// Encode this item to exact OASIS KMIP TTLV wire bytes (8-byte padded), enforcing
    /// [`MAX_TTLV_DEPTH`] and [`MAX_TTLV_BYTES`], and zeroizing partial buffers on error.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        if let Err(e) = self.encode_into(&mut out, 0) {
            zeroize_bytes(&mut out);
            return Err(e);
        }
        Ok(out)
    }

    fn encode_into(&self, out: &mut Vec<u8>, depth: usize) -> Result<()> {
        if depth > MAX_TTLV_DEPTH {
            return Err(DbError::Codec(format!(
                "KMIP TTLV encode depth exceeded limit ({MAX_TTLV_DEPTH})"
            )));
        }
        if self.tag > 0x00FF_FFFF {
            return Err(DbError::Codec(format!(
                "KMIP TTLV tag 0x{:08x} exceeds 24-bit wire range",
                self.tag
            )));
        }
        let tag_bytes = [
            ((self.tag >> 16) & 0xFF) as u8,
            ((self.tag >> 8) & 0xFF) as u8,
            (self.tag & 0xFF) as u8,
        ];
        match &self.value {
            KmipTtlvValue::Structure(children) => {
                let start = out.len();
                if start + 8 > MAX_TTLV_BYTES {
                    return Err(DbError::PayloadTooLarge(format!(
                        "KMIP TTLV message exceeded {MAX_TTLV_BYTES}-byte limit"
                    )));
                }
                out.extend_from_slice(&tag_bytes);
                out.push(KMIP_TYPE_STRUCTURE);
                out.extend_from_slice(&0u32.to_be_bytes());
                let body_start = out.len();
                for child in children {
                    child.encode_into(out, depth + 1)?;
                }
                let body_len = out.len() - body_start;
                if out.len() > MAX_TTLV_BYTES {
                    return Err(DbError::PayloadTooLarge(format!(
                        "KMIP TTLV message exceeded {MAX_TTLV_BYTES}-byte limit"
                    )));
                }
                out[start + 4..start + 8].copy_from_slice(&(body_len as u32).to_be_bytes());
            }
            KmipTtlvValue::Integer(v) => {
                Self::ensure_capacity_budget(out.len(), 16)?;
                out.extend_from_slice(&tag_bytes);
                out.push(KMIP_TYPE_INTEGER);
                out.extend_from_slice(&4u32.to_be_bytes());
                out.extend_from_slice(&v.to_be_bytes());
                out.extend_from_slice(&[0u8; 4]);
            }
            KmipTtlvValue::LongInteger(v) => {
                Self::ensure_capacity_budget(out.len(), 16)?;
                out.extend_from_slice(&tag_bytes);
                out.push(KMIP_TYPE_LONG_INTEGER);
                out.extend_from_slice(&8u32.to_be_bytes());
                out.extend_from_slice(&v.to_be_bytes());
            }
            KmipTtlvValue::BigInteger(bytes) => {
                let pad = (8 - (bytes.len() % 8)) % 8;
                let total = 8usize
                    .checked_add(bytes.len())
                    .and_then(|v| v.checked_add(pad))
                    .ok_or_else(|| DbError::Codec("KMIP BigInteger length overflow".into()))?;
                Self::ensure_capacity_budget(out.len(), total)?;
                out.extend_from_slice(&tag_bytes);
                out.push(KMIP_TYPE_BIG_INTEGER);
                out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
                out.extend_from_slice(bytes);
                out.resize(out.len() + pad, 0);
            }
            KmipTtlvValue::Enumeration(v) => {
                Self::ensure_capacity_budget(out.len(), 16)?;
                out.extend_from_slice(&tag_bytes);
                out.push(KMIP_TYPE_ENUMERATION);
                out.extend_from_slice(&4u32.to_be_bytes());
                out.extend_from_slice(&v.to_be_bytes());
                out.extend_from_slice(&[0u8; 4]);
            }
            KmipTtlvValue::Boolean(v) => {
                Self::ensure_capacity_budget(out.len(), 16)?;
                out.extend_from_slice(&tag_bytes);
                out.push(KMIP_TYPE_BOOLEAN);
                out.extend_from_slice(&8u32.to_be_bytes());
                out.extend_from_slice(&(if *v { 1u64 } else { 0u64 }).to_be_bytes());
            }
            KmipTtlvValue::TextString(s) => {
                let b = s.as_bytes();
                let pad = (8 - (b.len() % 8)) % 8;
                let total = 8usize
                    .checked_add(b.len())
                    .and_then(|v| v.checked_add(pad))
                    .ok_or_else(|| DbError::Codec("KMIP TextString length overflow".into()))?;
                Self::ensure_capacity_budget(out.len(), total)?;
                out.extend_from_slice(&tag_bytes);
                out.push(KMIP_TYPE_TEXT_STRING);
                out.extend_from_slice(&(b.len() as u32).to_be_bytes());
                out.extend_from_slice(b);
                out.resize(out.len() + pad, 0);
            }
            KmipTtlvValue::ByteString(b) => {
                let pad = (8 - (b.len() % 8)) % 8;
                let total = 8usize
                    .checked_add(b.len())
                    .and_then(|v| v.checked_add(pad))
                    .ok_or_else(|| DbError::Codec("KMIP ByteString length overflow".into()))?;
                Self::ensure_capacity_budget(out.len(), total)?;
                out.extend_from_slice(&tag_bytes);
                out.push(KMIP_TYPE_BYTE_STRING);
                out.extend_from_slice(&(b.len() as u32).to_be_bytes());
                out.extend_from_slice(b);
                out.resize(out.len() + pad, 0);
            }
            KmipTtlvValue::DateTime(v) => {
                Self::ensure_capacity_budget(out.len(), 16)?;
                out.extend_from_slice(&tag_bytes);
                out.push(KMIP_TYPE_DATE_TIME);
                out.extend_from_slice(&8u32.to_be_bytes());
                out.extend_from_slice(&v.to_be_bytes());
            }
            KmipTtlvValue::Interval(v) => {
                Self::ensure_capacity_budget(out.len(), 16)?;
                out.extend_from_slice(&tag_bytes);
                out.push(KMIP_TYPE_INTERVAL);
                out.extend_from_slice(&4u32.to_be_bytes());
                out.extend_from_slice(&v.to_be_bytes());
                out.extend_from_slice(&[0u8; 4]);
            }
        }
        Ok(())
    }

    fn ensure_capacity_budget(cur: usize, add: usize) -> Result<()> {
        if cur
            .checked_add(add)
            .is_none_or(|total| total > MAX_TTLV_BYTES)
        {
            return Err(DbError::PayloadTooLarge(format!(
                "KMIP TTLV message exceeded {MAX_TTLV_BYTES}-byte limit"
            )));
        }
        Ok(())
    }

    /// Decode a complete OASIS KMIP TTLV wire frame, enforcing [`MAX_TTLV_BYTES`],
    /// [`MAX_TTLV_DEPTH`], exact 8-byte padding, and zero trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_TTLV_BYTES {
            return Err(DbError::PayloadTooLarge(format!(
                "KMIP TTLV message {} bytes exceeds {MAX_TTLV_BYTES}-byte limit",
                bytes.len()
            )));
        }
        let (item, consumed) = Self::decode_one(bytes, 0)?;
        if consumed != bytes.len() {
            return Err(DbError::Codec(format!(
                "KMIP TTLV trailing bytes: parsed {consumed} of {} bytes",
                bytes.len()
            )));
        }
        Ok(item)
    }

    fn decode_one(buf: &[u8], depth: usize) -> Result<(Self, usize)> {
        if depth > MAX_TTLV_DEPTH {
            return Err(DbError::Codec(format!(
                "KMIP TTLV nesting depth exceeded limit ({MAX_TTLV_DEPTH})"
            )));
        }
        if buf.len() < 8 {
            return Err(DbError::Codec(format!(
                "truncated KMIP TTLV header: got {} bytes (need 8)",
                buf.len()
            )));
        }
        let tag = ((buf[0] as u32) << 16) | ((buf[1] as u32) << 8) | (buf[2] as u32);
        let item_type = buf[3];
        let len = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]) as usize;
        if len > MAX_TTLV_BYTES {
            return Err(DbError::PayloadTooLarge(format!(
                "KMIP TTLV item length {len} exceeds {MAX_TTLV_BYTES}-byte limit"
            )));
        }
        let pad = (8 - (len % 8)) % 8;
        let padded_len = len
            .checked_add(pad)
            .ok_or_else(|| DbError::Codec("KMIP TTLV padded length overflow".into()))?;
        let total_len = 8usize
            .checked_add(padded_len)
            .ok_or_else(|| DbError::Codec("KMIP TTLV total item length overflow".into()))?;
        if buf.len() < total_len {
            return Err(DbError::Codec(format!(
                "truncated KMIP TTLV body for tag 0x{tag:06x}: need {total_len} bytes, got {}",
                buf.len()
            )));
        }
        let val_slice = &buf[8..8 + len];
        let pad_slice = &buf[8 + len..total_len];

        let value = match item_type {
            KMIP_TYPE_STRUCTURE => {
                if !len.is_multiple_of(8) {
                    return Err(DbError::Codec(format!(
                        "KMIP Structure tag 0x{tag:06x} length {len} is not 8-byte aligned"
                    )));
                }
                let mut children = Vec::new();
                let mut off = 0usize;
                while off < len {
                    let (child, c_len) = Self::decode_one(&val_slice[off..], depth + 1)?;
                    children.push(child);
                    off += c_len;
                }
                KmipTtlvValue::Structure(children)
            }
            KMIP_TYPE_INTEGER => {
                if len != 4 || pad_slice.iter().any(|&b| b != 0) {
                    return Err(DbError::Codec(format!(
                        "invalid KMIP Integer tag 0x{tag:06x} (len={len})"
                    )));
                }
                KmipTtlvValue::Integer(i32::from_be_bytes([
                    val_slice[0],
                    val_slice[1],
                    val_slice[2],
                    val_slice[3],
                ]))
            }
            KMIP_TYPE_LONG_INTEGER => {
                if len != 8 {
                    return Err(DbError::Codec(format!(
                        "invalid KMIP LongInteger tag 0x{tag:06x} (len={len})"
                    )));
                }
                let mut arr = [0u8; 8];
                arr.copy_from_slice(val_slice);
                KmipTtlvValue::LongInteger(i64::from_be_bytes(arr))
            }
            KMIP_TYPE_BIG_INTEGER => {
                if len == 0 || !len.is_multiple_of(8) || pad_slice.iter().any(|&b| b != 0) {
                    return Err(DbError::Codec(format!(
                        "invalid KMIP BigInteger tag 0x{tag:06x} (len={len}, must be non-empty 8-byte aligned with zero padding)"
                    )));
                }
                KmipTtlvValue::BigInteger(val_slice.to_vec())
            }
            KMIP_TYPE_ENUMERATION => {
                if len != 4 || pad_slice.iter().any(|&b| b != 0) {
                    return Err(DbError::Codec(format!(
                        "invalid KMIP Enumeration tag 0x{tag:06x} (len={len})"
                    )));
                }
                KmipTtlvValue::Enumeration(u32::from_be_bytes([
                    val_slice[0],
                    val_slice[1],
                    val_slice[2],
                    val_slice[3],
                ]))
            }
            KMIP_TYPE_BOOLEAN => {
                if len != 8 {
                    return Err(DbError::Codec(format!(
                        "invalid KMIP Boolean tag 0x{tag:06x} (len={len})"
                    )));
                }
                let mut arr = [0u8; 8];
                arr.copy_from_slice(val_slice);
                match u64::from_be_bytes(arr) {
                    0 => KmipTtlvValue::Boolean(false),
                    1 => KmipTtlvValue::Boolean(true),
                    other => {
                        return Err(DbError::Codec(format!(
                            "invalid KMIP Boolean value {other} for tag 0x{tag:06x}"
                        )));
                    }
                }
            }
            KMIP_TYPE_TEXT_STRING => {
                if pad_slice.iter().any(|&b| b != 0) {
                    return Err(DbError::Codec(format!(
                        "non-zero padding in KMIP TextString tag 0x{tag:06x}"
                    )));
                }
                let s = std::str::from_utf8(val_slice).map_err(|_| {
                    DbError::Codec(format!("invalid UTF-8 in KMIP TextString tag 0x{tag:06x}"))
                })?;
                KmipTtlvValue::TextString(s.to_string())
            }
            KMIP_TYPE_BYTE_STRING => {
                if pad_slice.iter().any(|&b| b != 0) {
                    return Err(DbError::Codec(format!(
                        "non-zero padding in KMIP ByteString tag 0x{tag:06x}"
                    )));
                }
                KmipTtlvValue::ByteString(val_slice.to_vec())
            }
            KMIP_TYPE_DATE_TIME => {
                if len != 8 {
                    return Err(DbError::Codec(format!(
                        "invalid KMIP DateTime tag 0x{tag:06x} (len={len})"
                    )));
                }
                let mut arr = [0u8; 8];
                arr.copy_from_slice(val_slice);
                KmipTtlvValue::DateTime(i64::from_be_bytes(arr))
            }
            KMIP_TYPE_INTERVAL => {
                if len != 4 || pad_slice.iter().any(|&b| b != 0) {
                    return Err(DbError::Codec(format!(
                        "invalid KMIP Interval tag 0x{tag:06x} (len={len})"
                    )));
                }
                KmipTtlvValue::Interval(u32::from_be_bytes([
                    val_slice[0],
                    val_slice[1],
                    val_slice[2],
                    val_slice[3],
                ]))
            }
            other => {
                return Err(DbError::Codec(format!(
                    "unsupported KMIP TTLV type 0x{other:02x} for tag 0x{tag:06x}"
                )));
            }
        };
        Ok((Self { tag, value }, total_len))
    }

    /// Read one bounded OASIS KMIP TTLV frame directly from a TCP/TLS stream.
    /// Rejects oversized frames (`> MAX_TTLV_BYTES`) BEFORE allocating body memory!
    pub fn read_from_stream(stream: &mut impl Read) -> Result<Self> {
        let mut hdr = [0u8; 8];
        stream
            .read_exact(&mut hdr)
            .map_err(|e| DbError::Http(format!("KMIP TTLV header read failed: {e}")))?;
        let len = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
        let pad = (8 - (len % 8)) % 8;
        let padded_len = len
            .checked_add(pad)
            .ok_or_else(|| DbError::Codec("KMIP TTLV stream length overflow".into()))?;
        let total = 8usize
            .checked_add(padded_len)
            .ok_or_else(|| DbError::Codec("KMIP TTLV stream total length overflow".into()))?;
        if total > MAX_TTLV_BYTES {
            return Err(DbError::PayloadTooLarge(format!(
                "KMIP TTLV stream frame {total} bytes exceeds {MAX_TTLV_BYTES}-byte limit"
            )));
        }
        let mut buf = vec![0u8; total];
        buf[..8].copy_from_slice(&hdr);
        if padded_len > 0
            && let Err(e) = stream.read_exact(&mut buf[8..])
        {
            zeroize_bytes(&mut buf);
            return Err(DbError::Http(format!("KMIP TTLV body read failed: {e}")));
        }
        let decoded = Self::decode(&buf);
        zeroize_bytes(&mut buf);
        decoded
    }
}

/// Block cipher mode requested from the KMIP 2.0/2.1 HSM for DEK wrapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KmipCipherMode {
    #[default]
    Aes256Gcm,
    Aes256Cbc,
}

impl KmipCipherMode {
    fn kmip_mode_enum(self) -> u32 {
        match self {
            Self::Aes256Gcm => KMIP_MODE_GCM,
            Self::Aes256Cbc => KMIP_MODE_CBC,
        }
    }

    fn kmip_padding_enum(self) -> u32 {
        match self {
            Self::Aes256Gcm => KMIP_PADDING_NONE,
            Self::Aes256Cbc => KMIP_PADDING_PKCS5,
        }
    }

    fn iv_len(self) -> usize {
        match self {
            Self::Aes256Gcm => 12,
            Self::Aes256Cbc => 16,
        }
    }

    fn wire_byte(self) -> u8 {
        match self {
            Self::Aes256Gcm => KMIP_MODE_GCM as u8,
            Self::Aes256Cbc => KMIP_MODE_CBC as u8,
        }
    }

    fn from_wire_byte(b: u8) -> Result<Self> {
        match b as u32 {
            KMIP_MODE_GCM => Ok(Self::Aes256Gcm),
            KMIP_MODE_CBC => Ok(Self::Aes256Cbc),
            other => Err(DbError::Corruption(format!(
                "unsupported KMIP wrapped cipher mode byte 0x{other:02x}"
            ))),
        }
    }
}

/// Real OASIS KMIP 2.0/2.1 Binary TTLV HSM KMS Provider over TLS 1.3 / mTLS (`MaybeTlsStream`).
///
/// Speaks exact OASIS KMIP TTLV frames (`RequestMessage` / `ResponseMessage`, ProtocolVersion 2.1,
/// `Encrypt` / `Decrypt` / `Get`) with bounded TTLV depth (`MAX_TTLV_DEPTH = 16`), bounded wire
/// size (`MAX_TTLV_BYTES = 1 MiB`), strict read/write timeouts, and volatile secret zeroization.
#[derive(Clone)]
pub struct KmipHsmKmsProvider {
    host: String,
    port: u16,
    use_tls: bool,
    tls: Option<TlsClientConfig>,
    protocol_major: i32,
    protocol_minor: i32,
    cipher_mode: KmipCipherMode,
    timeout_secs: u64,
}

impl KmipHsmKmsProvider {
    /// Construct a TLS 1.3 / mTLS OASIS KMIP 2.1 HSM KMS provider (standard port `5696`).
    pub fn new(host: impl Into<String>, port: u16, tls: TlsClientConfig) -> Result<Self> {
        let host = host.into().trim().to_string();
        if host.is_empty() || port == 0 {
            return Err(DbError::InvalidArgument(
                "KMIP HSM provider requires non-empty host and port > 0".into(),
            ));
        }
        validate_http_header_value("KMIP host", &host)?;
        Ok(Self {
            host,
            port,
            use_tls: true,
            tls: Some(tls),
            protocol_major: 2,
            protocol_minor: 1,
            cipher_mode: KmipCipherMode::Aes256Gcm,
            timeout_secs: 15,
        })
    }

    /// Construct a plaintext loopback-only KMIP client strictly for local integration tests.
    /// Fails closed if `host` is not a loopback address!
    pub fn new_plaintext_loopback(host: impl Into<String>, port: u16) -> Result<Self> {
        let host = host.into().trim().to_string();
        if !is_loopback_host(&host) || port == 0 {
            return Err(DbError::InvalidArgument(format!(
                "refusing plaintext KMIP connection to non-loopback host '{host}'; use TLS/mTLS via KmipHsmKmsProvider::new"
            )));
        }
        Ok(Self {
            host,
            port,
            use_tls: false,
            tls: None,
            protocol_major: 2,
            protocol_minor: 1,
            cipher_mode: KmipCipherMode::Aes256Gcm,
            timeout_secs: 15,
        })
    }

    pub fn with_protocol_version(mut self, major: i32, minor: i32) -> Self {
        self.protocol_major = major;
        self.protocol_minor = minor;
        self
    }

    pub fn with_cipher_mode(mut self, mode: KmipCipherMode) -> Self {
        self.cipher_mode = mode;
        self
    }

    pub fn with_timeout_secs(mut self, secs: u64) -> Self {
        self.timeout_secs = secs.max(1);
        self
    }

    fn connect(&self) -> Result<MaybeTlsStream> {
        use std::net::ToSocketAddrs;

        if !self.use_tls && !is_loopback_host(&self.host) {
            return Err(DbError::InvalidArgument(format!(
                "refusing plaintext KMIP connection to non-loopback host '{}'",
                self.host
            )));
        }
        let connect_addr = if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        };
        let dur = Duration::from_secs(self.timeout_secs.max(1));
        let deadline = safe_instant_after(Instant::now(), dur);
        let addrs: Vec<_> = connect_addr
            .to_socket_addrs()
            .map_err(|e| DbError::Http(format!("KMIP DNS resolve for {connect_addr} failed: {e}")))?
            .collect();
        if addrs.is_empty() {
            return Err(DbError::Http(format!(
                "KMIP DNS resolve returned no addresses for {connect_addr}"
            )));
        }
        if !self.use_tls && addrs.iter().any(|sa| !sa.ip().is_loopback()) {
            return Err(DbError::InvalidArgument(format!(
                "refusing plaintext KMIP call: '{}' resolved to non-loopback address",
                self.host
            )));
        }
        let mut tcp_opt = None;
        let mut last_err = None;
        for sock_addr in addrs {
            if !self.use_tls && !sock_addr.ip().is_loopback() {
                return Err(DbError::InvalidArgument(format!(
                    "refusing plaintext KMIP connection to non-loopback address {sock_addr}"
                )));
            }
            let rem = deadline
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(1));
            match TcpStream::connect_timeout(&sock_addr, rem) {
                Ok(s) => {
                    tcp_opt = Some(s);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
            if Instant::now() >= deadline {
                break;
            }
        }
        let tcp = tcp_opt.ok_or_else(|| {
            DbError::Http(format!(
                "KMIP TCP connect to {connect_addr} failed: {}",
                last_err
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "timeout".into())
            ))
        })?;
        let _ = tcp.set_read_timeout(Some(dur));
        let _ = tcp.set_write_timeout(Some(dur));

        let stream = if self.use_tls {
            let tls = match &self.tls {
                Some(t) => t.clone(),
                None => TlsClientConfig::from_pem_files(None, None, None)?,
            };
            tls.connect_with_deadline(&self.host, tcp, deadline)?
        } else {
            MaybeTlsStream::Plain(tcp)
        };
        let _ = stream.set_read_timeout(Some(dur));
        let _ = stream.set_write_timeout(Some(dur));
        Ok(stream)
    }

    fn build_request_message(&self, operation: u32, payload_items: Vec<KmipTtlvItem>) -> KmipTtlvItem {
        KmipTtlvItem::structure(
            KMIP_TAG_REQUEST_MESSAGE,
            vec![
                KmipTtlvItem::structure(
                    KMIP_TAG_REQUEST_HEADER,
                    vec![
                        KmipTtlvItem::structure(
                            KMIP_TAG_PROTOCOL_VERSION,
                            vec![
                                KmipTtlvItem::integer(
                                    KMIP_TAG_PROTOCOL_VERSION_MAJOR,
                                    self.protocol_major,
                                ),
                                KmipTtlvItem::integer(
                                    KMIP_TAG_PROTOCOL_VERSION_MINOR,
                                    self.protocol_minor,
                                ),
                            ],
                        ),
                        KmipTtlvItem::integer(KMIP_TAG_BATCH_COUNT, 1),
                    ],
                ),
                KmipTtlvItem::structure(
                    KMIP_TAG_BATCH_ITEM,
                    vec![
                        KmipTtlvItem::enumeration(KMIP_TAG_OPERATION, operation),
                        KmipTtlvItem::structure(KMIP_TAG_REQUEST_PAYLOAD, payload_items),
                    ],
                ),
            ],
        )
    }

    fn execute_kmip_request(
        &self,
        expected_op: u32,
        mut req: KmipTtlvItem,
    ) -> Result<KmipTtlvItem> {
        let mut wire = req.encode()?;
        req.zeroize();
        let mut stream = match self.connect() {
            Ok(s) => s,
            Err(e) => {
                zeroize_bytes(&mut wire);
                return Err(e);
            }
        };
        let write_res = stream
            .write_all(&wire)
            .and_then(|()| stream.flush())
            .map_err(|e| DbError::Http(format!("KMIP TTLV write failed: {e}")));
        zeroize_bytes(&mut wire);
        write_res?;

        let mut resp = KmipTtlvItem::read_from_stream(&mut stream)?;
        if resp.tag != KMIP_TAG_RESPONSE_MESSAGE {
            let tag = resp.tag;
            resp.zeroize();
            return Err(DbError::Codec(format!(
                "expected KMIP ResponseMessage (0x{KMIP_TAG_RESPONSE_MESSAGE:06x}), got 0x{tag:06x}"
            )));
        }
        let header = resp.find_child(KMIP_TAG_RESPONSE_HEADER).ok_or_else(|| {
            DbError::Codec("KMIP ResponseMessage missing ResponseHeader".into())
        })?;
        let batch_count = header
            .find_child(KMIP_TAG_BATCH_COUNT)
            .and_then(|c| c.as_integer())
            .unwrap_or(0);
        if batch_count != 1 {
            resp.zeroize();
            return Err(DbError::Codec(format!(
                "KMIP ResponseHeader invalid BatchCount {batch_count} (expected exactly 1)"
            )));
        }
        let children = resp.as_structure().ok_or_else(|| {
            DbError::Codec("KMIP ResponseMessage must be a Structure".into())
        })?;
        let batch_items: Vec<&KmipTtlvItem> = children
            .iter()
            .filter(|c| c.tag == KMIP_TAG_BATCH_ITEM)
            .collect();
        if batch_items.len() != 1 {
            let found = batch_items.len();
            resp.zeroize();
            return Err(DbError::Codec(format!(
                "KMIP ResponseMessage must contain exactly 1 BatchItem, found {found}"
            )));
        }
        let batch_item = batch_items[0];
        let op = batch_item
            .find_child(KMIP_TAG_OPERATION)
            .and_then(|c| c.as_enumeration())
            .ok_or_else(|| {
                DbError::Codec(
                    "KMIP Response BatchItem missing required Operation enumeration".into(),
                )
            })?;
        if op != expected_op {
            resp.zeroize();
            return Err(DbError::Codec(format!(
                "KMIP Response BatchItem operation mismatch: expected 0x{expected_op:08x}, got 0x{op:08x}"
            )));
        }
        let status = batch_item
            .find_child(KMIP_TAG_RESULT_STATUS)
            .and_then(|c| c.as_enumeration())
            .ok_or_else(|| DbError::Codec("KMIP BatchItem missing ResultStatus".into()))?;
        if status != KMIP_RESULT_SUCCESS {
            let reason = batch_item
                .find_child(KMIP_TAG_RESULT_REASON)
                .and_then(|c| c.as_enumeration());
            let msg = batch_item
                .find_child(KMIP_TAG_RESULT_MESSAGE)
                .and_then(|c| c.as_str())
                .unwrap_or("KMIP operation failed")
                .to_string();
            resp.zeroize();
            return Err(DbError::PermissionDenied(format!(
                "KMIP HSM returned ResultStatus=0x{status:08x} (reason={reason:?}): {msg}"
            )));
        }
        let payload = batch_item
            .find_child(KMIP_TAG_RESPONSE_PAYLOAD)
            .cloned()
            .ok_or_else(|| DbError::Codec("KMIP BatchItem missing ResponsePayload".into()))?;
        resp.zeroize();
        Ok(payload)
    }

    fn build_crypto_params(mode: KmipCipherMode) -> KmipTtlvItem {
        let mut params = vec![
            KmipTtlvItem::enumeration(KMIP_TAG_BLOCK_CIPHER_MODE, mode.kmip_mode_enum()),
            KmipTtlvItem::enumeration(KMIP_TAG_PADDING_METHOD, mode.kmip_padding_enum()),
            KmipTtlvItem::enumeration(KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM, KMIP_ALG_AES),
        ];
        if mode == KmipCipherMode::Aes256Gcm {
            params.push(KmipTtlvItem::integer(KMIP_TAG_TAG_LENGTH, 16));
        }
        KmipTtlvItem::structure(KMIP_TAG_CRYPTOGRAPHIC_PARAMETERS, params)
    }

    fn validate_kmip_key_id(key_id: &str) -> Result<()> {
        if key_id.is_empty() || key_id.len() > 256 {
            return Err(DbError::InvalidArgument(
                "KMIP UniqueIdentifier must be 1..=256 bytes".into(),
            ));
        }
        validate_http_header_value("KMIP UniqueIdentifier", key_id)?;
        Ok(())
    }

    fn encode_wrapped_envelope(
        mode: KmipCipherMode,
        iv: &[u8],
        auth_tag: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>> {
        if iv.len() > u16::MAX as usize || auth_tag.len() > u16::MAX as usize {
            return Err(DbError::Codec("KMIP IV or auth tag exceeds u16 length".into()));
        }
        let mut out = Vec::with_capacity(5 + 1 + 2 + iv.len() + 2 + auth_tag.len() + 4 + ciphertext.len());
        out.extend_from_slice(KMIP_WRAPPED_MAGIC);
        out.push(mode.wire_byte());
        out.extend_from_slice(&(iv.len() as u16).to_be_bytes());
        out.extend_from_slice(iv);
        out.extend_from_slice(&(auth_tag.len() as u16).to_be_bytes());
        out.extend_from_slice(auth_tag);
        out.extend_from_slice(&(ciphertext.len() as u32).to_be_bytes());
        out.extend_from_slice(ciphertext);
        Ok(out)
    }

    fn decode_wrapped_envelope(wrapped: &[u8]) -> Result<KmipWrappedParts> {
        if wrapped.len() < 14 || &wrapped[..5] != KMIP_WRAPPED_MAGIC {
            return Err(DbError::Corruption(
                "invalid KMIP wrapped DEK envelope magic (expected KMIP1)".into(),
            ));
        }
        let mode = KmipCipherMode::from_wire_byte(wrapped[5])?;
        let iv_len = u16::from_be_bytes([wrapped[6], wrapped[7]]) as usize;
        let iv_end = 8usize
            .checked_add(iv_len)
            .ok_or_else(|| DbError::Corruption("KMIP wrapped IV length overflow".into()))?;
        if iv_end + 2 > wrapped.len() {
            return Err(DbError::Corruption("truncated KMIP wrapped IV".into()));
        }
        let iv = wrapped[8..iv_end].to_vec();
        let tag_len = u16::from_be_bytes([wrapped[iv_end], wrapped[iv_end + 1]]) as usize;
        let tag_start = iv_end + 2;
        let tag_end = tag_start
            .checked_add(tag_len)
            .ok_or_else(|| DbError::Corruption("KMIP wrapped tag length overflow".into()))?;
        if tag_end + 4 > wrapped.len() {
            return Err(DbError::Corruption("truncated KMIP wrapped auth tag".into()));
        }
        let auth_tag = wrapped[tag_start..tag_end].to_vec();
        let ct_len = u32::from_be_bytes([
            wrapped[tag_end],
            wrapped[tag_end + 1],
            wrapped[tag_end + 2],
            wrapped[tag_end + 3],
        ]) as usize;
        let ct_start = tag_end + 4;
        let ct_end = ct_start
            .checked_add(ct_len)
            .ok_or_else(|| DbError::Corruption("KMIP wrapped ciphertext length overflow".into()))?;
        if ct_end != wrapped.len() || ct_len == 0 {
            return Err(DbError::Corruption(
                "KMIP wrapped ciphertext length mismatch or empty".into(),
            ));
        }
        Ok(KmipWrappedParts {
            mode,
            iv,
            auth_tag,
            ciphertext: wrapped[ct_start..ct_end].to_vec(),
        })
    }

    /// Issue a KMIP 2.1 `Get` (`0x0000000A`) request for `key_id` and return the `ResponsePayload`.
    pub fn get_managed_object(&self, key_id: &str) -> Result<KmipTtlvItem> {
        Self::validate_kmip_key_id(key_id)?;
        let req = self.build_request_message(
            KMIP_OP_GET,
            vec![KmipTtlvItem::text(KMIP_TAG_UNIQUE_IDENTIFIER, key_id)],
        );
        self.execute_kmip_request(KMIP_OP_GET, req)
    }
}

impl KmsProvider for KmipHsmKmsProvider {
    fn provider_name(&self) -> &str {
        "kmip_hsm"
    }

    fn cache_scope(&self) -> String {
        let scheme = if self.use_tls { "kmip+tls" } else { "kmip+tcp" };
        format!(
            "kmip_hsm:{scheme}://{}:{}:{:?}",
            self.host, self.port, self.cipher_mode
        )
    }

    fn generate_data_key(&self, key_id: &str) -> Result<(Vec<u8>, Vec<u8>)> {
        Self::validate_kmip_key_id(key_id)?;
        let mut dek = generate_random_key()?;
        let mut iv = vec![0u8; self.cipher_mode.iv_len()];
        if let Err(e) = getrandom::getrandom(&mut iv) {
            zeroize_bytes(&mut dek);
            return Err(DbError::Corruption(format!("KMIP CSPRNG IV failed: {e}")));
        }
        let req = self.build_request_message(
            KMIP_OP_ENCRYPT,
            vec![
                KmipTtlvItem::text(KMIP_TAG_UNIQUE_IDENTIFIER, key_id),
                Self::build_crypto_params(self.cipher_mode),
                KmipTtlvItem::bytes(KMIP_TAG_DATA, dek.to_vec()),
                KmipTtlvItem::bytes(KMIP_TAG_IV_COUNTER_NONCE, iv.clone()),
            ],
        );
        let mut payload = match self.execute_kmip_request(KMIP_OP_ENCRYPT, req) {
            Ok(p) => p,
            Err(e) => {
                zeroize_bytes(&mut dek);
                return Err(e);
            }
        };
        let ct = match payload
            .find_child(KMIP_TAG_DATA)
            .and_then(|c| c.as_bytes())
            .filter(|b| !b.is_empty())
        {
            Some(c) => c.to_vec(),
            None => {
                payload.zeroize();
                zeroize_bytes(&mut dek);
                return Err(DbError::Codec(
                    "KMIP Encrypt ResponsePayload missing non-empty Data".into(),
                ));
            }
        };
        let effective_iv = payload
            .find_child(KMIP_TAG_IV_COUNTER_NONCE)
            .and_then(|c| c.as_bytes())
            .filter(|b| !b.is_empty())
            .map(|b| b.to_vec())
            .unwrap_or(iv);
        if effective_iv.len() != self.cipher_mode.iv_len() {
            payload.zeroize();
            zeroize_bytes(&mut dek);
            return Err(DbError::Corruption(format!(
                "KMIP Encrypt returned invalid IV length {} for {:?} (expected {})",
                effective_iv.len(),
                self.cipher_mode,
                self.cipher_mode.iv_len()
            )));
        }
        let auth_tag = payload
            .find_child(KMIP_TAG_AUTHENTICATED_ENCRYPTION_TAG)
            .and_then(|c| c.as_bytes())
            .map(|b| b.to_vec())
            .unwrap_or_default();
        payload.zeroize();

        match self.cipher_mode {
            KmipCipherMode::Aes256Gcm => {
                if auth_tag.len() != 16 {
                    zeroize_bytes(&mut dek);
                    return Err(DbError::Corruption(format!(
                        "KMIP Encrypt AES-256-GCM requires 16-byte AuthenticatedEncryptionTag, got {} bytes",
                        auth_tag.len()
                    )));
                }
            }
            KmipCipherMode::Aes256Cbc => {
                if !auth_tag.is_empty() {
                    zeroize_bytes(&mut dek);
                    return Err(DbError::Corruption(format!(
                        "KMIP Encrypt AES-256-CBC must not include AuthenticatedEncryptionTag (got {} bytes)",
                        auth_tag.len()
                    )));
                }
            }
        }

        let wrapped = match Self::encode_wrapped_envelope(self.cipher_mode, &effective_iv, &auth_tag, &ct) {
            Ok(w) => w,
            Err(e) => {
                zeroize_bytes(&mut dek);
                return Err(e);
            }
        };
        let dek_vec = dek.to_vec();
        zeroize_bytes(&mut dek);
        Ok((dek_vec, wrapped))
    }

    fn decrypt_data_key(&self, key_id: &str, wrapped: &[u8]) -> Result<Vec<u8>> {
        Self::validate_kmip_key_id(key_id)?;
        let KmipWrappedParts {
            mode,
            iv,
            auth_tag,
            ciphertext: ct,
        } = Self::decode_wrapped_envelope(wrapped)?;
        if mode != self.cipher_mode {
            return Err(DbError::PermissionDenied(format!(
                "KMIP wrapped DEK cipher mode mismatch/downgrade rejected: envelope has {:?}, provider requires {:?}",
                mode, self.cipher_mode
            )));
        }
        if iv.len() != mode.iv_len() {
            return Err(DbError::Corruption(format!(
                "KMIP wrapped DEK invalid IV length {} for {:?} (expected {})",
                iv.len(),
                mode,
                mode.iv_len()
            )));
        }
        let mut items = vec![
            KmipTtlvItem::text(KMIP_TAG_UNIQUE_IDENTIFIER, key_id),
            Self::build_crypto_params(mode),
            KmipTtlvItem::bytes(KMIP_TAG_DATA, ct),
            KmipTtlvItem::bytes(KMIP_TAG_IV_COUNTER_NONCE, iv),
        ];
        match mode {
            KmipCipherMode::Aes256Gcm => {
                if auth_tag.len() != 16 {
                    return Err(DbError::Corruption(format!(
                        "KMIP AES-256-GCM wrapped DEK requires 16-byte AuthenticatedEncryptionTag, got {} bytes",
                        auth_tag.len()
                    )));
                }
                items.push(KmipTtlvItem::bytes(
                    KMIP_TAG_AUTHENTICATED_ENCRYPTION_TAG,
                    auth_tag,
                ));
            }
            KmipCipherMode::Aes256Cbc => {
                if !auth_tag.is_empty() {
                    return Err(DbError::Corruption(format!(
                        "KMIP AES-256-CBC wrapped DEK must have empty auth tag, got {} bytes",
                        auth_tag.len()
                    )));
                }
            }
        }
        let req = self.build_request_message(KMIP_OP_DECRYPT, items);
        let mut payload = self.execute_kmip_request(KMIP_OP_DECRYPT, req)?;
        let pt_opt = payload
            .find_child(KMIP_TAG_DATA)
            .and_then(|c| c.as_bytes())
            .map(|b| b.to_vec());
        payload.zeroize();
        let mut pt = pt_opt.ok_or_else(|| {
            DbError::Codec("KMIP Decrypt ResponsePayload missing Data".into())
        })?;
        if pt.len() != 32 {
            let len = pt.len();
            zeroize_bytes(&mut pt);
            return Err(DbError::Corruption(format!(
                "KMIP HSM unwrapped DEK invalid length: expected 32, got {len}"
            )));
        }
        Ok(pt)
    }
}

fn current_amz_dates() -> (String, String) {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    // Howard Hinnant civil-from-days algorithm (UTC proleptic Gregorian)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    let date_stamp = format!("{year:04}{m:02}{d:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{min:02}{sec:02}Z");
    (amz_date, date_stamp)
}

/// Persisted wrapped DEK envelope record (never stores plaintext DEK on disk!).
#[derive(Debug, Clone)]
pub struct WrappedDekEnvelope {
    pub kid: u32,
    pub key_id: String,
    pub provider: String,
    pub wrapped_b64: String,
    pub created_ns: u64,
    pub legacy_kdf: bool,
}

impl WrappedDekEnvelope {
    fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("kid".into(), JsonValue::Int(self.kid as i64));
        m.insert("key_id".into(), JsonValue::String(self.key_id.clone()));
        m.insert("provider".into(), JsonValue::String(self.provider.clone()));
        m.insert(
            "wrapped_b64".into(),
            JsonValue::String(self.wrapped_b64.clone()),
        );
        m.insert("created_ns".into(), JsonValue::Int(self.created_ns as i64));
        if self.legacy_kdf {
            m.insert("legacy_kdf".into(), JsonValue::Bool(true));
        }
        JsonValue::Object(m)
    }

    fn from_json(v: &JsonValue, default_legacy_kdf: bool) -> Result<Self> {
        Ok(Self {
            kid: v
                .get("kid")
                .and_then(|x| x.as_u64())
                .ok_or_else(|| DbError::Corruption("wrapped DEK envelope missing kid".into()))?
                as u32,
            key_id: v
                .get("key_id")
                .and_then(|x| x.as_str())
                .ok_or_else(|| DbError::Corruption("wrapped DEK envelope missing key_id".into()))?
                .to_string(),
            provider: v
                .get("provider")
                .and_then(|x| x.as_str())
                .unwrap_or("local")
                .to_string(),
            wrapped_b64: v
                .get("wrapped_b64")
                .and_then(|x| x.as_str())
                .ok_or_else(|| {
                    DbError::Corruption("wrapped DEK envelope missing wrapped_b64".into())
                })?
                .to_string(),
            created_ns: v
                .get("created_ns")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
            legacy_kdf: v
                .get("legacy_kdf")
                .and_then(|x| x.as_bool())
                .unwrap_or(default_legacy_kdf),
        })
    }
}

/// Structured audit report returned by `KmsEnvelopeManager::rotate_active_key`.
#[derive(Debug, Clone)]
pub struct KmsRotationReport {
    pub provider: String,
    pub key_id: String,
    pub old_kid: u32,
    pub new_kid: u32,
    pub total_versions: usize,
    pub rotated_ns: u64,
}

impl KmsRotationReport {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("provider".into(), JsonValue::String(self.provider.clone()));
        m.insert("key_id".into(), JsonValue::String(self.key_id.clone()));
        m.insert("old_kid".into(), JsonValue::Int(self.old_kid as i64));
        m.insert("new_kid".into(), JsonValue::Int(self.new_kid as i64));
        m.insert(
            "total_versions".into(),
            JsonValue::Int(self.total_versions as i64),
        );
        m.insert("rotated_ns".into(), JsonValue::Int(self.rotated_ns as i64));
        JsonValue::Object(m)
    }
}

/// Cache lookup key for [`KmsDekCache`]: `(provider, key_id, blake3(wrapped_dek))`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DekCacheKey {
    pub provider: String,
    pub key_id: String,
    pub wrapped_dek_blake3: [u8; 32],
}

impl DekCacheKey {
    pub fn new(provider: &str, key_id: &str, wrapped_dek: &[u8]) -> Self {
        Self {
            provider: provider.to_string(),
            key_id: key_id.to_string(),
            wrapped_dek_blake3: crate::crypto::blake3::hash(wrapped_dek),
        }
    }
}

struct ZeroizedDekEntry {
    dek: [u8; 32],
    expires_at: Instant,
    last_access_seq: AtomicU64,
}

impl Drop for ZeroizedDekEntry {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.dek);
    }
}

/// Snapshot of [`KmsDekCache`] telemetry counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KmsDekCacheStats {
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub invalidations: u64,
    pub entries: usize,
}

/// Bounded (`max_entries`), TTL-enforced in-memory unwrapped-DEK cache storing volatile-zeroized
/// `[u8; 32]` entries keyed by `(provider, key_id, blake3(wrapped_dek))`.
///
/// Supports explicit `invalidate_key(key_id)` and `clear_and_zeroize()` so rotation, key
/// revocation, crypto-shredding, and vault-lock immediately wipe cached DEKs from RAM!
pub struct KmsDekCache {
    max_entries: usize,
    ttl: Duration,
    entries: RwLock<HashMap<DekCacheKey, ZeroizedDekEntry>>,
    access_seq: AtomicU64,
    hits: AtomicU64,
    misses: AtomicU64,
    evictions: AtomicU64,
    invalidations: AtomicU64,
}

impl KmsDekCache {
    /// Create a bounded `KmsDekCache` with capacity `max_entries` and TTL `ttl_secs` seconds.
    pub fn new(max_entries: usize, ttl_secs: u64) -> Self {
        Self::with_ttl_duration(max_entries, Duration::from_secs(ttl_secs))
    }

    /// Create a bounded `KmsDekCache` with an arbitrary [`Duration`] TTL.
    pub fn with_ttl_duration(max_entries: usize, ttl: Duration) -> Self {
        Self {
            max_entries,
            ttl,
            entries: RwLock::new(HashMap::new()),
            access_seq: AtomicU64::new(1),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
            invalidations: AtomicU64::new(0),
        }
    }

    pub fn max_entries(&self) -> usize {
        self.max_entries
    }

    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    /// Look up a cached 32-byte DEK by `(provider, key_id, blake3(wrapped_dek))`.
    /// Expired entries are immediately removed, volatile-zeroized, and reported as a miss!
    pub fn get(&self, provider: &str, key_id: &str, wrapped_dek: &[u8]) -> Option<[u8; 32]> {
        if self.max_entries == 0 || self.ttl.is_zero() {
            self.misses.fetch_add(1, AtomicOrdering::Relaxed);
            return None;
        }
        let key = DekCacheKey::new(provider, key_id, wrapped_dek);
        let now = Instant::now();
        let mut expired = false;
        {
            if let Ok(g) = self.entries.read()
                && let Some(entry) = g.get(&key)
            {
                if now < entry.expires_at {
                    let seq = self.access_seq.fetch_add(1, AtomicOrdering::Relaxed);
                    entry.last_access_seq.store(seq, AtomicOrdering::Relaxed);
                    self.hits.fetch_add(1, AtomicOrdering::Relaxed);
                    return Some(entry.dek);
                }
                expired = true;
            }
        }
        if expired
            && let Ok(mut g) = self.entries.write()
            && let Some(mut entry) = g.remove(&key)
        {
            zeroize_bytes(&mut entry.dek);
            self.evictions.fetch_add(1, AtomicOrdering::Relaxed);
        }
        self.misses.fetch_add(1, AtomicOrdering::Relaxed);
        None
    }

    /// Insert an unwrapped 32-byte DEK into the bounded TTL cache.
    /// Sweeps expired entries first; if still at `max_entries`, evicts and volatile-zeroizes
    /// the oldest entry before inserting.
    pub fn insert(&self, provider: &str, key_id: &str, wrapped_dek: &[u8], mut dek: [u8; 32]) {
        if self.max_entries == 0 || self.ttl.is_zero() {
            zeroize_bytes(&mut dek);
            return;
        }
        let key = DekCacheKey::new(provider, key_id, wrapped_dek);
        let now = Instant::now();
        let seq = self.access_seq.fetch_add(1, AtomicOrdering::Relaxed);
        if let Ok(mut g) = self.entries.write() {
            // Re-inserting an existing key refreshes its TTL and zeroizes any prior copy.
            if let Some(mut old) = g.remove(&key) {
                zeroize_bytes(&mut old.dek);
            }
            // Sweep expired entries first to reclaim capacity cleanly.
            let expired_keys: Vec<DekCacheKey> = g
                .iter()
                .filter_map(|(k, v)| if now >= v.expires_at { Some(k.clone()) } else { None })
                .collect();
            for ek in expired_keys {
                if let Some(mut e) = g.remove(&ek) {
                    zeroize_bytes(&mut e.dek);
                    self.evictions.fetch_add(1, AtomicOrdering::Relaxed);
                }
            }
            // Evict least-recently-inserted/accessed entry if still at max capacity.
            while g.len() >= self.max_entries {
                let victim = g
                    .iter()
                    .min_by_key(|(_, v)| v.last_access_seq.load(AtomicOrdering::Relaxed))
                    .map(|(k, _)| k.clone());
                let Some(vk) = victim else {
                    break;
                };
                if let Some(mut e) = g.remove(&vk) {
                    zeroize_bytes(&mut e.dek);
                    self.evictions.fetch_add(1, AtomicOrdering::Relaxed);
                }
            }
            g.insert(
                key,
                ZeroizedDekEntry {
                    dek,
                    expires_at: safe_instant_after(now, self.ttl),
                    last_access_seq: AtomicU64::new(seq),
                },
            );
        }
        zeroize_bytes(&mut dek);
    }

    /// Immediately evict and volatile-zeroize every cached DEK associated with `key_id`.
    /// Returns the number of cached DEKs wiped from RAM.
    pub fn invalidate_key(&self, key_id: &str) -> usize {
        let Ok(mut g) = self.entries.write() else {
            return 0;
        };
        let to_remove: Vec<DekCacheKey> = g
            .keys()
            .filter(|k| k.key_id == key_id)
            .cloned()
            .collect();
        let mut count = 0usize;
        for k in to_remove {
            if let Some(mut entry) = g.remove(&k) {
                zeroize_bytes(&mut entry.dek);
                count += 1;
            }
        }
        if count > 0 {
            self.invalidations
                .fetch_add(count as u64, AtomicOrdering::Relaxed);
        }
        count
    }

    /// Immediately evict and volatile-zeroize every cached DEK associated with `provider`.
    pub fn invalidate_provider(&self, provider: &str) -> usize {
        let Ok(mut g) = self.entries.write() else {
            return 0;
        };
        let to_remove: Vec<DekCacheKey> = g
            .keys()
            .filter(|k| k.provider == provider)
            .cloned()
            .collect();
        let mut count = 0usize;
        for k in to_remove {
            if let Some(mut entry) = g.remove(&k) {
                zeroize_bytes(&mut entry.dek);
                count += 1;
            }
        }
        if count > 0 {
            self.invalidations
                .fetch_add(count as u64, AtomicOrdering::Relaxed);
        }
        count
    }

    /// Immediately volatile-zeroize EVERY cached DEK in RAM and clear the cache.
    pub fn clear_and_zeroize(&self) {
        if let Ok(mut g) = self.entries.write() {
            let removed = g.len() as u64;
            for entry in g.values_mut() {
                zeroize_bytes(&mut entry.dek);
            }
            g.clear();
            if removed > 0 {
                self.invalidations.fetch_add(removed, AtomicOrdering::Relaxed);
            }
        }
    }

    pub fn len(&self) -> usize {
        self.entries.read().map(|g| g.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn stats(&self) -> KmsDekCacheStats {
        KmsDekCacheStats {
            hits: self.hits.load(AtomicOrdering::Relaxed),
            misses: self.misses.load(AtomicOrdering::Relaxed),
            evictions: self.evictions.load(AtomicOrdering::Relaxed),
            invalidations: self.invalidations.load(AtomicOrdering::Relaxed),
            entries: self.len(),
        }
    }
}

impl Drop for KmsDekCache {
    fn drop(&mut self) {
        self.clear_and_zeroize();
    }
}

struct EnvelopeManagerState {
    active_kid: u32,
    envelopes: BTreeMap<u32, WrappedDekEnvelope>,
    keyring: Option<KeyRing>,
    /// True when `keyring` was supplied externally (for example a static key ring) rather than
    /// bootstrapped from this manager's envelope manifest.
    external_keyring: bool,
}

/// Manages KMS envelope DEK wrapping, durable atomic envelope persistence, bounded zeroized
/// TTL-cached unwrapping ([`KmsDekCache`]), and zero-downtime live key rotation synchronized with
/// TrajectDB's `KeyRing`.
pub struct KmsEnvelopeManager {
    provider: Arc<dyn KmsProvider>,
    key_id: String,
    envelope_path: PathBuf,
    dek_cache: KmsDekCache,
    cache_epoch: AtomicU64,
    locked: AtomicBool,
    state: RwLock<EnvelopeManagerState>,
}

impl Drop for KmsEnvelopeManager {
    fn drop(&mut self) {
        self.dek_cache.clear_and_zeroize();
    }
}

impl KmsEnvelopeManager {
    pub fn open(
        provider: Arc<dyn KmsProvider>,
        key_id: impl Into<String>,
        envelope_path: impl AsRef<Path>,
        cache_ttl: Duration,
    ) -> Result<Self> {
        Self::open_with_cache_capacity(provider, key_id, envelope_path, cache_ttl, 1024)
    }

    /// Open a `KmsEnvelopeManager` with an explicit [`KmsDekCache`] maximum entry capacity.
    pub fn open_with_cache_capacity(
        provider: Arc<dyn KmsProvider>,
        key_id: impl Into<String>,
        envelope_path: impl AsRef<Path>,
        cache_ttl: Duration,
        max_cache_entries: usize,
    ) -> Result<Self> {
        let envelope_path = envelope_path.as_ref().to_path_buf();
        if let Some(parent) = envelope_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let (active_kid, envelopes, stored_kdf) = if envelope_path.exists() {
            let text = fs::read_to_string(&envelope_path)?;
            let parsed = json::parse(&text)?;
            let active = parsed
                .get("active_kid")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as u32;
            let stored_kdf = match parsed.get("kdf") {
                Some(kdf_val) if !matches!(kdf_val, JsonValue::Null) => {
                    Some(PasswordKdfParams::from_json(kdf_val)?)
                }
                _ => None,
            };
            let default_legacy_kdf = stored_kdf.is_none();
            let mut map = BTreeMap::new();
            if let Some(arr) = parsed.get("envelopes").and_then(|v| v.as_array()) {
                for item in arr {
                    let env = WrappedDekEnvelope::from_json(item, default_legacy_kdf)?;
                    map.insert(env.kid, env);
                }
            }
            (active, map, stored_kdf)
        } else {
            (0, BTreeMap::new(), None)
        };
        let has_legacy_envelopes = envelopes.values().any(|e| e.legacy_kdf);
        provider.bind_envelope_kdf(stored_kdf.as_ref(), has_legacy_envelopes)?;

        let mgr = Self {
            provider,
            key_id: key_id.into(),
            envelope_path,
            dek_cache: KmsDekCache::with_ttl_duration(max_cache_entries, cache_ttl),
            cache_epoch: AtomicU64::new(1),
            locked: AtomicBool::new(false),
            state: RwLock::new(EnvelopeManagerState {
                active_kid,
                envelopes,
                keyring: None,
                external_keyring: false,
            }),
        };
        if active_kid == 0 {
            mgr.rotate_active_key()?;
        }
        Ok(mgr)
    }

    pub fn provider_name(&self) -> &str {
        self.provider.provider_name()
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn dek_cache(&self) -> &KmsDekCache {
        &self.dek_cache
    }

    pub fn dek_cache_stats(&self) -> KmsDekCacheStats {
        self.dek_cache.stats()
    }

    pub fn active_kid(&self) -> Result<u32> {
        Ok(self
            .state
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?
            .active_kid)
    }

    /// Attach a `KeyRing` synchronized with this manager's envelope manifest
    /// (for example a KMS-bootstrapped ring re-attached via `set_kms_provider`).
    pub fn attach_keyring(&self, kr: KeyRing) -> Result<()> {
        let mut g = self
            .state
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        g.keyring = Some(kr);
        g.external_keyring = false;
        Ok(())
    }

    /// Attach an externally supplied (for example static) `KeyRing`.
    /// Envelope rotation refuses to mutate `envelopes.json` or an externally supplied `KeyRing`.
    pub fn attach_external_keyring(&self, kr: KeyRing) -> Result<()> {
        let mut g = self
            .state
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        g.keyring = Some(kr);
        g.external_keyring = true;
        Ok(())
    }

    /// Returns `true` when the attached `KeyRing` was supplied externally rather than
    /// bootstrapped from this manager's wrapped envelope manifest.
    pub fn has_external_keyring(&self) -> Result<bool> {
        Ok(self
            .state
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?
            .external_keyring)
    }

    /// Unwrap all persisted DEK envelopes via the configured KMS provider and construct a live `KeyRing`,
    /// activating the persisted `active_kid` last so `KeyRing::active_kid() == active_kid` always holds!
    pub fn bootstrap_keyring(&self) -> Result<KeyRing> {
        let (kids, active_kid) = {
            let g = self
                .state
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let ks: Vec<u32> = g.envelopes.keys().copied().collect();
            (ks, g.active_kid)
        };
        if kids.is_empty() {
            return Err(DbError::Corruption(
                "KMS envelope manager has no wrapped DEK versions".into(),
            ));
        }
        if active_kid == 0 || !kids.contains(&active_kid) {
            return Err(DbError::Corruption(format!(
                "KMS persisted active_kid={active_kid} missing from envelopes map"
            )));
        }
        let other_kids: Vec<u32> = kids.into_iter().filter(|&k| k != active_kid).collect();
        let kr = if other_kids.is_empty() {
            let mut active_dek = self.get_dek(active_kid)?;
            let kr = KeyRing::new(active_kid, active_dek);
            zeroize_bytes(&mut active_dek);
            kr
        } else {
            let mut first_dek = self.get_dek(other_kids[0])?;
            let kr = KeyRing::new(other_kids[0], first_dek);
            zeroize_bytes(&mut first_dek);
            for &kid in &other_kids[1..] {
                let mut dek = self.get_dek(kid)?;
                let r = kr.rotate(kid, dek);
                zeroize_bytes(&mut dek);
                r?;
            }
            let mut active_dek = self.get_dek(active_kid)?;
            let r = kr.rotate(active_kid, active_dek);
            zeroize_bytes(&mut active_dek);
            r?;
            kr
        };
        self.attach_keyring(kr.clone())?;
        Ok(kr)
    }

    /// Returns `true` if `lock_and_zeroize()` has locked this manager fail-closed.
    pub fn is_locked(&self) -> bool {
        self.locked.load(AtomicOrdering::SeqCst)
    }

    /// Immediately volatile-zeroize all cached plaintext DEKs in RAM (forces next `get_dek` to call
    /// `provider.decrypt_data_key`).
    pub fn invalidate_cache(&self) -> Result<()> {
        let _g = self
            .state
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        self.cache_epoch.fetch_add(1, AtomicOrdering::SeqCst);
        self.dek_cache.clear_and_zeroize();
        Ok(())
    }

    /// Immediately evict and volatile-zeroize all cached DEKs bound to `key_id`.
    pub fn invalidate_key(&self, key_id: &str) -> usize {
        let _g = self.state.write().ok();
        self.cache_epoch.fetch_add(1, AtomicOrdering::SeqCst);
        self.dek_cache.invalidate_key(key_id)
    }

    /// Immediately volatile-zeroize every cached DEK in RAM.
    pub fn clear_and_zeroize(&self) {
        let _g = self.state.write().ok();
        self.cache_epoch.fetch_add(1, AtomicOrdering::SeqCst);
        self.dek_cache.clear_and_zeroize();
    }

    /// Vault-lock / shredding hook: acquires `state.write()` first, marks the manager locked,
    /// advances `cache_epoch` (preventing any in-flight `get_dek` from re-inserting stale DEKs),
    /// locks/zeroizes any attached live `KeyRing`, and volatile-zeroizes EVERY cached DEK in RAM!
    pub fn lock_and_zeroize(&self) -> Result<()> {
        let g = self
            .state
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        self.locked.store(true, AtomicOrdering::SeqCst);
        self.cache_epoch.fetch_add(1, AtomicOrdering::SeqCst);
        let kr_res = if let Some(ref kr) = g.keyring {
            kr.lock_and_zeroize()
        } else {
            Ok(())
        };
        self.dek_cache.clear_and_zeroize();
        kr_res
    }

    /// Retrieve the plaintext 32-byte DEK for `kid`, serving from [`KmsDekCache`] or unwrapping via `KmsProvider`.
    ///
    /// Fails closed if [`Self::lock_and_zeroize`] was called, and enforces epoch monotonicity so
    /// an in-flight KMS RPC racing with `invalidate_cache`, `rotate_active_key`, or `lock_and_zeroize`
    /// can NEVER re-populate stale DEKs into the cache!
    pub fn get_dek(&self, kid: u32) -> Result<[u8; 32]> {
        if self.locked.load(AtomicOrdering::SeqCst) {
            return Err(DbError::PermissionDenied(
                "KMS envelope manager is locked and zeroized".into(),
            ));
        }
        let (envelope, start_epoch) = {
            let g = self
                .state
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if self.locked.load(AtomicOrdering::SeqCst) {
                return Err(DbError::PermissionDenied(
                    "KMS envelope manager is locked and zeroized".into(),
                ));
            }
            let env = g.envelopes.get(&kid).cloned().ok_or_else(|| {
                DbError::NotFound(format!("KMS wrapped DEK version kid={kid} not found"))
            })?;
            let epoch = self.cache_epoch.load(AtomicOrdering::SeqCst);
            (env, epoch)
        };
        let wrapped = base64_decode(&envelope.wrapped_b64)?;
        let scope = self.provider.cache_scope();
        if let Some(mut cached) = self.dek_cache.get(&scope, &envelope.key_id, &wrapped) {
            if self.locked.load(AtomicOrdering::SeqCst) {
                zeroize_bytes(&mut cached);
                return Err(DbError::PermissionDenied(
                    "KMS envelope manager was locked concurrently".into(),
                ));
            }
            return Ok(cached);
        }
        let mut pt = self.provider.decrypt_data_key(&envelope.key_id, &wrapped)?;
        if pt.len() != 32 {
            let len = pt.len();
            zeroize_bytes(&mut pt);
            return Err(DbError::Corruption(format!(
                "KMS provider returned {len}-byte DEK (expected 32)"
            )));
        }
        let mut dek = [0u8; 32];
        dek.copy_from_slice(&pt);
        zeroize_bytes(&mut pt);
        {
            let _g = self.state.read().map_err(|e| {
                zeroize_bytes(&mut dek);
                DbError::LockPoisoned(e.to_string())
            })?;
            if self.locked.load(AtomicOrdering::SeqCst) {
                zeroize_bytes(&mut dek);
                return Err(DbError::PermissionDenied(
                    "KMS envelope manager was locked concurrently during DEK unwrap".into(),
                ));
            }
            if self.cache_epoch.load(AtomicOrdering::SeqCst) == start_epoch {
                self.dek_cache.insert(&scope, &envelope.key_id, &wrapped, dek);
            }
        }
        Ok(dek)
    }

    /// Return `(active_kid, plaintext_dek)` for the active envelope version.
    pub fn active_dek(&self) -> Result<(u32, [u8; 32])> {
        let kid = self.active_kid()?;
        let dek = self.get_dek(kid)?;
        Ok((kid, dek))
    }

    /// Rotate to a fresh KMS-generated DEK (`active_kid + 1`), persist wrapped envelope atomically,
    /// immediately volatile-zeroize ALL cached DEKs, retain all prior wrapped versions for
    /// zero-downtime decryption, and rotate any attached `KeyRing`!
    pub fn rotate_active_key(&self) -> Result<KmsRotationReport> {
        if self.locked.load(AtomicOrdering::SeqCst) {
            return Err(DbError::PermissionDenied(
                "KMS envelope manager is locked and zeroized".into(),
            ));
        }
        if self.has_external_keyring()? {
            return Err(DbError::InvalidArgument(
                "KMS key rotation is not supported when a static or externally supplied key ring is attached; use two-stage static ring rotation instead".into(),
            ));
        }
        let (mut pt, wrapped) = self.provider.generate_data_key(&self.key_id)?;
        if pt.len() != 32 {
            let len = pt.len();
            zeroize_bytes(&mut pt);
            return Err(DbError::Corruption(format!(
                "KMS provider generated {len}-byte DEK (expected 32)"
            )));
        }
        let mut dek = [0u8; 32];
        dek.copy_from_slice(&pt);
        zeroize_bytes(&mut pt);
        let now_ns = now_unix_nanos();

        let mut g = self
            .state
            .write()
            .map_err(|e| {
                zeroize_bytes(&mut dek);
                DbError::LockPoisoned(e.to_string())
            })?;
        if self.locked.load(AtomicOrdering::SeqCst) {
            zeroize_bytes(&mut dek);
            return Err(DbError::PermissionDenied(
                "KMS envelope manager was locked concurrently during rotation".into(),
            ));
        }
        if g.external_keyring {
            zeroize_bytes(&mut dek);
            return Err(DbError::InvalidArgument(
                "KMS key rotation is not supported when a static or externally supplied key ring is attached; use two-stage static ring rotation instead".into(),
            ));
        }
        let old_kid = g.active_kid;
        let new_kid = g
            .envelopes
            .keys()
            .next_back()
            .copied()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or_else(|| {
                zeroize_bytes(&mut dek);
                DbError::InvalidArgument("KMS kid overflow".into())
            })?;
        let env = WrappedDekEnvelope {
            kid: new_kid,
            key_id: self.key_id.clone(),
            provider: self.provider.provider_name().to_string(),
            wrapped_b64: base64_encode(&wrapped),
            created_ns: now_ns,
            legacy_kdf: false,
        };
        let mut candidate_envelopes = g.envelopes.clone();
        candidate_envelopes.insert(new_kid, env);
        let kdf_meta = self.provider.kdf_metadata();
        // Persist candidate envelopes BEFORE mutating RAM state so disk failure leaves RAM untouched!
        if let Err(e) = persist_envelopes_atomic(
            &self.envelope_path,
            new_kid,
            &candidate_envelopes,
            kdf_meta.as_ref(),
        ) {
            zeroize_bytes(&mut dek);
            return Err(e);
        }
        if let Some(ref kr) = g.keyring
            && let Err(e) = kr.rotate(new_kid, dek)
        {
            // Roll back persisted envelope file if live KeyRing rotation failed (e.g. colliding kid)
            let _ = persist_envelopes_atomic(
                &self.envelope_path,
                old_kid,
                &g.envelopes,
                kdf_meta.as_ref(),
            );
            zeroize_bytes(&mut dek);
            return Err(e);
        }
        g.envelopes = candidate_envelopes;
        g.active_kid = new_kid;
        // Advance cache epoch and clear ALL cached DEKs before inserting the fresh active DEK!
        self.cache_epoch.fetch_add(1, AtomicOrdering::SeqCst);
        self.dek_cache.clear_and_zeroize();
        self.dek_cache
            .insert(&self.provider.cache_scope(), &self.key_id, &wrapped, dek);
        zeroize_bytes(&mut dek);
        Ok(KmsRotationReport {
            provider: self.provider.provider_name().to_string(),
            key_id: self.key_id.clone(),
            old_kid,
            new_kid,
            total_versions: g.envelopes.len(),
            rotated_ns: now_ns,
        })
    }

    pub fn list_versions(&self) -> Result<Vec<u32>> {
        let g = self
            .state
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(g.envelopes.keys().copied().collect())
    }
}

fn persist_envelopes_atomic(
    path: &Path,
    active_kid: u32,
    envelopes: &BTreeMap<u32, WrappedDekEnvelope>,
    kdf: Option<&PasswordKdfParams>,
) -> Result<()> {
    let mut root = BTreeMap::new();
    root.insert("active_kid".into(), JsonValue::Int(active_kid as i64));
    if let Some(params) = kdf {
        root.insert("kdf".into(), params.to_json());
    }
    root.insert(
        "envelopes".into(),
        JsonValue::Array(envelopes.values().map(|e| e.to_json()).collect()),
    );
    let data = JsonValue::Object(root).to_canonical_string();
    atomic_write_file(path, data.as_bytes())
}

// ============================================================================
// C. SIEM audit logger with a local authenticated checkpoint (JSONL and CEF)
// ============================================================================

mod audit_recovery;
mod audit_upgrade;

/// One SIEM audit event. Current ledgers authenticate each entry with HMAC-SHA256.
#[derive(Debug, Clone)]
pub struct AuditEvent {
    pub seq: u64,
    pub ts_ns: u64,
    pub actor: String,
    pub role: String,
    pub tenant: String,
    pub action: String,
    pub resource: String,
    pub outcome: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

impl AuditEvent {
    /// Compute the legacy unkeyed v1 BLAKE3 hash.
    ///
    /// Current ledgers use a keyed HMAC-SHA256 `entry_hash`; use [`AuditLogger::verify_chain`]
    /// to check them.
    pub fn compute_expected_hash(&self) -> String {
        compute_audit_entry_hash(
            self.seq,
            self.ts_ns,
            &self.prev_hash,
            &self.actor,
            &self.role,
            &self.tenant,
            &self.action,
            &self.resource,
            &self.outcome,
        )
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("seq".into(), JsonValue::Int(self.seq as i64));
        m.insert("ts_ns".into(), JsonValue::Int(self.ts_ns as i64));
        m.insert("actor".into(), JsonValue::String(self.actor.clone()));
        m.insert("role".into(), JsonValue::String(self.role.clone()));
        m.insert("tenant".into(), JsonValue::String(self.tenant.clone()));
        m.insert("action".into(), JsonValue::String(self.action.clone()));
        m.insert("resource".into(), JsonValue::String(self.resource.clone()));
        m.insert("outcome".into(), JsonValue::String(self.outcome.clone()));
        m.insert("prev_hash".into(), JsonValue::String(self.prev_hash.clone()));
        m.insert("entry_hash".into(), JsonValue::String(self.entry_hash.clone()));
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        Ok(Self {
            seq: v
                .get("seq")
                .and_then(|x| x.as_u64())
                .ok_or_else(|| DbError::Corruption("audit event missing 'seq'".into()))?,
            ts_ns: v
                .get("ts_ns")
                .and_then(|x| x.as_u64())
                .ok_or_else(|| DbError::Corruption("audit event missing 'ts_ns'".into()))?,
            actor: v
                .get("actor")
                .and_then(|x| x.as_str())
                .ok_or_else(|| DbError::Corruption("audit event missing 'actor'".into()))?
                .to_string(),
            role: v
                .get("role")
                .and_then(|x| x.as_str())
                .ok_or_else(|| DbError::Corruption("audit event missing 'role'".into()))?
                .to_string(),
            tenant: v
                .get("tenant")
                .and_then(|x| x.as_str())
                .ok_or_else(|| DbError::Corruption("audit event missing 'tenant'".into()))?
                .to_string(),
            action: v
                .get("action")
                .and_then(|x| x.as_str())
                .ok_or_else(|| DbError::Corruption("audit event missing 'action'".into()))?
                .to_string(),
            resource: v
                .get("resource")
                .and_then(|x| x.as_str())
                .ok_or_else(|| DbError::Corruption("audit event missing 'resource'".into()))?
                .to_string(),
            outcome: v
                .get("outcome")
                .and_then(|x| x.as_str())
                .ok_or_else(|| DbError::Corruption("audit event missing 'outcome'".into()))?
                .to_string(),
            prev_hash: v
                .get("prev_hash")
                .and_then(|x| x.as_str())
                .ok_or_else(|| DbError::Corruption("audit event missing 'prev_hash'".into()))?
                .to_string(),
            entry_hash: v
                .get("entry_hash")
                .and_then(|x| x.as_str())
                .ok_or_else(|| DbError::Corruption("audit event missing 'entry_hash'".into()))?
                .to_string(),
        })
    }

    /// Format this audit record in ArcSight / Splunk / Datadog Common Event Format (CEF v0).
    pub fn to_cef(&self) -> String {
        let severity = if self.outcome.eq_ignore_ascii_case("deny")
            || self.action.contains("denied")
        {
            7
        } else if self.action.starts_with("kms.")
            || self.action.starts_with("rbac.")
            || self.action.starts_with("gdpr.")
            || self.action.starts_with("oidc.")
        {
            5
        } else {
            3
        };
        let rt_ms = self.ts_ns / 1_000_000;
        format!(
            "CEF:0|TrajectDB|TrajectDB|{}|{}|{}|{}|seq={} rt={} suser={} srole={} tenant={} dproc={} outcome={} cs1Label=entry_hash cs1={} cs2Label=prev_hash cs2={}",
            env!("CARGO_PKG_VERSION"),
            escape_cef_header(&self.action),
            escape_cef_header(&self.action),
            severity,
            self.seq,
            rt_ms,
            escape_cef_ext(&self.actor),
            escape_cef_ext(&self.role),
            escape_cef_ext(&self.tenant),
            escape_cef_ext(&self.resource),
            escape_cef_ext(&self.outcome),
            self.entry_hash,
            self.prev_hash,
        )
    }
}

fn escape_cef_header(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace(['\r', '\n'], " ")
}

fn escape_cef_ext(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('=', "\\=")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

#[allow(clippy::too_many_arguments)]
fn compute_audit_entry_hash_keyed(
    mac_key: &[u8; 32],
    seq: u64,
    ts_ns: u64,
    prev_hash: &str,
    actor: &str,
    role: &str,
    tenant: &str,
    action: &str,
    resource: &str,
    outcome: &str,
) -> String {
    let mut payload = Vec::with_capacity(256);
    payload.extend_from_slice(b"trajectdb-siem-audit-v2:");
    payload.extend_from_slice(&seq.to_le_bytes());
    payload.extend_from_slice(&ts_ns.to_le_bytes());
    for field in [prev_hash, actor, role, tenant, action, resource, outcome] {
        payload.extend_from_slice(&(field.len() as u64).to_le_bytes());
        payload.extend_from_slice(field.as_bytes());
    }
    hex_encode(&crate::crypto::blake3::hmac_sha256(mac_key, &payload))
}

fn compute_audit_checkpoint_mac(mac_key: &[u8; 32], total_entries: u64, head_hash: &str) -> String {
    let mut payload = Vec::with_capacity(128);
    payload.extend_from_slice(b"trajectdb-siem-audit-ckpt-v2:");
    payload.extend_from_slice(&total_entries.to_le_bytes());
    payload.extend_from_slice(&(head_hash.len() as u64).to_le_bytes());
    payload.extend_from_slice(head_hash.as_bytes());
    hex_encode(&crate::crypto::blake3::hmac_sha256(mac_key, &payload))
}

/// Resolve `(mac_key_path, anchor_checkpoint_path)` outside the `audit/` directory when
/// `audit_path` resides inside an `audit/` subdirectory (e.g. `<data_dir>/audit/siem_audit.jsonl`
/// -> `<data_dir>/.siem_audit_mac.key` and `<data_dir>/.siem_audit_anchor.json`).
pub(crate) fn audit_anchor_paths(audit_path: &Path) -> (PathBuf, PathBuf) {
    let anchor_dir = match audit_path.parent() {
        Some(parent) => {
            if parent.file_name().and_then(|n| n.to_str()) == Some("audit") {
                parent.parent().unwrap_or(parent).to_path_buf()
            } else {
                parent.to_path_buf()
            }
        }
        None => PathBuf::from("."),
    };
    let stem = audit_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("siem_audit");
    (
        anchor_dir.join(format!(".{stem}_mac.key")),
        anchor_dir.join(format!(".{stem}_anchor.json")),
    )
}

fn load_or_create_audit_mac_key(key_path: &Path, anchor_exists: bool) -> Result<[u8; 32]> {
    if key_path.try_exists()? {
        let mut bytes = crate::streaming::read_bounded_file(key_path, 32)?;
        let key = bytes
            .as_slice()
            .try_into()
            .map_err(|_| DbError::Corruption("invalid audit MAC key file length".into()));
        zeroize_bytes(&mut bytes);
        return key;
    }
    if anchor_exists {
        return Err(DbError::Storage(
            "audit MAC key unavailable for existing checkpoint; restore the original key source"
                .into(),
        ));
    }
    let key = crate::crypto::aead::generate_random_key()?;
    crate::streaming::write_atomic_0600(key_path, &key)?;
    audit_recovery::sync_parent(key_path)?;
    Ok(key)
}

/// Stable, domain-separated identifier for diagnosing configuration
/// changes. The existing MAC remains mandatory even if this field matches.
fn audit_key_id(key: &[u8; 32]) -> String {
    hex_encode(&hmac_sha256(key, b"trajectdb-siem-audit-key-id-v1")[..8])
}

fn read_verified_audit_checkpoint(
    anchor_path: &Path,
    mac_key: &[u8; 32],
) -> std::result::Result<(u64, String), String> {
    let file = File::open(anchor_path).map_err(|e| format!("open anchor failed: {e}"))?;
    verify_checkpoint_file(file, mac_key)
}

fn verify_checkpoint_file(
    mut file: File,
    mac_key: &[u8; 32],
) -> std::result::Result<(u64, String), String> {
    let mut raw = String::new();
    file.read_to_string(&mut raw)
        .map_err(|e| format!("read anchor failed: {e}"))?;
    let val = json::parse(raw.trim()).map_err(|e| format!("parse anchor JSON failed: {e}"))?;
    let obj = val
        .as_object()
        .ok_or_else(|| "anchor is not a JSON object".to_string())?;
    let ver = obj
        .get("version")
        .and_then(|v| v.as_i64())
        .ok_or_else(|| "anchor missing version".to_string())?;
    if ver != 2 {
        return Err(format!("unsupported anchor version {ver}"));
    }
    if let Some(id) = obj.get("key_id")
        && id.as_str().is_none_or(|id| !ct_str_eq(id, &audit_key_id(mac_key)))
    {
        return Err("audit MAC key differs from checkpoint".into());
    }
    let total_entries = obj
        .get("total_entries")
        .and_then(|v| v.as_i64())
        .and_then(|n| u64::try_from(n).ok())
        .ok_or_else(|| "anchor missing total_entries".to_string())?;
    let head_hash = obj
        .get("head_hash")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "anchor missing head_hash".to_string())?
        .to_string();
    let mac = obj
        .get("mac")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "anchor missing mac".to_string())?;
    let expected_mac = compute_audit_checkpoint_mac(mac_key, total_entries, &head_hash);
    if !ct_str_eq(mac, &expected_mac) {
        return Err("anchor MAC mismatch".to_string());
    }
    Ok((total_entries, head_hash))
}

#[cfg(test)]
static TEST_FAIL_POST_RENAME_DIR_SYNC: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

fn write_audit_checkpoint(
    anchor_path: &Path,
    mac_key: &[u8; 32],
    total_entries: u64,
    head_hash: &str,
    do_fsync: bool,
) -> Result<()> {
    if let Some(parent) = anchor_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mac = compute_audit_checkpoint_mac(mac_key, total_entries, head_hash);
    let mut m = BTreeMap::new();
    m.insert("version".into(), JsonValue::Int(2));
    m.insert("key_id".into(), JsonValue::String(audit_key_id(mac_key)));
    m.insert("total_entries".into(), JsonValue::Int(total_entries as i64));
    m.insert("head_hash".into(), JsonValue::String(head_hash.to_string()));
    m.insert("mac".into(), JsonValue::String(mac));
    let mut payload = JsonValue::Object(m).to_canonical_string();
    payload.push('\n');
    let tmp = anchor_path.with_extension("json.tmp");
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        }
        f.write_all(payload.as_bytes())?;
        f.flush()?;
        if do_fsync {
            f.sync_data()?;
        }
    }
    fs::rename(&tmp, anchor_path)?;
    // Once `fs::rename` succeeds, the new anchor is already live on disk and attests
    // `(total_entries, head_hash)`. A subsequent parent-directory fsync failure (e.g. EMFILE)
    // must NOT roll back or truncate the already-attested ledger record.
    if do_fsync && let Some(parent) = anchor_path.parent() {
        #[cfg(test)]
        let dir_sync_res: std::io::Result<()> =
            if TEST_FAIL_POST_RENAME_DIR_SYNC.swap(false, std::sync::atomic::Ordering::AcqRel) {
                Err(std::io::Error::other("injected post-rename dir sync failure"))
            } else {
                crate::storage::kernel_io::sync_dir(parent)
            };
        #[cfg(not(test))]
        let dir_sync_res: std::io::Result<()> = crate::storage::kernel_io::sync_dir(parent);
        if let Err(e) = dir_sync_res {
            eprintln!(
                "[trajectdb] warning: audit checkpoint directory sync failed after rename (record committed): {e}"
            );
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn compute_audit_entry_hash(
    seq: u64,
    ts_ns: u64,
    prev_hash: &str,
    actor: &str,
    role: &str,
    tenant: &str,
    action: &str,
    resource: &str,
    outcome: &str,
) -> String {
    let mut h = Blake3Hasher::new();
    h.update(b"trajectdb-siem-audit-v1:");
    h.update(&seq.to_le_bytes());
    h.update(&ts_ns.to_le_bytes());
    for field in [prev_hash, actor, role, tenant, action, resource, outcome] {
        h.update(&(field.len() as u64).to_le_bytes());
        h.update(field.as_bytes());
    }
    hex_encode(&h.finalize())
}

/// Cryptographic integrity verification report returned by `AuditLogger::verify_chain`.
#[derive(Debug, Clone)]
pub struct AuditVerifyReport {
    pub valid: bool,
    pub total_entries: u64,
    pub first_corrupt_seq: Option<u64>,
    pub head_hash: String,
}

impl AuditVerifyReport {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("valid".into(), JsonValue::Bool(self.valid));
        m.insert("total_entries".into(), JsonValue::Int(self.total_entries as i64));
        m.insert(
            "first_corrupt_seq".into(),
            match self.first_corrupt_seq {
                Some(s) => JsonValue::Int(s as i64),
                None => JsonValue::Null,
            },
        );
        m.insert("head_hash".into(), JsonValue::String(self.head_hash.clone()));
        JsonValue::Object(m)
    }
}

fn lock_audit_writer(path: &Path, anchor_path: &Path) -> Result<File> {
    // Serialize across processes before loading any persistent state.
    // Lock the stable sibling of the atomically replaced checkpoint.
    let mut options = OpenOptions::new();
    options.create(true).write(true).truncate(false);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(0);
    }
    let file = options
        .open(anchor_path.with_extension("lock"))
        .map_err(|e| DbError::Storage(format!("audit ledger lock failed: {e}")))?;
    #[cfg(unix)]
    crate::storage::backup::try_flock_exclusive(&file).map_err(|e| {
        DbError::Storage(format!("audit ledger '{}' is locked: {e}", path.display()))
    })?;
    // Elsewhere the exclusive open above (share_mode(0) on Windows) is the lock.
    #[cfg(not(unix))]
    let _ = path;
    Ok(file)
}

const MAX_AUDIT_GROUP_BATCH: usize = 256;

struct AuditWaitSlot {
    promoted: bool,
    result: Option<Result<AuditEvent>>,
}

type AuditWaiter = Arc<(Mutex<AuditWaitSlot>, Condvar)>;

struct AuditGroupCommitReq {
    actor: String,
    role: String,
    tenant: String,
    action: String,
    resource: String,
    outcome: String,
    allow_fsync: bool,
    migration: bool,
    waiter: AuditWaiter,
}

struct AuditGroupCommitState {
    leader_active: bool,
    pending: VecDeque<AuditGroupCommitReq>,
}

struct AuditGroupCommitQueue {
    state: Mutex<AuditGroupCommitState>,
    batches_committed: AtomicU64,
    events_committed: AtomicU64,
}

impl AuditGroupCommitQueue {
    fn new() -> Self {
        Self {
            state: Mutex::new(AuditGroupCommitState {
                leader_active: false,
                pending: VecDeque::new(),
            }),
            batches_committed: AtomicU64::new(0),
            events_committed: AtomicU64::new(0),
        }
    }
}

struct AuditLedgerShared {
    inner: Mutex<AuditLoggerInner>,
    group_commit: AuditGroupCommitQueue,
    checkpoints_synced: Arc<AtomicU64>,
}

struct AuditLoggerInner {
    /// Keep the OS lock through the last handle, including during checkpoints.
    _writer_lock: File,
    append_failures: u64,
    path: PathBuf,
    anchor_path: PathBuf,
    mac_key: [u8; 32],
    fsync: bool,
    next_seq: u64,
    committed_bytes: u64,
    head_hash: String,
    anchored_count: u64,
    anchored_head: String,
    checkpoint_problem: Option<String>,
    transient_problem: bool,
    checkpoints_synced: Arc<AtomicU64>,
}

/// What an authenticated HTTP request does when its `auth.success` record cannot be appended to
/// the audit ledger (`--audit-on-failure`). The choices follow SQL Server's audit `ON_FAILURE`
/// options; SQL Server's own default is `CONTINUE`, while this default refuses the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditFailurePolicy {
    /// Refuse the request before it runs (default): HTTP 503 when the append failed with an
    /// I/O error, which the ledger recovers from once storage does, and HTTP 500 when the
    /// ledger stays refused until an operator recovers it.
    FailOperation,
    /// Log a warning, count the failure and serve the request without its record.
    Continue,
    /// Log the failure and stop the process with exit code 1.
    Shutdown,
}

impl AuditFailurePolicy {
    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "fail-operation" | "fail_operation" => Ok(Self::FailOperation),
            "continue" => Ok(Self::Continue),
            "shutdown" => Ok(Self::Shutdown),
            other => Err(DbError::InvalidArgument(format!(
                "invalid --audit-on-failure value '{other}': expected fail-operation, continue or shutdown"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::FailOperation => "fail-operation",
            Self::Continue => "continue",
            Self::Shutdown => "shutdown",
        }
    }

    fn to_u8(self) -> u8 {
        match self {
            Self::FailOperation => 0,
            Self::Continue => 1,
            Self::Shutdown => 2,
        }
    }

    fn from_u8(value: u8) -> Self {
        match value {
            1 => Self::Continue,
            2 => Self::Shutdown,
            _ => Self::FailOperation,
        }
    }
}

/// SIEM audit logger with a local authenticated checkpoint.
pub struct AuditLogger {
    shared: Arc<AuditLedgerShared>,
    /// [`AuditFailurePolicy`] of this handle, stored as its `to_u8` code.
    failure_policy: std::sync::atomic::AtomicU8,
}

impl AuditLogger {
    fn from_ledger(shared: Arc<AuditLedgerShared>) -> Self {
        Self {
            shared,
            failure_policy: std::sync::atomic::AtomicU8::new(
                AuditFailurePolicy::FailOperation.to_u8(),
            ),
        }
    }

    /// Policy applied when an `auth.success` record cannot be appended. Default: fail-operation.
    pub fn failure_policy(&self) -> AuditFailurePolicy {
        AuditFailurePolicy::from_u8(
            self.failure_policy
                .load(std::sync::atomic::Ordering::Acquire),
        )
    }

    pub fn set_failure_policy(&self, policy: AuditFailurePolicy) {
        self.failure_policy
            .store(policy.to_u8(), std::sync::atomic::Ordering::Release);
    }

    pub fn open(path: impl AsRef<Path>, fsync: bool) -> Result<Self> {
        Self::open_with_key(path, fsync, None)
    }

    /// Open or reuse a process-wide shared `Arc<AuditLogger>` keyed by canonical path.
    /// `AuditLogger::open_with_key` already shares the underlying ledger mutex within a process.
    pub fn open_shared(
        path: impl AsRef<Path>,
        fsync: bool,
        external_mac_key: Option<[u8; 32]>,
    ) -> Result<std::sync::Arc<Self>> {
        Ok(std::sync::Arc::new(Self::open_with_key(
            path,
            fsync,
            external_mac_key,
        )?))
    }

    /// An explicit MAC key stays caller-managed. Otherwise use the local
    /// owner-only companion file. A missing key for an existing checkpoint
    /// requires operator recovery, never automatic replacement.
    pub fn open_with_key(
        path: impl AsRef<Path>,
        fsync: bool,
        external_mac_key: Option<[u8; 32]>,
    ) -> Result<Self> {
        Self::open_inner(path.as_ref(), fsync, external_mac_key, None, false)
    }

    pub(crate) fn open_for_database(
        path: &Path,
        fsync: bool,
        derived: Option<[u8; 32]>,
        ring: Option<&KeyRing>,
    ) -> Result<Self> {
        Self::open_inner(path, fsync, derived, ring, true)
    }

    fn open_inner(
        path: &Path,
        fsync: bool,
        external_mac_key: Option<[u8; 32]>,
        ring: Option<&KeyRing>,
        database: bool,
    ) -> Result<Self> {
        use std::sync::{OnceLock, Weak};
        type Ledger = AuditLedgerShared;
        static LEDGERS: OnceLock<Mutex<HashMap<PathBuf, Weak<Ledger>>>> = OnceLock::new();

        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut registry = LEDGERS
            .get_or_init(Default::default)
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        registry.retain(|_, ledger| ledger.strong_count() != 0);
        let path = if path.try_exists()? {
            fs::canonicalize(path)?
        } else {
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            fs::canonicalize(parent)?.join(
                path.file_name()
                    .ok_or_else(|| DbError::InvalidArgument("audit path must name a file".into()))?,
            )
        };
        let (key_path, anchor_path) = audit_anchor_paths(&path);
        let existing = registry.get(&path).and_then(Weak::upgrade);
        let writer_lock = if existing.is_none() {
            Some(lock_audit_writer(&path, &anchor_path)?)
        } else {
            None
        };
        let anchored = anchor_path.try_exists()?;
        // A pre-existing local source survives storage encryption changes.
        // A derived ledger has no companion key. For that layout the ring
        // may provide the original kid 1, subject to checkpoint verification.
        let mac_key = if database && key_path.try_exists()? {
            load_or_create_audit_mac_key(&key_path, anchored)?
        } else if let Some(external) = external_mac_key {
            external
        } else if anchored
            && database
            && let Some(ring) = ring
        {
            ring.legacy_audit_mac_key()?.ok_or_else(|| {
                DbError::Storage(
                    "audit MAC key unavailable; restore the original companion file or historical key ID 1"
                        .into(),
                )
            })?
        } else {
            load_or_create_audit_mac_key(&key_path, anchored)?
        };

        if let Some(shared) = existing {
            let mut state = shared
                .inner
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if !ct_bytes_eq(&state.mac_key, &mac_key) {
                return Err(DbError::InvalidArgument(
                    "incompatible audit ledger configuration".into(),
                ));
            }
            state.fsync |= fsync;
            drop(state);
            return Ok(Self::from_ledger(shared));
        }

        let recovered = if anchored {
            match read_verified_audit_checkpoint(&anchor_path, &mac_key) {
                Ok((count, head)) => {
                    audit_recovery::recover(&path, &anchor_path, &mac_key, count, &head)
                }
                Err(reason) => {
                    let message = match reason.as_str() {
                        "audit MAC key differs from checkpoint" => {
                            "audit MAC key differs from checkpoint"
                        }
                        "anchor MAC mismatch" => {
                            "audit checkpoint MAC mismatch; check the original key source"
                        }
                        _ => "audit checkpoint unreadable or invalid",
                    };
                    Err(DbError::Corruption(message.into()))
                }
            }
        } else if path.try_exists()? && fs::metadata(&path)?.len() != 0 {
            Err(DbError::Corruption(
                "nonempty audit file has no checkpoint. For verified v1 history see audit-upgrade --help"
                    .into(),
            ))
        } else {
            Ok((0, AUDIT_GENESIS_HASH.to_owned()))
        };
        let (anchored_count, head_hash, checkpoint_problem) = match recovered {
            Ok((count, head)) => (count, head, None),
            Err(DbError::Corruption(reason)) => {
                eprintln!("[trajectdb] audit appends disabled: {reason}");
                (0, AUDIT_GENESIS_HASH.to_owned(), Some(reason))
            }
            Err(err) => return Err(err),
        };

        let committed_bytes = match fs::metadata(&path) {
            Ok(metadata) => metadata.len(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
            Err(e) => return Err(e.into()),
        };
        let checkpoints_synced = Arc::new(AtomicU64::new(0));
        let shared = Arc::new(AuditLedgerShared {
            inner: Mutex::new(AuditLoggerInner {
                committed_bytes,
                _writer_lock: writer_lock.expect("new audit ledger owns a writer lock"),
                path: path.clone(),
                append_failures: 0,
                anchor_path,
                mac_key,
                fsync,
                next_seq: anchored_count + 1,
                anchored_count,
                anchored_head: head_hash.clone(),
                head_hash,
                checkpoint_problem,
                transient_problem: false,
                checkpoints_synced: checkpoints_synced.clone(),
            }),
            group_commit: AuditGroupCommitQueue::new(),
            checkpoints_synced,
        });
        registry.insert(path, Arc::downgrade(&shared));
        Ok(Self::from_ledger(shared))
    }

    pub fn path(&self) -> PathBuf {
        self.shared
            .inner
            .lock()
            .map(|g| g.path.clone())
            .unwrap_or_default()
    }

    /// Number of durable ledger `sync_data()` / checkpoint operations completed since this
    /// ledger handle was opened.
    pub fn sync_count(&self) -> u64 {
        self.shared.checkpoints_synced.load(AtomicOrdering::Acquire)
    }

    /// Group-commit statistics for this audit ledger: `(batches_committed, events_committed)`.
    pub fn group_commit_stats(&self) -> (u64, u64) {
        (
            self.shared
                .group_commit
                .batches_committed
                .load(AtomicOrdering::Relaxed),
            self.shared
                .group_commit
                .events_committed
                .load(AtomicOrdering::Relaxed),
        )
    }

    /// Sanitized startup or interrupted-write diagnostic. Excludes key
    /// bytes, event payloads and checkpoint contents.
    pub fn checkpoint_problem(&self) -> Option<String> {
        self.shared
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .checkpoint_problem
            .clone()
    }

    /// Returns `true` if the audit ledger is currently degraded due to a transient I/O
    /// error that can be recovered automatically once the underlying storage fault clears.
    pub fn is_transient_degraded(&self) -> bool {
        let g = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.checkpoint_problem.is_some() && g.transient_problem
    }

    /// Attempt background recovery from a transient audit I/O failure without requiring
    /// incoming client write traffic. Verifies the committed cryptographic prefix, truncates
    /// any uncommitted partial tail, confirms the ledger and checkpoint anchor are writable
    /// again, and clears the degraded flag so `/readyz` can return 200 automatically.
    /// Permanent corruption/tampering remains latched and is never cleared.
    pub fn try_recover_transient(&self) -> Result<bool> {
        let mut g = self
            .shared
            .inner
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let Some(reason) = g.checkpoint_problem.clone() else {
            return Ok(false);
        };
        if !g.transient_problem {
            return Err(DbError::Storage(format!(
                "audit checkpoint unavailable: {reason}"
            )));
        }
        if let Err(reconcile_err) = audit_recovery::verify_committed_prefix(
            &g.path,
            &g.anchor_path,
            &g.mac_key,
            g.committed_bytes,
            g.next_seq.saturating_sub(1),
            &g.head_hash,
            g.anchored_count,
            &g.anchored_head,
        ) {
            if matches!(reconcile_err, DbError::Corruption(_)) {
                g.checkpoint_problem = Some(reconcile_err.to_string());
                g.transient_problem = false;
            }
            return Err(reconcile_err);
        }
        let file = OpenOptions::new()
            .create(g.next_seq == 1)
            .append(true)
            .open(&g.path)?;
        if file.metadata()?.len() != g.committed_bytes {
            g.checkpoint_problem = Some("audit ledger length changed".into());
            g.transient_problem = false;
            return Err(DbError::Corruption("audit ledger length changed".into()));
        }
        if g.next_seq == 1 {
            file.sync_all()?;
            audit_recovery::sync_parent(&g.path)?;
        }
        if let Err(err) = g.checkpoint(&file) {
            if matches!(err, DbError::Corruption(_)) {
                g.checkpoint_problem = Some(err.to_string());
                g.transient_problem = false;
            }
            return Err(err);
        }
        g.checkpoint_problem = None;
        g.transient_problem = false;
        Ok(true)
    }

    /// Synchronize any buffered audit records and advance the authenticated checkpoint anchor.
    /// Intended for clean server shutdown so no trailing buffered suffix remains unanchored.
    pub fn flush_checkpoint(&self) -> Result<()> {
        let mut g = self
            .shared
            .inner
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if g.checkpoint_problem.is_some() {
            return Ok(());
        }
        if g.anchored_count < g.next_seq.saturating_sub(1) && g.path.exists() {
            let file = OpenOptions::new().write(true).open(&g.path)?;
            g.checkpoint(&file)?;
        }
        Ok(())
    }

    /// Count append errors observed since the current ledger handle was opened.
    pub fn append_failures(&self) -> u64 {
        self.shared
            .inner
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .append_failures
    }

    fn report_append_failure(&self, err: &DbError) {
        let mut state = self
            .shared
            .inner
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        state.append_failures = state.append_failures.saturating_add(1);
        if state.append_failures.is_power_of_two() {
            eprintln!(
                "[trajectdb] audit append failures so far: {} ({err})",
                state.append_failures
            );
        }
    }

    /// Write an event with configured synchronization. An intent always
    /// synchronizes before a client mutation may start.
    pub fn log_event(
        &self,
        actor: impl Into<String>,
        role: impl Into<String>,
        tenant: impl Into<String>,
        action: impl Into<String>,
        resource: impl Into<String>,
        outcome: impl Into<String>,
    ) -> Result<AuditEvent> {
        self.log_event_inner(
            actor.into(),
            role.into(),
            tenant.into(),
            action.into(),
            resource.into(),
            outcome.into(),
            true,
            false,
        )
        .inspect_err(|err| self.report_append_failure(err))
    }

    /// Buffer successful read-only outcomes. A durable empty checkpoint
    /// precedes the first append. Synchronize at least every 256 entries.
    pub fn log_event_buffered(
        &self,
        actor: impl Into<String>,
        role: impl Into<String>,
        tenant: impl Into<String>,
        action: impl Into<String>,
        resource: impl Into<String>,
        outcome: impl Into<String>,
    ) -> Result<AuditEvent> {
        self.log_event_inner(
            actor.into(),
            role.into(),
            tenant.into(),
            action.into(),
            resource.into(),
            outcome.into(),
            false,
            false,
        )
        .inspect_err(|err| self.report_append_failure(err))
    }

    #[allow(clippy::too_many_arguments)]
    fn log_event_inner(
        &self,
        actor: String,
        role: String,
        tenant: String,
        action: String,
        resource: String,
        outcome: String,
        allow_fsync: bool,
        migration: bool,
    ) -> Result<AuditEvent> {
        let waiter: AuditWaiter = Arc::new((
            Mutex::new(AuditWaitSlot {
                promoted: false,
                result: None,
            }),
            Condvar::new(),
        ));
        let req = AuditGroupCommitReq {
            actor,
            role,
            tenant,
            action,
            resource,
            outcome,
            allow_fsync,
            migration,
            waiter: waiter.clone(),
        };

        let mut is_leader = {
            let mut st = self
                .shared
                .group_commit
                .state
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            st.pending.push_back(req);
            if !st.leader_active {
                st.leader_active = true;
                true
            } else {
                false
            }
        };

        if !is_leader {
            let (m, cv) = &*waiter;
            let mut state = m
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            loop {
                if let Some(res) = state.result.take() {
                    return res;
                }
                if state.promoted {
                    state.promoted = false;
                    is_leader = true;
                    break;
                }
                state = cv
                    .wait(state)
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            }
        }

        debug_assert!(is_leader);

        // Panic-safe RAII guards ensure `leader_active` never stays stuck true and neither
        // queued nor already-dequeued followers can ever be stranded if an unexpected panic occurs.
        struct LeaderGuard<'a> {
            queue: &'a AuditGroupCommitQueue,
            disarmed: bool,
        }
        impl Drop for LeaderGuard<'_> {
            fn drop(&mut self) {
                if self.disarmed {
                    return;
                }
                if let Ok(mut st) = self.queue.state.lock() {
                    st.leader_active = false;
                    while let Some(r) = st.pending.pop_front() {
                        let (m, cv) = &*r.waiter;
                        if let Ok(mut slot) = m.lock() {
                            slot.result = Some(Err(DbError::Storage(
                                "audit group commit leader aborted".into(),
                            )));
                            cv.notify_one();
                        }
                    }
                }
            }
        }
        struct BatchGuard(Vec<AuditGroupCommitReq>);
        impl Drop for BatchGuard {
            fn drop(&mut self) {
                for r in self.0.drain(..) {
                    let (m, cv) = &*r.waiter;
                    if let Ok(mut slot) = m.lock()
                        && slot.result.is_none()
                    {
                        slot.result = Some(Err(DbError::Storage(
                            "audit group commit batch aborted".into(),
                        )));
                        cv.notify_one();
                    }
                }
            }
        }

        let mut leader_guard = LeaderGuard {
            queue: &self.shared.group_commit,
            disarmed: false,
        };
        let mut batch_guard = BatchGuard(Vec::with_capacity(16));
        {
            let mut st = self
                .shared
                .group_commit
                .state
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            while batch_guard.0.len() < MAX_AUDIT_GROUP_BATCH {
                match st.pending.pop_front() {
                    Some(next) => batch_guard.0.push(next),
                    None => break,
                }
            }
            if batch_guard.0.is_empty() {
                st.leader_active = false;
                leader_guard.disarmed = true;
            }
        }

        let mut own_result: Option<Result<AuditEvent>> = None;
        if !batch_guard.0.is_empty() {
            let outcomes = self.commit_audit_batch(&mut batch_guard.0);
            for (r, outcome) in batch_guard.0.drain(..).zip(outcomes) {
                if Arc::ptr_eq(&r.waiter, &waiter) {
                    own_result = Some(outcome);
                } else {
                    let (m, cv) = &*r.waiter;
                    if let Ok(mut slot) = m.lock() {
                        slot.result = Some(outcome);
                        cv.notify_one();
                    }
                }
            }

            // Hand off leadership directly to the next queued waiter (if any) so this
            // caller returns as soon as its own batch is durable without starvation.
            let mut st = self
                .shared
                .group_commit
                .state
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if let Some(next_leader) = st.pending.front() {
                let (m, cv) = &*next_leader.waiter;
                let mut ws = m.lock().unwrap_or_else(|e| e.into_inner());
                ws.promoted = true;
                cv.notify_one();
            } else {
                st.leader_active = false;
            }
            leader_guard.disarmed = true;
        }

        match own_result {
            Some(res) => res,
            None => {
                let (m, cv) = &*waiter;
                let mut state = m
                    .lock()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                loop {
                    if let Some(res) = state.result.take() {
                        return res;
                    }
                    state = cv
                        .wait(state)
                        .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                }
            }
        }
    }

    fn commit_audit_batch(&self, batch: &mut [AuditGroupCommitReq]) -> Vec<Result<AuditEvent>> {
        fn fail_all(len: usize, err: DbError) -> Vec<Result<AuditEvent>> {
            (0..len).map(|_| Err(err.clone_class())).collect()
        }

        fn fail_remaining(
            mut outcomes: Vec<Option<Result<AuditEvent>>>,
            valid_indices: &[usize],
            err: DbError,
        ) -> Vec<Result<AuditEvent>> {
            for &idx in valid_indices {
                outcomes[idx] = Some(Err(err.clone_class()));
            }
            outcomes.into_iter().map(Option::unwrap).collect()
        }

        let mut g = match self.shared.inner.lock() {
            Ok(g) => g,
            Err(e) => return fail_all(batch.len(), DbError::LockPoisoned(e.to_string())),
        };
        let recovering_transient = if let Some(reason) = &g.checkpoint_problem {
            if !g.transient_problem {
                return fail_all(
                    batch.len(),
                    DbError::Storage(format!("audit checkpoint unavailable: {reason}")),
                );
            }
            if let Err(reconcile_err) = audit_recovery::verify_committed_prefix(
                &g.path,
                &g.anchor_path,
                &g.mac_key,
                g.committed_bytes,
                g.next_seq.saturating_sub(1),
                &g.head_hash,
                g.anchored_count,
                &g.anchored_head,
            ) {
                if matches!(reconcile_err, DbError::Corruption(_)) {
                    g.checkpoint_problem = Some(reconcile_err.to_string());
                    g.transient_problem = false;
                }
                return fail_all(batch.len(), reconcile_err);
            }
            true
        } else {
            false
        };

        let mut outcomes: Vec<Option<Result<AuditEvent>>> =
            (0..batch.len()).map(|_| None).collect();
        let mut valid_indices: Vec<usize> = Vec::with_capacity(batch.len());
        let mut planned_seq = g.next_seq;
        for (idx, req) in batch.iter().enumerate() {
            if req.action == audit_upgrade::MARKER && (!req.migration || planned_seq != 1) {
                outcomes[idx] = Some(Err(DbError::InvalidArgument(
                    "audit migration requires a fresh ledger".into(),
                )));
            } else {
                valid_indices.push(idx);
                planned_seq += 1;
            }
        }
        if valid_indices.is_empty() {
            return outcomes.into_iter().map(Option::unwrap).collect();
        }

        let first_seq = g.next_seq;
        let mut file = match OpenOptions::new()
            .create(first_seq == 1)
            .append(true)
            .open(&g.path)
        {
            Ok(f) => f,
            Err(e) => {
                g.checkpoint_problem = Some(format!("transient audit I/O failure: {e}"));
                g.transient_problem = true;
                return fail_remaining(outcomes, &valid_indices, DbError::Io(e));
            }
        };
        let file_len = match file.metadata() {
            Ok(m) => m.len(),
            Err(e) => {
                g.checkpoint_problem = Some(format!("transient audit I/O failure: {e}"));
                g.transient_problem = true;
                return fail_remaining(outcomes, &valid_indices, DbError::Io(e));
            }
        };
        if file_len != g.committed_bytes {
            g.checkpoint_problem = Some("audit ledger length changed".into());
            g.transient_problem = false;
            return fail_remaining(
                outcomes,
                &valid_indices,
                DbError::Corruption("audit ledger length changed".into()),
            );
        }
        if first_seq == 1 {
            // Establish a durable empty prefix before even a buffered first
            // record. Reopening a nonempty, unanchored ledger remains unsafe.
            let init_res = (|| -> Result<()> {
                file.sync_all()?;
                audit_recovery::sync_parent(&g.path)?;
                g.checkpoint(&file)?;
                Ok(())
            })();
            if let Err(err) = init_res {
                if matches!(err, DbError::Io(_)) {
                    g.checkpoint_problem = Some(format!("transient audit I/O failure: {err}"));
                    g.transient_problem = true;
                } else {
                    g.checkpoint_problem =
                        Some("interrupted audit write; reopen for reconciliation".into());
                    g.transient_problem = false;
                }
                return fail_remaining(outcomes, &valid_indices, err);
            }
        }

        // Compute the keyed HMAC-SHA256 chain sequentially in memory across the whole batch
        // and serialize every canonical JSONL line into a single contiguous buffer.
        let mut events: Vec<AuditEvent> = Vec::with_capacity(valid_indices.len());
        let mut buf: Vec<u8> = Vec::with_capacity(valid_indices.len() * 256);
        let mut cur_seq = g.next_seq;
        let mut cur_prev_hash = g.head_hash.clone();
        let mut needs_checkpoint = recovering_transient;
        for &idx in &valid_indices {
            let req = &mut batch[idx];
            let ts_ns = now_unix_nanos();
            let actor = std::mem::take(&mut req.actor);
            let role = std::mem::take(&mut req.role);
            let tenant = std::mem::take(&mut req.tenant);
            let action = std::mem::take(&mut req.action);
            let resource = std::mem::take(&mut req.resource);
            let outcome = std::mem::take(&mut req.outcome);
            let entry_hash = compute_audit_entry_hash_keyed(
                &g.mac_key,
                cur_seq,
                ts_ns,
                &cur_prev_hash,
                &actor,
                &role,
                &tenant,
                &action,
                &resource,
                &outcome,
            );
            let ev = AuditEvent {
                seq: cur_seq,
                ts_ns,
                actor,
                role,
                tenant,
                action,
                resource,
                outcome,
                prev_hash: cur_prev_hash,
                entry_hash: entry_hash.clone(),
            };
            let line = ev.to_json().to_canonical_string();
            buf.extend_from_slice(line.as_bytes());
            buf.push(b'\n');
            if req.allow_fsync && (g.fsync || ev.action == "mutation.intent") {
                needs_checkpoint = true;
            }
            cur_prev_hash = entry_hash;
            cur_seq += 1;
            events.push(ev);
        }
        let last_seq = cur_seq - 1;
        if last_seq - g.anchored_count >= 256 {
            needs_checkpoint = true;
        }

        let prev_committed_bytes = g.committed_bytes;
        let prev_next_seq = g.next_seq;
        let prev_head_hash = g.head_hash.clone();
        let new_head_hash = cur_prev_hash;
        let append = (|| -> Result<()> {
            file.write_all(&buf)?;
            file.flush()?;
            g.committed_bytes = file.stream_position()?;
            g.next_seq = cur_seq;
            g.head_hash = new_head_hash;
            // Never publish a checkpoint ahead of its synchronized data.
            // Bound the unsynced suffix for buffered read outcomes.
            if needs_checkpoint {
                g.checkpoint(&file)?;
            }
            Ok(())
        })();
        if let Err(err) = append {
            if matches!(err, DbError::Io(_)) {
                g.committed_bytes = prev_committed_bytes;
                g.next_seq = prev_next_seq;
                g.head_hash = prev_head_hash;
                let _ = file.set_len(prev_committed_bytes);
                let _ = file.sync_data();
                g.checkpoint_problem = Some(format!("transient audit I/O failure: {err}"));
                g.transient_problem = true;
            } else {
                g.checkpoint_problem =
                    Some("interrupted audit write; reopen for reconciliation".into());
                g.transient_problem = false;
            }
            return fail_remaining(outcomes, &valid_indices, err);
        }
        if recovering_transient {
            g.checkpoint_problem = None;
            g.transient_problem = false;
        }
        self.shared
            .group_commit
            .batches_committed
            .fetch_add(1, AtomicOrdering::Relaxed);
        self.shared
            .group_commit
            .events_committed
            .fetch_add(events.len() as u64, AtomicOrdering::Relaxed);
        for (idx, ev) in valid_indices.into_iter().zip(events) {
            outcomes[idx] = Some(Ok(ev));
        }
        outcomes.into_iter().map(Option::unwrap).collect()
    }

    /// Serialize online backup pinning with audit appends so `siem_audit.jsonl` and its
    /// authenticated checkpoint always represent the exact same consistent prefix.
    pub(crate) fn with_snapshot_lock<R>(&self, f: impl FnOnce() -> Result<R>) -> Result<R> {
        let mut g = self
            .shared
            .inner
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if g.checkpoint_problem.is_none()
            && g.next_seq.saturating_sub(1) > g.anchored_count
            && g.path.exists()
            && let Ok(file) = File::open(&g.path)
        {
            let _ = g.checkpoint(&file);
        }
        f()
    }

    /// Check a ledger snapshot against its HMAC chain, in-memory count and head,
    /// and MAC-authenticated checkpoint. A passing local check cannot rule out
    /// rollback of both files or a rewrite by a holder of the MAC key.
    pub fn verify_chain(&self) -> Result<AuditVerifyReport> {
        self.verify_snapshot(None, &mut false)
    }

    /// `tip` is `(entry_hash, expected_seq)`. With `Some(seq)`, `found` is set
    /// only when the entry at that sequence carries the hash; with `None`, any
    /// entry carrying the hash sets it.
    fn verify_snapshot(
        &self,
        tip: Option<(&str, Option<u64>)>,
        found: &mut bool,
    ) -> Result<AuditVerifyReport> {
        let g = self
            .shared
            .inner
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let expected_mem_entries = g.next_seq.saturating_sub(1);
        if g.checkpoint_problem.is_some() {
            return Ok(AuditVerifyReport {
                valid: false,
                total_entries: 0,
                first_corrupt_seq: Some(1),
                head_hash: AUDIT_GENESIS_HASH.to_string(),
            });
        }
        if !g.path.exists() {
            if expected_mem_entries > 0 || g.anchor_path.exists() {
                return Ok(AuditVerifyReport {
                    valid: false,
                    total_entries: 0,
                    first_corrupt_seq: Some(1),
                    head_hash: AUDIT_GENESIS_HASH.to_string(),
                });
            }
            return Ok(AuditVerifyReport {
                valid: true,
                total_entries: 0,
                first_corrupt_seq: None,
                head_hash: AUDIT_GENESIS_HASH.to_string(),
            });
        }
        // Pin the current checkpoint inode before the writer can replace it.
        // A prefix of the append-only ledger now belongs to this checkpoint,
        // even when a later append completes while verification is running.
        let ledger = File::open(&g.path)?;
        let end = ledger.metadata()?.len();
        let checkpoint = File::open(&g.anchor_path);
        let ledger_path = g.path.clone();
        let expected_head = g.head_hash.clone();
        let anchored_count = g.anchored_count;
        let anchored_head = g.anchored_head.clone();
        let mac_key = g.mac_key;
        drop(g);

        let mut expected_seq = 1u64;
        let mut expected_prev = AUDIT_GENESIS_HASH.to_string();
        let mut total_entries = 0u64;
        for line in BufReader::new(ledger.take(end)).lines() {
            let line = line?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(val) = json::parse(trimmed) else {
                return Ok(AuditVerifyReport {
                    valid: false,
                    total_entries,
                    first_corrupt_seq: Some(expected_seq),
                    head_hash: expected_prev,
                });
            };
            let Ok(ev) = AuditEvent::from_json(&val) else {
                return Ok(AuditVerifyReport {
                    valid: false,
                    total_entries,
                    first_corrupt_seq: Some(expected_seq),
                    head_hash: expected_prev,
                });
            };
            if !audit_recovery::follows(&ev, &mac_key, expected_seq, &expected_prev)
                || (ev.seq == anchored_count && !ct_str_eq(&ev.entry_hash, &anchored_head))
            {
                return Ok(AuditVerifyReport {
                    valid: false,
                    total_entries,
                    first_corrupt_seq: Some(expected_seq),
                    head_hash: expected_prev,
                });
            }
            if ev.seq == 1 && ev.action == audit_upgrade::MARKER {
                match audit_upgrade::check_marker(&ledger_path, &ev, tip) {
                    Ok(matched) => *found |= matched,
                    Err(_) => {
                        return Ok(AuditVerifyReport {
                            valid: false,
                            total_entries,
                            first_corrupt_seq: Some(1),
                            head_hash: expected_prev,
                        });
                    }
                }
            }
            if tip.is_some_and(|(h, c)| {
                ct_str_eq(h, &ev.entry_hash) && c.is_none_or(|c| c == ev.seq)
            }) {
                *found = true;
            }
            expected_prev = ev.entry_hash;
            total_entries += 1;
            expected_seq += 1;
        }
        // Check against in-memory head + count (catches live truncation before next append).
        if total_entries != expected_mem_entries || !ct_str_eq(&expected_prev, &expected_head) {
            return Ok(AuditVerifyReport {
                valid: false,
                total_entries,
                first_corrupt_seq: Some(total_entries.saturating_add(1)),
                head_hash: expected_prev,
            });
        }
        // Check against persisted MAC-authenticated checkpoint (catches offline truncation/rewrite).
        if total_entries > 0 || !matches!(&checkpoint, Err(e) if e.kind() == std::io::ErrorKind::NotFound) {
            match checkpoint
                .map_err(|e| e.to_string())
                .and_then(|file| verify_checkpoint_file(file, &mac_key))
            {
                Ok((ckpt_total, ckpt_head))
                    if ckpt_total == anchored_count && ct_str_eq(&ckpt_head, &anchored_head) => {}
                _ => {
                    return Ok(AuditVerifyReport {
                        valid: false,
                        total_entries,
                        first_corrupt_seq: Some(total_entries.saturating_add(1)),
                        head_hash: expected_prev,
                    });
                }
            }
        }
        Ok(AuditVerifyReport {
            valid: true,
            total_entries,
            first_corrupt_seq: None,
            head_hash: expected_prev,
        })
    }

    /// Verify that the audit chain is intact AND contains `tip_hash` at any
    /// position (or in a verified pre-upgrade archive). Erasure receipts use
    /// this; it does not check a count. See [`Self::contains_verified_tip_at`].
    pub fn contains_verified_tip(&self, tip_hash: &str) -> Result<bool> {
        let mut found = ct_str_eq(tip_hash, AUDIT_GENESIS_HASH);
        let report = self.verify_snapshot(Some((tip_hash, None)), &mut found)?;
        Ok(report.valid && found)
    }

    /// Verify that the audit chain is intact AND that `tip_hash` is entry
    /// `count` of the verified chain, or of a verified pre-upgrade archive.
    /// `(AUDIT_GENESIS_HASH, 0)` always matches a valid chain, so a bundle
    /// issued at count 0 cannot detect a reset.
    pub fn contains_verified_tip_at(&self, tip_hash: &str, count: u64) -> Result<bool> {
        let mut found = count == 0 && ct_str_eq(tip_hash, AUDIT_GENESIS_HASH);
        let report = self.verify_snapshot(Some((tip_hash, Some(count))), &mut found)?;
        Ok(report.valid && found)
    }

    /// Return the last matching events in ascending sequence order. Only
    /// the snapshot is taken under the append lock. A sparse action filter
    /// can scan the entire ledger, retaining one block, a line and the page.
    pub fn query_logs(
        &self,
        limit: usize,
        action_filter: Option<&str>,
    ) -> Result<Vec<AuditEvent>> {
        let (path, mut end, next_seq) = {
            let g = self
                .shared
                .inner
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let next_seq = g.checkpoint_problem.is_none().then_some(g.next_seq);
            (g.path.clone(), g.committed_bytes, next_seq)
        };
        if end == 0 {
            return Ok(Vec::new());
        }
        let mut ledger = File::open(path)?;
        let filter = action_filter.map(str::trim).filter(|s| !s.is_empty());
        let cap = limit.clamp(1, 10_000);
        let mut events = Vec::with_capacity(cap);
        let mut block = vec![0u8; 64 * 1024];
        // Buffer just the split line in reverse order. Decode UTF-8 only
        // after a full record has been reconstructed across block boundaries.
        let mut suffix = Vec::new();
        while end > 0 {
            let len = end.min(block.len() as u64) as usize;
            end -= len as u64;
            ledger.seek(SeekFrom::Start(end))?;
            ledger.read_exact(&mut block[..len])?;
            let mut right = len;
            loop {
                let left = block[..right].iter().rposition(|&b| b == b'\n');
                let bytes = &block[left.map_or(0, |i| i + 1)..right];
                if left.is_none() && end != 0 {
                    suffix.extend(bytes.iter().rev());
                    break;
                }
                let record = if suffix.is_empty() {
                    bytes
                } else {
                    suffix.extend(bytes.iter().rev());
                    suffix.reverse();
                    suffix.as_slice()
                };
                let line = std::str::from_utf8(record)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?
                    .trim();
                if !line.is_empty()
                    && let Ok(value) = json::parse(line)
                    && let Ok(event) = AuditEvent::from_json(&value)
                    && next_seq.is_none_or(|seq| event.seq < seq)
                    && filter.is_none_or(|prefix| {
                        event
                            .action
                            .get(..prefix.len())
                            .is_some_and(|s| s.eq_ignore_ascii_case(prefix))
                    })
                {
                    events.push(event);
                    if events.len() == cap {
                        events.reverse();
                        return Ok(events);
                    }
                }
                suffix.clear();
                let Some(index) = left else { break };
                right = index;
            }
        }
        events.reverse();
        Ok(events)
    }
}

// ============================================================================
// D. Tenant-Scoped Blob & Media ACL Registry (`MediaAclStore`)
// ============================================================================

/// Durable atomic ACL registry mapping content-addressed `media_hash -> HashSet<tenant_scope>`.
/// Preserves 100% FastCDC/image deduplication savings across tenants while enforcing strict
/// fail-closed cross-tenant isolation (guessing another tenant's 256-bit BLAKE3 hash yields 403!).
pub struct MediaAclStore {
    path: PathBuf,
    acls: RwLock<MediaAclState>,
    generation: AtomicU64,
}

#[derive(Default)]
struct MediaAclState {
    owners: BTreeMap<String, HashSet<String>>,
    journal: PathBuf,
    valid_bytes: u64,
    writer: Option<File>,
    line: String,
}

impl MediaAclState {
    fn apply(&mut self, hash: String, source: String, scopes: &[String]) {
        let clean = scopes.iter().map(|s| s.trim()).filter(|s| !s.is_empty());
        if !source.is_empty() {
            self.owners.entry(source).or_default().extend(clean.clone().map(str::to_owned));
        }
        self.owners.entry(hash).or_default().extend(clean.map(str::to_owned));
    }

    fn replay(&mut self) -> Result<()> {
        if !self.journal.try_exists()? {
            return Ok(());
        }
        let mut reader = BufReader::new(File::open(&self.journal)?);
        let mut line = Vec::new();
        loop {
            line.clear();
            reader.read_until(b'\n', &mut line)?;
            if line.last() != Some(&b'\n') {
                // A torn final grant was not acknowledged. Trim it on the next append.
                break;
            }
            let invalid = || DbError::Corruption("invalid media grant journal record".into());
            let value = json::parse(std::str::from_utf8(&line).map_err(|_| invalid())?)?;
            let Some([JsonValue::String(hash), JsonValue::String(source), scopes @ ..]) =
                value.as_array() else { return Err(invalid()) };
            let owners = scopes.iter().map(|s| s.as_str().map(str::to_owned).ok_or_else(invalid))
                .collect::<Result<Vec<_>>>()?;
            if owners.is_empty() {
                return Err(invalid());
            }
            self.apply(hash.clone(), source.clone(), &owners);
            self.valid_bytes += line.len() as u64;
        }
        Ok(())
    }

    // Write the delta before publishing it to readers. A failed or torn append
    // is retried at the previous complete record boundary, never after a gap.
    fn grant(&mut self, hash: String, source: String, scopes: &[String]) -> Result<()> {
        let key = if source.is_empty() { &hash } else { &source };
        let existing = self.owners.get(key);
        let mut added = scopes.iter().map(|s| s.trim())
            .filter(|s| !s.is_empty() && !existing.is_some_and(|set| set.contains(*s))).peekable();
        if added.peek().is_none() {
            return Ok(());
        }
        let line = &mut self.line;
        line.clear();
        line.push('[');
        json::write_escaped_str(&hash, line);
        for field in std::iter::once(source.as_str()).chain(added) {
            line.push(',');
            json::write_escaped_str(field, line);
        }
        line.push_str("]\n");
        let mut file = match self.writer.take() {
            Some(file) => file,
            None => {
                let file = OpenOptions::new().create(true).append(true).open(&self.journal)?;
                let len = file.metadata()?.len();
                if len < self.valid_bytes {
                    return Err(DbError::Corruption("truncated media grant journal".into()));
                }
                if len > self.valid_bytes {
                    file.set_len(self.valid_bytes)?;
                }
                file
            }
        };
        file.write_all(line.as_bytes())?;
        file.sync_data()?;
        if self.valid_bytes == 0 && let Some(dir) = self.journal.parent() {
            crate::storage::kernel_io::sync_dir(dir)?;
        }
        self.writer = Some(file);
        self.valid_bytes += line.len() as u64;
        self.apply(hash, source, scopes);
        Ok(())
    }
}

impl MediaAclStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut map: BTreeMap<String, HashSet<String>> = BTreeMap::new();
        let mut journal = path.with_extension("grants.0");
        if path.exists() {
            let text = fs::read_to_string(&path)?;
            if !text.trim().is_empty() {
                let parsed = json::parse(&text)?;
                if let Some(obj) = parsed.as_object() {
                    if let Some(epoch) = obj.get("_grant_epoch") {
                        let id = epoch.as_str().filter(|s| s.len() == 16 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                            .ok_or_else(|| DbError::Corruption("invalid media grant epoch".into()))?;
                        journal = path.with_extension(format!("grants.{id}"));
                    }
                    for (hash, val) in obj {
                        if let Some(arr) = val.as_array() {
                            let set: HashSet<String> = arr
                                .iter()
                                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                                .collect();
                            if !set.is_empty() {
                                map.insert(hash.to_ascii_lowercase(), set);
                            }
                        }
                    }
                }
            }
        }
        let mut state = MediaAclState { owners: map, journal, ..MediaAclState::default() };
        state.replay()?;
        Ok(Self {
            path,
            acls: RwLock::new(state),
            generation: AtomicU64::new(0),
        })
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation.load(AtomicOrdering::Acquire)
    }

    pub(crate) fn with_snapshot<T>(&self, f: impl FnOnce() -> Result<T>) -> Result<T> {
        let _guard = self.acls.read().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        f()
    }

    /// Record ownership of `media_hash` for a single tenant/role scope key and persist atomically.
    pub fn grant_owner(&self, media_hash: &str, scope_key: &str) -> Result<()> {
        self.grant_owners(media_hash, &[scope_key.to_string()])
    }

    /// Record ownership of `media_hash` for one or more tenant/role scope keys and persist atomically.
    pub fn grant_owners(&self, media_hash: &str, scope_keys: &[String]) -> Result<()> {
        if scope_keys.is_empty() {
            return Ok(());
        }
        let hash_norm = media_hash.trim().to_ascii_lowercase();
        let mut g = self
            .acls
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        // A direct upload may deduplicate against an asset, even for the same
        // scope. Keep its grant separate from the aggregate used for reads.
        let direct = (hash_norm.len() == 64 && hash_norm.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| format!("direct:{hash_norm}"));
        let res = g.grant(hash_norm, direct.unwrap_or_default(), scope_keys);
        if res.is_ok() {
            self.generation.fetch_add(1, AtomicOrdering::Release);
        }
        res
    }

    pub(crate) fn asset_key(asset: &crate::multimodal::MediaAsset) -> String {
        let mut h = Blake3Hasher::new();
        h.update(asset.lsm_key().as_bytes());
        h.update(&asset.timestamp_ns.to_le_bytes());
        format!("asset:{}:{}", asset.blob_hash.to_hex(), hex_encode(&h.finalize()))
    }

    /// Persist the scope-to-asset association alongside the aggregate hash ACL.
    /// A dedup hit from another tenant must not transfer ownership on deletion.
    pub(crate) fn grant_asset_owners(
        &self,
        asset: &crate::multimodal::MediaAsset,
        scopes: &[String],
        release_db: impl FnOnce(),
    ) -> Result<()> {
        if scopes.is_empty() {
            return Ok(());
        }
        // Hand off DB -> ACL in purge order. The grant cannot race past a
        // revocation, and serialization and fsync run without the DB lock.
        let mut g = self.acls.write().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        release_db();
        let res = g.grant(asset.blob_hash.to_hex(), Self::asset_key(asset), scopes);
        if res.is_ok() {
            self.generation.fetch_add(1, AtomicOrdering::Release);
        }
        res
    }

    pub(crate) fn revoke_assets(
        &self,
        assets: &[(&crate::multimodal::MediaAsset, u64)],
        kept: &HashSet<crate::model::ids::Hash256>,
        tracks: &[&crate::multimodal::MediaTrack],
    ) -> Result<()> {
        if assets.is_empty() && tracks.is_empty() {
            return Ok(());
        }
        let mut g = self.acls.write().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut next = g.owners.clone();
        for track in tracks {
            next.remove(&format!("media_track:{}", track.track_id).to_ascii_lowercase());
        }
        for &(asset, _) in assets {
            let hash = asset.blob_hash.to_hex();
            let removed = next.remove(&Self::asset_key(asset));
            let direct = next.get(&format!("direct:{hash}")).cloned().unwrap_or_default();
            if let Some(mut revoked) = removed {
                // Keep a grant if another surviving asset or direct upload grants it.
                let prefix = format!("asset:{hash}:");
                for (_, owners) in next.range(prefix.clone()..).take_while(|(k, _)| k.starts_with(&prefix)) {
                    revoked.retain(|s| !owners.contains(s));
                }
                if let Some(owners) = next.get_mut(&hash) {
                    owners.retain(|s| !revoked.contains(s) || direct.contains(s));
                    if owners.is_empty() {
                        next.remove(&hash);
                    }
                }
            } else if !kept.contains(&asset.blob_hash) {
                // Legacy assets did not persist a per-asset grant. During
                // recovery the ACL can also be ahead of the replay cursor.
                let mut surviving = direct;
                let prefix = format!("asset:{hash}:");
                for (_, owners) in next.range(prefix.clone()..).take_while(|(k, _)| k.starts_with(&prefix)) {
                    surviving.extend(owners.iter().cloned());
                }
                if surviving.is_empty() {
                    next.remove(&hash);
                } else {
                    next.insert(hash, surviving);
                }
            }
        }
        if next != g.owners {
            // Atomically point the checkpoint at a fresh journal. A crash before
            // unlinking the previous file must never replay a revoked grant.
            let epoch = SpanId::new_random().to_hex();
            let journal = self.path.with_extension(format!("grants.{epoch}"));
            persist_media_acls_atomic(&self.path, &next, epoch)?;
            let _ = fs::remove_file(&g.journal);
            *g = MediaAclState { owners: next, journal, ..MediaAclState::default() };
        }
        Ok(())
    }

    /// Returns true if `media_hash` has any recorded ACL entry.
    pub fn has_entry(&self, media_hash: &str) -> bool {
        let hash_norm = media_hash.trim().to_ascii_lowercase();
        self.acls
            .read()
            .map(|g| g.owners.contains_key(&hash_norm))
            .unwrap_or(false)
    }

    /// Return all 32-byte BLAKE3 hashes currently protected by an active ACL entry.
    pub(crate) fn all_registered_hashes(&self) -> Result<HashSet<crate::model::ids::Hash256>> {
        let g = self
            .acls
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut out = HashSet::with_capacity(g.owners.len());
        for key in g.owners.keys() {
            let candidate = if let Some(rest) = key.strip_prefix("direct:") {
                rest
            } else if let Some(rest) = key.strip_prefix("asset:") {
                rest.split(':').next().unwrap_or("")
            } else {
                key.as_str()
            };
            if candidate.len() == 64
                && let Ok(h) = crate::model::ids::Hash256::from_hex(candidate)
            {
                out.insert(h);
            }
        }
        Ok(out)
    }

    /// Fail-closed authorization check for a single `tenant_scope`.
    pub fn can_read(&self, media_hash: &str, tenant_scope: &str, is_superuser: bool) -> bool {
        if is_superuser {
            return true;
        }
        let hash_norm = media_hash.trim().to_ascii_lowercase();
        let Ok(g) = self.acls.read() else {
            return false;
        };
        let Some(owners) = g.owners.get(&hash_norm) else {
            return false;
        };
        owners.contains("*") || (!tenant_scope.is_empty() && owners.contains(tenant_scope))
    }

    /// Fail-closed authorization check against a caller's resolved list of tenant scope keys.
    pub fn can_read_any(
        &self,
        media_hash: &str,
        caller_scopes: &[String],
        is_superuser: bool,
    ) -> bool {
        if is_superuser {
            return true;
        }
        let hash_norm = media_hash.trim().to_ascii_lowercase();
        let Ok(g) = self.acls.read() else {
            return false;
        };
        let Some(owners) = g.owners.get(&hash_norm) else {
            return false;
        };
        owners.contains("*")
            || caller_scopes
                .iter()
                .any(|s| !s.is_empty() && owners.contains(s.as_str()))
    }

    /// Inspect recorded owner scope keys for `media_hash`.
    pub fn owners_of(&self, media_hash: &str) -> BTreeSet<String> {
        let hash_norm = media_hash.trim().to_ascii_lowercase();
        self.acls
            .read()
            .ok()
            .and_then(|g| g.owners.get(&hash_norm).map(|s| s.iter().cloned().collect()))
            .unwrap_or_default()
    }
}

fn persist_media_acls_atomic(path: &Path, map: &BTreeMap<String, HashSet<String>>, epoch: String) -> Result<()> {
    let mut root = BTreeMap::new();
    root.insert("_grant_epoch".into(), JsonValue::String(epoch));
    for (hash, owners) in map {
        let mut sorted: Vec<String> = owners.iter().cloned().collect();
        sorted.sort();
        root.insert(
            hash.clone(),
            JsonValue::Array(sorted.into_iter().map(JsonValue::String).collect()),
        );
    }
    let data = JsonValue::Object(root).to_canonical_string();
    atomic_write_file(path, data.as_bytes())
}

fn atomic_write_file(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("tmp.{}", SpanId::new_random().to_hex()));
    {
        let mut f = File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_data()?;
    }
    fs::rename(&tmp, path)?;
    if let Some(parent) = path.parent() {
        let _ = crate::storage::kernel_io::sync_dir(parent);
    }
    Ok(())
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::aead::derive_key_from_secret;

    // Deterministic 2048-bit RSA test keypair & real OpenSSL 4.1.0 PKCS#1 v1.5 SHA-256 signature vector.
    const TEST_RSA_N_B64U: &str = "mMkqDk5vh1w6LWlag4m30vf7ODHfxJjyOPnNI41JnNaDHZWac9A5abam2bE4g1lqhK4dcUTbE7EoZchf5ruv6EghPLL5lc4e5c7i08_DFAZmhW4A1hDtoI0lVVguqQOao6keM7xRApRUBP4uEKgGBPBvvAQzmcQzLkhWpk22N3zj1NJ_3UVKPiw07SZM9sShFKjLMpPI0re4BfSHbW75zoW3Ofr9dcA_reKf7IkN6lUyV5cOouEjqlHiFzOLm6LTtayfzZoBG-bgbTwVy56LtInrfncqREJoQdfIGwbFtUcAbf-suqgotyBiFV41P7Sdyae7SB7tGsUyjUi23208qw";
    const TEST_RSA_E_B64U: &str = "AQAB";
    const TEST_RSA_D_B64U: &str = "By7F3GBRm_J5BbODPtXVn4Rq-gxWMb7i_Ey6GSbGRCpNhbGHzlQGrvKYS3mqZ3pnqI8q8S1Eg1t7w7U01PsT3P6vGVRsqV9EUpd0UHLe_-0BGtq-DVJEaZzZGXcI0odJ2NHViqcaw91HSejNL5lGlyraheNIrbzsjwt1j2Ht5BPXYcEGwAzKrUc3kdZqxOn2mfI4S31XR2I_dK0XdTBeagJG1JKuCpSHib6KB_6ZbDiHpYKqjiPHJ_LyxDObZXmA_Zs7wGiH7vFPULGASfbNMiEjw35Bv3cTXa6RYbhP6grUCilexpKGFj3_5Ma_lpHXJOaeu5bMrjoQQqGDX7wg0Q";
    const TEST_OPENSSL_SIGNING_INPUT: &str = "eyJhbGciOiJSUzI1NiIsImtpZCI6ImtleS0xIiwidHlwIjoiSldUIn0.eyJpc3MiOiJodHRwczovL2lkcC5leGFtcGxlLmNvbSIsImF1ZCI6InRyYWplY3RkYiIsInN1YiI6ImFsaWNlIiwiZXhwIjo0MTAyNDQ0ODAwfQ";
    const TEST_OPENSSL_SIG_B64U: &str = "ACWvqqDdxSzA8KTys9yvxUtl5LIQWiR_8KzMx-rIa0dDijA5w3dBHQb4l60_TFjEayNYwKRqUvnMoX396E5NI5uplGLB1ZpYwK25AK8C_sv3HBViBamcV1fAde08whWILTyE09aFpJbP1tlM2HoaO7s_nMtYMQcc-ivigg6JxDVdubiXfOhCI--knTSo33vS5EeZFh2JnegrvCbkyiEN2bdFn7rQZ0oBlhvUqK67NXA4EfNLV139kxben6JR-xCgqxYCn5QKEGsNvlVA8v-DYY1NdzQB5D11G9zCzAxfGj7QjwuHv7q9FW57OTno8A61LwuFpvOjkBde3A3094lMZw";

    #[test]
    fn test_pure_rust_rsa2048_matches_openssl_and_rejects_forgery() {
        let n = base64url_decode(TEST_RSA_N_B64U).unwrap();
        let e = base64url_decode(TEST_RSA_E_B64U).unwrap();
        let d = base64url_decode(TEST_RSA_D_B64U).unwrap();
        let openssl_sig = base64url_decode(TEST_OPENSSL_SIG_B64U).unwrap();

        // 1. Verify authentic OpenSSL 2048-bit RS256 signature (note leading 0x00 byte!)
        assert!(
            rsa_verify_pkcs1v15_sha256(&n, &e, TEST_OPENSSL_SIGNING_INPUT.as_bytes(), &openssl_sig)
                .unwrap()
        );

        // 2. Pure-Rust signing MUST produce the exact bit-identical signature as OpenSSL!
        let our_sig =
            rsa_sign_pkcs1v15_sha256(&n, &d, TEST_OPENSSL_SIGNING_INPUT.as_bytes()).unwrap();
        assert_eq!(our_sig, openssl_sig);

        // 3. Flip 1 bit in signature -> MUST fail!
        let mut bad_sig = openssl_sig.clone();
        bad_sig[128] ^= 0x01;
        assert!(
            !rsa_verify_pkcs1v15_sha256(&n, &e, TEST_OPENSSL_SIGNING_INPUT.as_bytes(), &bad_sig)
                .unwrap()
        );

        // 4. Flip 1 byte in message -> MUST fail!
        let mut bad_msg = TEST_OPENSSL_SIGNING_INPUT.as_bytes().to_vec();
        bad_msg[10] ^= 0x01;
        assert!(!rsa_verify_pkcs1v15_sha256(&n, &e, &bad_msg, &openssl_sig).unwrap());

        // 5. Wrong signature length -> MUST fail!
        assert!(
            !rsa_verify_pkcs1v15_sha256(
                &n,
                &e,
                TEST_OPENSSL_SIGNING_INPUT.as_bytes(),
                &openssl_sig[1..]
            )
            .unwrap()
        );
    }

    /// A panic while the configuration lock is held does not make a configured verifier report
    /// itself unconfigured, which would let callers that skip OIDC when it is off fail open.
    #[test]
    fn oidc_verifier_reports_configured_after_its_lock_is_poisoned() {
        let verifier = Arc::new(OidcVerifier::new(Some(OidcConfig::new(
            "https://idp.example.com",
            "trajectdb",
        ))));
        let poisoner = Arc::clone(&verifier);
        let joined = std::thread::spawn(move || {
            let _guard = poisoner.config.write().unwrap();
            panic!("poison the OIDC configuration lock");
        })
        .join();
        assert!(joined.is_err());
        assert!(verifier.config.is_poisoned());
        assert!(verifier.is_configured(), "a poisoned lock must not read as unconfigured");
        assert!(!OidcVerifier::new(None).is_configured());
    }

    #[test]
    fn test_oidc_verifier_rs256_hs256_and_all_fail_closed_rejections() {
        let mut cfg = OidcConfig::new("https://idp.example.com", "trajectdb");
        cfg.jwks
            .push(JwkKey::rsa(Some("key-1".into()), TEST_RSA_N_B64U, TEST_RSA_E_B64U));
        cfg.hs256_secret = Some("super-secret-hs256-key-32-bytes!!".into());
        cfg.clock_skew_secs = 60;
        let verifier = OidcVerifier::new(Some(cfg));

        // 1. Authentic OpenSSL-signed RS256 token passes!
        let openssl_jwt = format!("{TEST_OPENSSL_SIGNING_INPUT}.{TEST_OPENSSL_SIG_B64U}");
        let claims = verifier.verify_jwt_at(&openssl_jwt, 1_800_000_000).unwrap();
        assert_eq!(claims.sub, "alice");
        assert_eq!(claims.alg, "RS256");

        // 2. Valid HS256 token with aud array, role & tenant_id passes!
        let mut c = BTreeMap::new();
        c.insert("iss".into(), JsonValue::String("https://idp.example.com".into()));
        c.insert(
            "aud".into(),
            JsonValue::Array(vec![
                JsonValue::String("other-app".into()),
                JsonValue::String("trajectdb".into()),
            ]),
        );
        c.insert("sub".into(), JsonValue::String("bob@acme.io".into()));
        c.insert("role".into(), JsonValue::String("analyst".into()));
        c.insert("tenant_id".into(), JsonValue::String("acme".into()));
        c.insert("exp".into(), JsonValue::Int(1_800_001_000));
        c.insert("nbf".into(), JsonValue::Int(1_799_999_900));
        let hs_jwt = sign_jwt_hs256(None, &c, b"super-secret-hs256-key-32-bytes!!");
        let vc = verifier.verify_jwt_at(&hs_jwt, 1_800_000_000).unwrap();
        assert_eq!(vc.sub, "bob@acme.io");
        assert_eq!(vc.role, "analyst");
        assert_eq!(vc.tenant_id.as_deref(), Some("acme"));
        assert!(!vc.is_admin);
        assert!(!vc.can_write);

        // 3. Hard-reject alg: "none"!
        let none_hdr = base64url_encode(br#"{"alg":"none","typ":"JWT"}"#);
        let payload_part = hs_jwt.split('.').nth(1).unwrap();
        let forged_none = format!("{none_hdr}.{payload_part}.");
        assert!(verifier.verify_jwt_at(&forged_none, 1_800_000_000).is_err());
        let forged_none_sig = format!("{none_hdr}.{payload_part}.AAAA");
        assert!(verifier.verify_jwt_at(&forged_none_sig, 1_800_000_000).is_err());

        // 4. Reject expired token (beyond 60s skew)
        assert!(verifier.verify_jwt_at(&hs_jwt, 1_800_001_061).is_err());

        // 5. Reject future `nbf` (beyond 60s skew)
        assert!(verifier.verify_jwt_at(&hs_jwt, 1_799_999_800).is_err());

        // 6. Reject wrong issuer
        let mut bad_iss = c.clone();
        bad_iss.insert("iss".into(), JsonValue::String("https://evil.example.com".into()));
        let bad_iss_jwt = sign_jwt_hs256(None, &bad_iss, b"super-secret-hs256-key-32-bytes!!");
        assert!(verifier.verify_jwt_at(&bad_iss_jwt, 1_800_000_000).is_err());

        // 7. Reject wrong audience
        let mut bad_aud = c.clone();
        bad_aud.insert("aud".into(), JsonValue::String("wrong-service".into()));
        let bad_aud_jwt = sign_jwt_hs256(None, &bad_aud, b"super-secret-hs256-key-32-bytes!!");
        assert!(verifier.verify_jwt_at(&bad_aud_jwt, 1_800_000_000).is_err());

        // 8. Reject algorithm confusion attack (HS256 signed using RSA public modulus `n`)!
        let n_bytes = base64url_decode(TEST_RSA_N_B64U).unwrap();
        let confused_jwt = sign_jwt_hs256(Some("key-1"), &c, &n_bytes);
        assert!(verifier.verify_jwt_at(&confused_jwt, 1_800_000_000).is_err());
    }

    #[test]
    fn test_local_kms_envelope_rotation_and_persistence() {
        let dir = std::env::temp_dir().join(format!("trajectdb_kms_unit_{}", SpanId::new_random().to_hex()));
        let env_path = dir.join("envelopes.json");
        let kms = Arc::new(LocalKmsProvider::from_secret("master-kek-v1"));
        let mgr = KmsEnvelopeManager::open(kms.clone(), "trajectdb-primary", &env_path, Duration::from_secs(60))
            .unwrap();
        let (kid1, dek1) = mgr.active_dek().unwrap();
        assert_eq!(kid1, 1);

        // Rotate master KEK v1 -> v2, then rotate DEK kid=1 -> kid=2
        kms.rotate_master_key(derive_key_from_secret("master-kek-v2"))
            .unwrap();
        let rep = mgr.rotate_active_key().unwrap();
        assert_eq!(rep.old_kid, 1);
        assert_eq!(rep.new_kid, 2);
        let (kid2, dek2) = mgr.active_dek().unwrap();
        assert_eq!(kid2, 2);
        assert_ne!(dek1, dek2);

        // Clear cache and verify BOTH v1 and v2 DEKs unwrap cleanly from disk through LocalKmsProvider!
        mgr.invalidate_cache().unwrap();
        assert_eq!(mgr.get_dek(1).unwrap(), dek1);
        assert_eq!(mgr.get_dek(2).unwrap(), dek2);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_audit_logger_chain_cef_and_1byte_tamper_detection() {
        let dir = std::env::temp_dir().join(format!("trajectdb_audit_unit_{}", SpanId::new_random().to_hex()));
        let path = dir.join("siem_audit.jsonl");
        let logger = AuditLogger::open(&path, false).unwrap();

        let e1 = logger
            .log_event("alice", "tenant_a", "acme", "auth.success", "/api/v1/query", "allow")
            .unwrap();
        let e2 = logger
            .log_event("bob", "tenant_b", "globex", "blob.denied", "deadbeef", "deny")
            .unwrap();
        let e3 = logger
            .log_event("admin", "admin", "*", "kms.rotate", "kid=2", "success")
            .unwrap();
        assert_eq!(e1.seq, 1);
        assert_eq!(e2.prev_hash, e1.entry_hash);
        assert_eq!(e3.prev_hash, e2.entry_hash);
        assert!(e2.to_cef().starts_with("CEF:0|TrajectDB|TrajectDB|"));
        assert!(e2.to_cef().contains("outcome=deny"));

        let ok_rep = logger.verify_chain().unwrap();
        assert!(ok_rep.valid);
        assert_eq!(ok_rep.total_entries, 3);
        assert_eq!(ok_rep.first_corrupt_seq, None);
        assert_eq!(ok_rep.head_hash, e3.entry_hash);

        // Reopen across restart and append seq=4 cleanly
        drop(logger);
        let logger2 = AuditLogger::open(&path, false).unwrap();
        let e4 = logger2
            .log_event("admin", "admin", "*", "gdpr.delete", "user:u1", "success")
            .unwrap();
        assert_eq!(e4.seq, 4);
        assert_eq!(e4.prev_hash, e3.entry_hash);
        assert!(logger2.verify_chain().unwrap().valid);

        // Flip 1 byte in line 2 on disk -> verify_chain MUST catch first_corrupt_seq == Some(2)!
        let mut lines: Vec<String> = fs::read_to_string(&path)
            .unwrap()
            .lines()
            .map(|s| s.to_string())
            .collect();
        lines[1] = lines[1].replacen("globex", "globey", 1);
        fs::write(&path, format!("{}\n", lines.join("\n"))).unwrap();

        let bad_rep = logger2.verify_chain().unwrap();
        assert!(!bad_rep.valid);
        assert_eq!(bad_rep.first_corrupt_seq, Some(2));

        let _ = fs::remove_dir_all(&dir);
    }

    /// TRA-72: a compliance-bundle tip only matches at its recorded count.
    #[test]
    fn test_audit_contains_verified_tip_at_requires_matching_count() {
        let dir = std::env::temp_dir().join(format!("trajectdb_audit_tip_at_{}", SpanId::new_random().to_hex()));
        let path = dir.join("siem_audit.jsonl");
        let logger = AuditLogger::open(&path, false).unwrap();

        // Empty ledger: only (genesis, 0) matches.
        assert!(logger.contains_verified_tip_at(AUDIT_GENESIS_HASH, 0).unwrap());
        assert!(!logger.contains_verified_tip_at(AUDIT_GENESIS_HASH, 1).unwrap());

        let e1 = logger
            .log_event("alice", "tenant_a", "acme", "auth.success", "/api/v1/query", "allow")
            .unwrap();
        let e2 = logger
            .log_event("bob", "tenant_b", "globex", "blob.denied", "deadbeef", "deny")
            .unwrap();
        let e3 = logger
            .log_event("admin", "admin", "*", "kms.rotate", "kid=2", "success")
            .unwrap();
        assert!(logger.verify_chain().unwrap().valid);

        // The right hash at the right count matches.
        assert!(logger.contains_verified_tip_at(&e1.entry_hash, 1).unwrap());
        assert!(logger.contains_verified_tip_at(&e2.entry_hash, 2).unwrap());
        assert!(logger.contains_verified_tip_at(&e3.entry_hash, 3).unwrap());
        // The right hash at a neighbouring count does not.
        assert!(!logger.contains_verified_tip_at(&e2.entry_hash, 3).unwrap());
        assert!(!logger.contains_verified_tip_at(&e2.entry_hash, 1).unwrap());
        assert!(!logger.contains_verified_tip_at(&e3.entry_hash, 4).unwrap());
        // Genesis matches only at count 0.
        assert!(logger.contains_verified_tip_at(AUDIT_GENESIS_HASH, 0).unwrap());
        assert!(!logger.contains_verified_tip_at(AUDIT_GENESIS_HASH, 1).unwrap());
        // An unknown hash never matches.
        let unknown = "ab".repeat(32);
        assert!(!logger.contains_verified_tip_at(&unknown, 2).unwrap());
        // The count-free check used by erasure receipts is unchanged.
        assert!(logger.contains_verified_tip(&e2.entry_hash).unwrap());
        assert!(logger.contains_verified_tip(AUDIT_GENESIS_HASH).unwrap());
        assert!(!logger.contains_verified_tip(&unknown).unwrap());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn media_grants_append_deltas_and_retire_journal_on_revoke() {
        let dir = std::env::temp_dir().join(format!("media_grants_{}", SpanId::new_random()));
        let path = dir.join("media_acl.json");
        let journal = path.with_extension("grants.0");
        let acl = MediaAclStore::open(&path).unwrap();
        let mut a = crate::multimodal::MediaAsset::from_json(&json::parse("{}").unwrap()).unwrap();
        a.blob_hash = crate::model::ids::Hash256([42; 32]);
        let hash = a.blob_hash.to_hex();
        let mut b = a.clone();
        b.asset_id = "other".into();
        let grant = |asset, scope: &str| acl.grant_asset_owners(asset, &[scope.into()], || {}).unwrap();
        grant(&a, "one");
        let first = fs::read(&journal).unwrap();
        grant(&a, "one");
        assert_eq!(fs::read(&journal).unwrap(), first);
        grant(&b, "two");
        let both = fs::read(&journal).unwrap();
        assert!(both.starts_with(&first) && both.len() > first.len());
        assert!(!path.exists());
        drop(acl);
        let acl = MediaAclStore::open(&path).unwrap();
        assert!(acl.can_read(&hash, "one", false));
        assert!(acl.can_read(&hash, "two", false));
        acl.revoke_assets(&[(&a, 0)], &HashSet::from([b.blob_hash]), &[]).unwrap();
        drop(acl);
        // Simulate a stop between switching epochs and removing the old log.
        fs::write(journal, both).unwrap();
        let acl = MediaAclStore::open(&path).unwrap();
        assert!(!acl.can_read(&hash, "one", false));
        assert!(acl.can_read(&hash, "two", false));
        drop(acl);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_media_acl_store_dedup_isolation_and_restart() {
        let dir = std::env::temp_dir().join(format!("trajectdb_acl_unit_{}", SpanId::new_random().to_hex()));
        let path = dir.join("media_acl.json");
        let hash = "a".repeat(64);
        {
            let acl = MediaAclStore::open(&path).unwrap();
            acl.grant_owner(&hash, "rls:user_id=tenant_a").unwrap();
            assert!(acl.can_read(&hash, "rls:user_id=tenant_a", false));
            assert!(!acl.can_read(&hash, "rls:user_id=tenant_b", false));
            assert!(acl.can_read(&hash, "rls:user_id=tenant_b", true)); // superuser bypass

            // Tenant B uploads same content -> shared dedup hash, both A and B authorized, C still denied!
            acl.grant_owner(&hash, "rls:user_id=tenant_b").unwrap();
            assert!(acl.can_read(&hash, "rls:user_id=tenant_b", false));
            assert!(!acl.can_read(&hash, "rls:user_id=tenant_c", false));
        }
        // Persistence across restart!
        {
            let acl2 = MediaAclStore::open(&path).unwrap();
            assert!(acl2.can_read(&hash, "rls:user_id=tenant_a", false));
            assert!(acl2.can_read(&hash, "rls:user_id=tenant_b", false));
            assert!(!acl2.can_read(&hash, "rls:user_id=tenant_c", false));
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_audit_p0_p1_oidc_allowlists_rsa2048_kms_atomicity_and_buffered_audit() {
        // 1. Reject 1024-bit RSA modulus per RFC 7518 §3.3 (2048-bit minimum!)
        let mut small_n = vec![0x81u8; 128]; // 1024-bit odd integer
        small_n[127] = 0x01;
        let small_n_b64 = base64url_encode(&small_n);
        assert!(JwkKey::rsa(Some("weak-1024".into()), &small_n_b64, TEST_RSA_E_B64U)
            .validate()
            .is_err());
        assert!(rsa_verify_pkcs1v15_sha256(&small_n, &[1, 0, 1], b"msg", &[0u8; 128]).is_err());

        // 2. Strict role_claim / tenant_claim + explicit admin_roles & write_roles allowlists
        let mut cfg = OidcConfig::new("https://idp.strict.example", "trajectdb");
        cfg.hs256_secret = Some("strict-secret-key-256bit".into());
        cfg.role_claim = "app_role".into();
        cfg.tenant_claim = "org_slug".into();
        let verifier = OidcVerifier::new(Some(cfg.clone()));

        // Token with `groups: ["admin"]`, `role: "admin"`, `org_id: "acme"` MUST NOT escalate
        // or silently fall back from configured `app_role` / `org_slug`!
        let mut c = BTreeMap::new();
        c.insert("iss".into(), JsonValue::String("https://idp.strict.example".into()));
        c.insert("aud".into(), JsonValue::String("trajectdb".into()));
        c.insert("sub".into(), JsonValue::String("u_attacker".into()));
        c.insert("exp".into(), JsonValue::Int(1_900_000_000));
        c.insert("role".into(), JsonValue::String("admin".into()));
        c.insert("groups".into(), JsonValue::Array(vec![JsonValue::String("admin".into())]));
        c.insert("org_id".into(), JsonValue::String("acme".into()));
        c.insert("app_role".into(), JsonValue::String("idp-uuid-9999".into()));
        let jwt = sign_jwt_hs256(None, &c, b"strict-secret-key-256bit");
        let vc = verifier.verify_jwt_at(&jwt, 1_800_000_000).unwrap();
        assert_eq!(vc.role, "idp-uuid-9999");
        assert_eq!(vc.tenant_id, None, "must NOT silently fall back to org_id");
        assert!(!vc.is_admin, "default admin_roles is empty -> never admin");
        assert!(!vc.can_write, "unknown role must default strictly read-only");

        // Now allowlist `write_roles` and `admin_roles` explicitly
        let mut cfg2 = cfg;
        cfg2.write_roles = vec!["tenant_writer".into()];
        cfg2.admin_roles = vec!["platform_admin".into()];
        let verifier2 = OidcVerifier::new(Some(cfg2));

        let mut cw = c.clone();
        cw.insert("app_role".into(), JsonValue::String("tenant_writer".into()));
        cw.insert("org_slug".into(), JsonValue::String("acme".into()));
        let jw = sign_jwt_hs256(None, &cw, b"strict-secret-key-256bit");
        let vcw = verifier2.verify_jwt_at(&jw, 1_800_000_000).unwrap();
        assert!(!vcw.is_admin);
        assert!(vcw.can_write);
        assert_eq!(vcw.tenant_id.as_deref(), Some("acme"));

        let mut ca = c;
        ca.insert("app_role".into(), JsonValue::String("platform_admin".into()));
        let ja = sign_jwt_hs256(None, &ca, b"strict-secret-key-256bit");
        let vca = verifier2.verify_jwt_at(&ja, 1_800_000_000).unwrap();
        assert!(vca.is_admin);
        assert!(vca.can_write);

        // 3. KMS `decode_http_chunked` overflow & header/path injection defenses
        assert!(decode_http_chunked(b"ffffffffffffffff\r\nhello\r\n").is_err());
        assert!(VaultTransitKmsProvider::new("http://127.0.0.1:8200", "tok\r\nEvil: 1").is_err());
        let vp = VaultTransitKmsProvider::new("http://127.0.0.1:8200", "clean-tok").unwrap();
        assert!(vp.generate_data_key("../secret").is_err());
        assert!(vp.generate_data_key("key?foo=bar").is_err());
        assert!(vp.generate_data_key("key#frag").is_err());
        let gp = GcpKmsProvider::with_endpoint("http://127.0.0.1:8200", "clean-oauth").unwrap();
        assert!(gp.generate_data_key("projects/p/../other").is_err());
        assert!(gp.generate_data_key("projects/p?alt=json").is_err());

        // 4. KMS atomic rotation rollback on KeyRing collision + bootstrap_keyring active_kid order
        let dir = std::env::temp_dir().join(format!("trajectdb_kms_atom_{}", SpanId::new_random().to_hex()));
        let env_path = dir.join("envelopes.json");
        let kms = Arc::new(LocalKmsProvider::from_secret("atom-master-key"));
        let mgr = KmsEnvelopeManager::open(kms.clone(), "k1", &env_path, Duration::from_secs(60)).unwrap();
        let kr = mgr.bootstrap_keyring().unwrap();
        assert_eq!(kr.active_kid().unwrap(), 1);
        // Pre-occupy kid=2 on KeyRing to force `kr.rotate(2, dek)` failure!
        kr.rotate(2, derive_key_from_secret("pre-existing-kid2")).unwrap();
        assert!(mgr.rotate_active_key().is_err(), "kr.rotate error MUST propagate");
        assert_eq!(mgr.active_kid().unwrap(), 1, "RAM active_kid MUST stay rolled back to 1");
        let disk_doc = json::parse(&fs::read_to_string(&env_path).unwrap()).unwrap();
        assert_eq!(disk_doc.get("active_kid").and_then(|v| v.as_i64()), Some(1));

        // Verify bootstrap_keyring activates persisted `active_kid` last even when higher kids exist!
        let mgr_clean = KmsEnvelopeManager::open(kms.clone(), "k1", &env_path, Duration::from_secs(60)).unwrap();
        mgr_clean.rotate_active_key().unwrap(); // kid=2
        mgr_clean.rotate_active_key().unwrap(); // kid=3
        // Re-pin persisted `active_kid` to 2 while envelopes still contain [1, 2, 3]
        let mut pinned = fs::read_to_string(&env_path).unwrap();
        pinned = pinned.replacen("\"active_kid\":3", "\"active_kid\":2", 1);
        fs::write(&env_path, pinned).unwrap();
        let mgr_reopen = KmsEnvelopeManager::open(kms, "k1", &env_path, Duration::from_secs(60)).unwrap();
        let kr_boot = mgr_reopen.bootstrap_keyring().unwrap();
        assert_eq!(kr_boot.active_kid().unwrap(), 2, "bootstrap_keyring MUST activate persisted active_kid=2 last!");

        // 5. AuditLogger::log_event_buffered chains seamlessly with log_event
        let audit_path = dir.join("audit.jsonl");
        let al = AuditLogger::open(&audit_path, true).unwrap();
        let a1 = al.log_event("admin", "admin", "*", "auth.success", "/api/v1/query", "allow").unwrap();
        let a2 = al.log_event_buffered("alice", "analyst", "acme", "sql.query", "SELECT 1", "allow").unwrap();
        let a3 = al.log_event("admin", "admin", "*", "kms.rotate", "kid=2", "success").unwrap();
        assert_eq!(a2.prev_hash, a1.entry_hash);
        assert_eq!(a3.prev_hash, a2.entry_hash);
        let rep = al.verify_chain().unwrap();
        assert!(rep.valid);
        assert_eq!(rep.total_entries, 3);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_audit_transient_io_recovery_and_tamper_latch() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_audit_transient_io_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let audit_path = dir.join("siem_audit.jsonl");
        let (_, anchor_path) = audit_anchor_paths(&audit_path);
        let anchor_tmp = anchor_path.with_extension("json.tmp");

        let al = AuditLogger::open(&audit_path, true).unwrap();
        let e1 = al
            .log_event("admin", "admin", "*", "mutation.intent", "CREATE TABLE t1", "requested")
            .unwrap();
        assert_eq!(e1.seq, 1);
        assert!(al.checkpoint_problem().is_none());
        assert!(al.verify_chain().unwrap().valid);

        // Inject a transient I/O failure on checkpoint temp file (works even as root).
        fs::create_dir_all(&anchor_tmp).unwrap();
        let transient_err = al
            .log_event("admin", "admin", "*", "mutation.intent", "CREATE TABLE t2", "requested")
            .expect_err("checkpoint I/O error must fail the append");
        assert!(matches!(transient_err, DbError::Io(_)));
        assert!(
            al.checkpoint_problem().is_some(),
            "degraded audit state must be visible immediately for /readyz"
        );
        assert!(!al.verify_chain().unwrap().valid);

        // Simulate an uncommitted partial tail left on disk beyond the committed prefix.
        {
            let mut f = OpenOptions::new().append(true).open(&audit_path).unwrap();
            f.write_all(b"{\"partial_tail\":1").unwrap();
            f.sync_data().unwrap();
        }

        // Resolve the transient I/O condition and verify automatic recovery without restart!
        fs::remove_dir(&anchor_tmp).unwrap();
        let e2 = al
            .log_event("admin", "admin", "*", "mutation.intent", "CREATE TABLE t2", "requested")
            .expect("audit logger must recover once transient I/O clears and prefix is intact");
        assert_eq!(e2.seq, 2);
        assert_eq!(e2.prev_hash, e1.entry_hash);
        assert!(al.checkpoint_problem().is_none());
        let rep = al.verify_chain().unwrap();
        assert!(rep.valid, "chain must verify valid after transient recovery");
        assert_eq!(rep.total_entries, 2);

        // Actual tampering of the committed prefix MUST latch permanently (never auto-recover)!
        fs::create_dir_all(&anchor_tmp).unwrap();
        assert!(al
            .log_event("admin", "admin", "*", "mutation.intent", "CREATE TABLE t3", "requested")
            .is_err());
        fs::remove_dir(&anchor_tmp).unwrap();
        let mut raw = fs::read(&audit_path).unwrap();
        raw[5] ^= 0x01;
        fs::write(&audit_path, &raw).unwrap();
        let tamper_err = al
            .log_event("admin", "admin", "*", "mutation.intent", "CREATE TABLE t3", "requested")
            .expect_err("tampered committed prefix must be rejected");
        assert!(matches!(tamper_err, DbError::Corruption(_)));
        assert!(al.checkpoint_problem().is_some());
        assert!(!al.verify_chain().unwrap().valid);

        // Even a subsequent append must remain permanently refused once corruption is latched.
        let latched = al
            .log_event("admin", "admin", "*", "mutation.intent", "CREATE TABLE t4", "requested")
            .expect_err("latched corruption must refuse future appends");
        assert!(latched.to_string().contains("audit checkpoint unavailable"));

        drop(al);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn test_audit_post_rename_dir_sync_error_keeps_record_committed() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_audit_post_rename_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let audit_path = dir.join("siem_audit.jsonl");

        {
            let al = AuditLogger::open(&audit_path, true).unwrap();
            let e1 = al
                .log_event("admin", "admin", "*", "mutation.intent", "CREATE TABLE t1", "requested")
                .unwrap();
            assert_eq!(e1.seq, 1);

            TEST_FAIL_POST_RENAME_DIR_SYNC.store(true, std::sync::atomic::Ordering::Release);
            let e2 = al
                .log_event("admin", "admin", "*", "mutation.intent", "CREATE TABLE t2", "requested")
                .expect("post-rename dir sync failure must treat record as committed");
            assert_eq!(e2.seq, 2);
            assert!(al.checkpoint_problem().is_none());
            let rep = al.verify_chain().unwrap();
            assert!(rep.valid);
            assert_eq!(rep.total_entries, 2);
        }

        // Reopen must verify cleanly with both records intact (no 'checkpoint ahead of ledger').
        let reopened = AuditLogger::open(&audit_path, true).unwrap();
        assert!(reopened.checkpoint_problem().is_none());
        let rep = reopened.verify_chain().unwrap();
        assert!(rep.valid);
        assert_eq!(rep.total_entries, 2);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_audit_background_recovery_clears_degraded_without_new_append() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_audit_bg_recover_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let audit_path = dir.join("siem_audit.jsonl");
        let (_, anchor_path) = audit_anchor_paths(&audit_path);
        let anchor_tmp = anchor_path.with_extension("json.tmp");

        let al = AuditLogger::open(&audit_path, true).unwrap();
        al.log_event("admin", "admin", "*", "mutation.intent", "CREATE TABLE t1", "requested")
            .unwrap();
        fs::create_dir_all(&anchor_tmp).unwrap();
        assert!(al
            .log_event("admin", "admin", "*", "mutation.intent", "CREATE TABLE t2", "requested")
            .is_err());
        assert!(al.is_transient_degraded());
        assert!(al.checkpoint_problem().is_some());

        // While fault persists, background recovery stays degraded.
        assert!(al.try_recover_transient().is_err());
        assert!(al.is_transient_degraded());

        // Once fault clears, background recovery restores Ready without needing any new append!
        fs::remove_dir(&anchor_tmp).unwrap();
        assert!(al.try_recover_transient().unwrap());
        assert!(!al.is_transient_degraded());
        assert!(al.checkpoint_problem().is_none());
        assert!(al.verify_chain().unwrap().valid);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_audit_group_commit_coalesces_concurrent_writers_and_preserves_chain() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_audit_gc_coalesce_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let audit_path = dir.join("siem_audit.jsonl");

        let al = Arc::new(AuditLogger::open(&audit_path, true).unwrap());
        let seed = al
            .log_event("admin", "admin", "*", "mutation.intent", "seed", "requested")
            .unwrap();
        assert_eq!(seed.seq, 1);

        let syncs_before = al.sync_count();
        let (batches_before, events_before) = al.group_commit_stats();

        // Hold the inner ledger mutex so writer 0 becomes leader, drains its single request, and
        // blocks on `inner` before spawning the remaining 15 writers so they deterministically
        // queue in `group_commit.pending` (avoiding a race where writer 0 drains follower requests
        // before blocking on `inner`).
        let guard = al.shared.inner.lock().unwrap();
        let writers = 16usize;
        let mut handles = Vec::with_capacity(writers);
        let spawn_writer = |i: usize| {
            let logger = Arc::clone(&al);
            std::thread::spawn(move || {
                logger
                    .log_event(
                        format!("writer-{i}"),
                        "writer",
                        "tenant_a",
                        "mutation.intent",
                        format!("INSERT INTO t_{i} VALUES ({i})"),
                        "requested",
                    )
                    .unwrap()
            })
        };
        handles.push(spawn_writer(0));

        let leader_deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let st = al.shared.group_commit.state.lock().unwrap();
            if st.leader_active && st.pending.is_empty() {
                break;
            }
            drop(st);
            assert!(
                Instant::now() < leader_deadline,
                "timed out waiting for leader to drain initial audit group commit batch"
            );
            std::thread::sleep(Duration::from_millis(1));
        }

        for i in 1..writers {
            handles.push(spawn_writer(i));
        }

        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let st = al.shared.group_commit.state.lock().unwrap();
            if st.leader_active && st.pending.len() == writers - 1 {
                break;
            }
            drop(st);
            assert!(
                Instant::now() < deadline,
                "timed out waiting for followers to queue in audit group commit"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        drop(guard);

        let mut events: Vec<AuditEvent> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        events.sort_by_key(|e| e.seq);

        let syncs_after = al.sync_count();
        let (batches_after, events_after) = al.group_commit_stats();

        // Exactly 2 batches / 2 syncs: 1 for the leader + 1 coalesced batch for all 15 followers.
        assert_eq!(events_after - events_before, writers as u64);
        assert_eq!(batches_after - batches_before, 2);
        assert_eq!(syncs_after - syncs_before, 2);

        // Verify strict contiguous sequence numbering and unbroken HMAC-SHA256 chaining.
        let mut expected_prev = seed.entry_hash;
        for (offset, ev) in events.iter().enumerate() {
            assert_eq!(ev.seq, 2 + offset as u64);
            assert_eq!(ev.prev_hash, expected_prev);
            expected_prev = ev.entry_hash.clone();
        }
        let rep = al.verify_chain().unwrap();
        assert!(rep.valid);
        assert_eq!(rep.total_entries, 1 + writers as u64);
        assert_eq!(rep.head_hash, expected_prev);

        // Reopen from disk and confirm every coalesced record is durable and verified.
        drop(al);
        let reopened = AuditLogger::open(&audit_path, true).unwrap();
        let reopened_rep = reopened.verify_chain().unwrap();
        assert!(reopened_rep.valid);
        assert_eq!(reopened_rep.total_entries, 1 + writers as u64);
        assert_eq!(reopened_rep.head_hash, expected_prev);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_audit_group_commit_propagates_io_error_to_all_waiters_and_recovers() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_audit_gc_err_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let audit_path = dir.join("siem_audit.jsonl");
        let (_, anchor_path) = audit_anchor_paths(&audit_path);
        let anchor_tmp = anchor_path.with_extension("json.tmp");

        let al = Arc::new(AuditLogger::open(&audit_path, true).unwrap());
        let seed = al
            .log_event("admin", "admin", "*", "mutation.intent", "seed", "requested")
            .unwrap();
        assert_eq!(seed.seq, 1);

        // Inject a transient checkpoint I/O error while 8 concurrent writers coalesce.
        fs::create_dir_all(&anchor_tmp).unwrap();
        let guard = al.shared.inner.lock().unwrap();
        let writers = 8usize;
        let mut handles = Vec::with_capacity(writers);
        let spawn_failing_writer = |i: usize| {
            let logger = Arc::clone(&al);
            std::thread::spawn(move || {
                logger.log_event(
                    format!("writer-{i}"),
                    "writer",
                    "tenant_a",
                    "mutation.intent",
                    format!("INSERT INTO fail_{i} VALUES (1)"),
                    "requested",
                )
            })
        };
        handles.push(spawn_failing_writer(0));

        let leader_deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let st = al.shared.group_commit.state.lock().unwrap();
            if st.leader_active && st.pending.is_empty() {
                break;
            }
            drop(st);
            assert!(
                Instant::now() < leader_deadline,
                "timed out waiting for leader to drain initial failing audit batch"
            );
            std::thread::sleep(Duration::from_millis(1));
        }

        for i in 1..writers {
            handles.push(spawn_failing_writer(i));
        }

        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let st = al.shared.group_commit.state.lock().unwrap();
            if st.leader_active && st.pending.len() == writers - 1 {
                break;
            }
            drop(st);
            assert!(Instant::now() < deadline, "timed out waiting for queued writers");
            std::thread::sleep(Duration::from_millis(1));
        }
        drop(guard);

        for h in handles {
            let err = h
                .join()
                .unwrap()
                .expect_err("all coalesced writers must receive the I/O failure");
            assert!(matches!(err, DbError::Io(_)), "expected DbError::Io, got {err:?}");
        }
        assert_eq!(al.append_failures(), writers as u64);
        assert!(al.is_transient_degraded());

        // Clear the fault and verify concurrent writers recover cleanly in coalesced batches.
        fs::remove_dir(&anchor_tmp).unwrap();
        let guard = al.shared.inner.lock().unwrap();
        let mut recovery_handles = Vec::with_capacity(writers);
        let spawn_recovery_writer = |i: usize| {
            let logger = Arc::clone(&al);
            std::thread::spawn(move || {
                logger
                    .log_event(
                        format!("recover-{i}"),
                        "writer",
                        "tenant_a",
                        "mutation.intent",
                        format!("INSERT INTO ok_{i} VALUES (2)"),
                        "requested",
                    )
                    .unwrap()
            })
        };
        recovery_handles.push(spawn_recovery_writer(0));

        let recovery_leader_deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let st = al.shared.group_commit.state.lock().unwrap();
            if st.leader_active && st.pending.is_empty() {
                break;
            }
            drop(st);
            assert!(
                Instant::now() < recovery_leader_deadline,
                "timed out waiting for leader to drain initial recovery audit batch"
            );
            std::thread::sleep(Duration::from_millis(1));
        }

        for i in 1..writers {
            recovery_handles.push(spawn_recovery_writer(i));
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let st = al.shared.group_commit.state.lock().unwrap();
            if st.leader_active && st.pending.len() == writers - 1 {
                break;
            }
            drop(st);
            assert!(Instant::now() < deadline, "timed out waiting for recovery writers");
            std::thread::sleep(Duration::from_millis(1));
        }
        drop(guard);

        let mut recovered: Vec<AuditEvent> = recovery_handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect();
        recovered.sort_by_key(|e| e.seq);
        assert_eq!(recovered.len(), writers);
        assert_eq!(recovered[0].seq, 2);
        assert_eq!(recovered[0].prev_hash, seed.entry_hash);
        assert!(!al.is_transient_degraded());
        assert!(al.checkpoint_problem().is_none());

        let rep = al.verify_chain().unwrap();
        assert!(rep.valid);
        assert_eq!(rep.total_entries, 1 + writers as u64);

        drop(al);
        let reopened = AuditLogger::open(&audit_path, true).unwrap();
        let rep2 = reopened.verify_chain().unwrap();
        assert!(rep2.valid);
        assert_eq!(rep2.total_entries, 1 + writers as u64);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_audit_group_commit_isolates_invalid_migration_marker_in_batch() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_audit_gc_marker_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let audit_path = dir.join("siem_audit.jsonl");

        let al = Arc::new(AuditLogger::open(&audit_path, true).unwrap());
        al.log_event("admin", "admin", "*", "mutation.intent", "seed", "requested")
            .unwrap();

        let guard = al.shared.inner.lock().unwrap();
        let l1 = Arc::clone(&al);
        let h_leader = std::thread::spawn(move || {
            l1.log_event("u0", "writer", "*", "mutation.intent", "leader", "requested")
        });
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if al.shared.group_commit.state.lock().unwrap().leader_active {
                break;
            }
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(1));
        }
        // Queue both an invalid migration marker and a valid mutation in the same follower batch.
        let l2 = Arc::clone(&al);
        let h_bad = std::thread::spawn(move || {
            l2.log_event(
                "u1",
                "writer",
                "*",
                audit_upgrade::MARKER,
                "forged",
                "verified_v1",
            )
        });
        let l3 = Arc::clone(&al);
        let h_good = std::thread::spawn(move || {
            l3.log_event("u2", "writer", "*", "mutation.intent", "valid", "requested")
        });
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if al.shared.group_commit.state.lock().unwrap().pending.len() == 2 {
                break;
            }
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(1));
        }
        drop(guard);

        let ev_leader = h_leader.join().unwrap().unwrap();
        let err_bad = h_bad.join().unwrap().unwrap_err();
        let ev_good = h_good.join().unwrap().unwrap();
        assert!(matches!(err_bad, DbError::InvalidArgument(_)));
        assert_eq!(ev_leader.seq, 2);
        assert_eq!(ev_good.seq, 3);
        assert_eq!(ev_good.prev_hash, ev_leader.entry_hash);
        let rep = al.verify_chain().unwrap();
        assert!(rep.valid);
        assert_eq!(rep.total_entries, 3);

        let _ = fs::remove_dir_all(&dir);
    }
}
