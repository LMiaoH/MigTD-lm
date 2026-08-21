use anyhow::{bail, Result};
use openssl::sha::sha512;
use serde::{Deserialize, Serialize};

pub const REPORTDATA_BYTES: usize = 64;
pub const DEFAULT_REPORT_BYTES: usize = 1024;
pub const DEFAULT_SECRET_BYTES: usize = 32;
pub const MAX_REPORT_BYTES: usize = 64 * 1024;
pub const MAX_SECRET_BYTES: usize = 64 * 1024;

pub const WORKFLOW_ID_HASH: u64 = 0x776f_726b_666c_6f77;
pub const KEY_ID: u64 = 0x6b65_792d_3030_3031;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Challenge {
    pub session_id: u64,
    pub workflow_id_hash: u64,
    pub key_id: u64,
    pub nonce: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AttestationPayload {
    pub session_id: u64,
    pub tee_pubkey: Vec<u8>,
    pub report: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TokenPayload {
    pub token: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EncryptedSecretPayload {
    pub alg: String,
    pub encrypted_key: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SecretPayload {
    pub session_id: u64,
    pub secret: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct RoundContext {
    pub challenge: Challenge,
    pub secret: Vec<u8>,
}

pub fn make_context(round: usize, secret_bytes: usize) -> RoundContext {
    let session_id = 0x4155_5854_4400_0000u64 ^ (round as u64 + 1);
    let challenge = Challenge {
        session_id,
        workflow_id_hash: WORKFLOW_ID_HASH,
        key_id: KEY_ID,
        nonce: make_nonce(session_id, round),
    };
    RoundContext {
        challenge,
        secret: make_secret(session_id, secret_bytes),
    }
}

pub fn make_report(challenge: &Challenge, tee_pubkey: &[u8], report_bytes: usize) -> Vec<u8> {
    let mut report = vec![0u8; report_bytes];
    let reportdata = derive_reportdata(challenge, tee_pubkey);
    report[..REPORTDATA_BYTES].copy_from_slice(&reportdata);
    for (idx, byte) in report[REPORTDATA_BYTES..].iter_mut().enumerate() {
        *byte = ((idx as u64)
            .wrapping_mul(17)
            .wrapping_add(challenge.session_id)
            .wrapping_add(challenge.workflow_id_hash)
            .wrapping_add(tee_pubkey.len() as u64)
            & 0xff) as u8;
    }
    report
}

pub fn verify_report(challenge: &Challenge, tee_pubkey: &[u8], report: &[u8]) -> Result<()> {
    if report.len() < REPORTDATA_BYTES {
        bail!(
            "report must be at least {} bytes, got {}",
            REPORTDATA_BYTES,
            report.len()
        );
    }
    let expected = derive_reportdata(challenge, tee_pubkey);
    if report[..REPORTDATA_BYTES] != expected {
        bail!("mock REPORTDATA does not bind current nonce/session/workflow/key/tee-pubkey");
    }
    Ok(())
}

pub fn issue_token(challenge: &Challenge, tee_pubkey: &[u8]) -> String {
    let mut input = Vec::new();
    input.extend_from_slice(b"auxtd-pass-token-v1");
    input.extend_from_slice(&challenge.session_id.to_le_bytes());
    input.extend_from_slice(&challenge.workflow_id_hash.to_le_bytes());
    input.extend_from_slice(&challenge.key_id.to_le_bytes());
    input.extend_from_slice(&challenge.nonce);
    input.extend_from_slice(tee_pubkey);
    to_hex(&sha512(&input))
}

pub fn expected_secret_for_challenge(challenge: &Challenge, secret_bytes: usize) -> Vec<u8> {
    make_secret(challenge.session_id, secret_bytes)
}

pub fn verify_secret(expected: &[u8], actual: &[u8]) -> Result<()> {
    if expected != actual {
        bail!("secret returned to WorkTD does not match AuxTD secret");
    }
    Ok(())
}

pub fn u64s_for_len(byte_len: usize) -> usize {
    byte_len / 8
}

pub fn bytes_to_u64_words(bytes: &[u8]) -> Vec<u64> {
    bytes
        .chunks_exact(8)
        .map(|chunk| {
            let mut word = [0u8; 8];
            word.copy_from_slice(chunk);
            u64::from_le_bytes(word)
        })
        .collect()
}

pub fn u64_words_to_bytes(words: &[u64], byte_len: usize) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(words.len() * 8);
    for word in words {
        bytes.extend_from_slice(&word.to_le_bytes());
    }
    bytes.truncate(byte_len);
    bytes
}

fn make_nonce(session_id: u64, round: usize) -> Vec<u8> {
    let mut nonce = vec![0u8; REPORTDATA_BYTES];
    let mut state = session_id ^ ((round as u64 + 1) << 32) ^ 0xa55a_a55a_5aa5_5aa5;
    for chunk in nonce.chunks_mut(8) {
        state = mix64(state);
        chunk.copy_from_slice(&state.to_le_bytes());
    }
    nonce
}

fn make_secret(session_id: u64, secret_bytes: usize) -> Vec<u8> {
    let mut secret = vec![0u8; secret_bytes];
    let mut state = session_id ^ 0x5ec5_ec5e_c0de_cafe;
    for chunk in secret.chunks_mut(8) {
        state = mix64(state);
        chunk.copy_from_slice(&state.to_le_bytes());
    }
    secret
}

fn derive_reportdata(challenge: &Challenge, tee_pubkey: &[u8]) -> [u8; REPORTDATA_BYTES] {
    let mut input = Vec::new();
    input.extend_from_slice(b"mock-tdreport-reportdata-v1");
    input.extend_from_slice(&challenge.session_id.to_le_bytes());
    input.extend_from_slice(&challenge.workflow_id_hash.to_le_bytes());
    input.extend_from_slice(&challenge.key_id.to_le_bytes());
    input.extend_from_slice(&challenge.nonce);
    input.extend_from_slice(tee_pubkey);
    sha512(&input)
}

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn mix64(mut value: u64) -> u64 {
    value ^= value >> 30;
    value = value.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value ^= value >> 27;
    value = value.wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PUBKEY: &[u8] = b"test-public-key";

    #[test]
    fn report_binds_current_context() {
        let ctx = make_context(0, DEFAULT_SECRET_BYTES);
        let report = make_report(&ctx.challenge, PUBKEY, DEFAULT_REPORT_BYTES);
        verify_report(&ctx.challenge, PUBKEY, &report).unwrap();
    }

    #[test]
    fn replayed_report_is_rejected_for_new_session() {
        let old_ctx = make_context(0, DEFAULT_SECRET_BYTES);
        let new_ctx = make_context(1, DEFAULT_SECRET_BYTES);
        let old_report = make_report(&old_ctx.challenge, PUBKEY, DEFAULT_REPORT_BYTES);
        assert!(verify_report(&new_ctx.challenge, PUBKEY, &old_report).is_err());
    }

    #[test]
    fn workflow_change_is_rejected() {
        let ctx = make_context(0, DEFAULT_SECRET_BYTES);
        let report = make_report(&ctx.challenge, PUBKEY, DEFAULT_REPORT_BYTES);
        let mut changed = ctx.challenge.clone();
        changed.workflow_id_hash ^= 0x55aa;
        assert!(verify_report(&changed, PUBKEY, &report).is_err());
    }

    #[test]
    fn key_change_is_rejected() {
        let ctx = make_context(0, DEFAULT_SECRET_BYTES);
        let report = make_report(&ctx.challenge, PUBKEY, DEFAULT_REPORT_BYTES);
        let mut changed = ctx.challenge.clone();
        changed.key_id ^= 0xaa55;
        assert!(verify_report(&changed, PUBKEY, &report).is_err());
    }

    #[test]
    fn pubkey_change_is_rejected() {
        let ctx = make_context(0, DEFAULT_SECRET_BYTES);
        let report = make_report(&ctx.challenge, PUBKEY, DEFAULT_REPORT_BYTES);
        assert!(verify_report(&ctx.challenge, b"other-public-key", &report).is_err());
    }
}
