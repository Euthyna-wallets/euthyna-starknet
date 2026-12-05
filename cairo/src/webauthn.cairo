//! Passkey (WebAuthn, secp256r1) signatures over a 32-byte challenge.
//!
//! A passkey never signs the challenge directly: it signs
//! `sha256(authenticatorData || sha256(clientDataJSON))`, where `clientDataJSON` carries the
//! challenge in base64url. We check:
//! - `clientDataJSON` contains `"type":"webauthn.get"` and `"challenge":"<base64url(challenge)>"`;
//! - the "user present" flag of `authenticatorData`;
//! - the P-256 signature with the passkey public key (corelib `secp256r1` syscalls).
//! The passkey is identified by `passkey_id(x, y)`; its public key travels in the signature.
use core::sha256::compute_sha256_byte_array;
use starknet::SyscallResultTrait;
use starknet::secp256_trait::{Secp256Trait, is_valid_signature};
use starknet::secp256r1::Secp256r1Point;

pub const PASSKEY_TAG: felt252 = 'EUTHYNA_PASSKEY_V1';
const UP_FLAG: u8 = 0x01;

#[derive(Serde, Drop, Clone, Debug, PartialEq)]
pub struct WebauthnSignature {
    pub x: u256,
    pub y: u256,
    pub r: u256,
    pub s: u256,
    pub authenticator_data: ByteArray,
    pub client_data_json: ByteArray,
}

pub fn passkey_id(x: u256, y: u256) -> felt252 {
    core::poseidon::poseidon_hash_span(
        array![PASSKEY_TAG, x.low.into(), x.high.into(), y.low.into(), y.high.into()].span(),
    )
}

/// Unpadded base64url (RFC 4648 §5), as browsers put the challenge in `clientDataJSON`.
pub fn base64url(bytes: @ByteArray) -> ByteArray {
    let alphabet: ByteArray = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out: ByteArray = Default::default();
    let len = bytes.len();
    let mut i = 0;
    while i < len {
        let b0: u32 = bytes.at(i).unwrap().into();
        let b1: u32 = if i + 1 < len {
            bytes.at(i + 1).unwrap().into()
        } else {
            0
        };
        let b2: u32 = if i + 2 < len {
            bytes.at(i + 2).unwrap().into()
        } else {
            0
        };
        let n = b0 * 0x10000 + b1 * 0x100 + b2;
        out.append_byte(alphabet.at(n / 0x40000).unwrap());
        out.append_byte(alphabet.at((n / 0x1000) % 64).unwrap());
        if i + 1 < len {
            out.append_byte(alphabet.at((n / 0x40) % 64).unwrap());
        }
        if i + 2 < len {
            out.append_byte(alphabet.at(n % 64).unwrap());
        }
        i += 3;
    }
    out
}

pub fn contains(haystack: @ByteArray, needle: @ByteArray) -> bool {
    let (h, n) = (haystack.len(), needle.len());
    if n > h {
        return false;
    }
    let mut start = 0;
    let mut found = false;
    while start + n <= h {
        let mut j = 0;
        while j < n && haystack.at(start + j).unwrap() == needle.at(j).unwrap() {
            j += 1;
        }
        if j == n {
            found = true;
            break;
        }
        start += 1;
    }
    found
}

fn sha256_bytes(data: @ByteArray) -> ByteArray {
    let [a, b, c, d, e, f, g, h] = compute_sha256_byte_array(data);
    let mut out: ByteArray = Default::default();
    for word in array![a, b, c, d, e, f, g, h] {
        out.append_word(word.into(), 4);
    }
    out
}

fn bytes_to_u256(bytes: @ByteArray) -> u256 {
    let mut value: u256 = 0;
    let mut i = 0;
    while i != bytes.len() {
        value = value * 256 + bytes.at(i).unwrap().into();
        i += 1;
    }
    value
}

pub fn challenge_bytes(challenge: felt252) -> ByteArray {
    let value: u256 = challenge.into();
    let mut out: ByteArray = Default::default();
    out.append_word(value.high.into(), 16);
    out.append_word(value.low.into(), 16);
    out
}

/// Message hash the authenticator signs.
pub fn signed_hash(authenticator_data: @ByteArray, client_data_json: @ByteArray) -> u256 {
    let mut message = authenticator_data.clone();
    message.append(@sha256_bytes(client_data_json));
    bytes_to_u256(@sha256_bytes(@message))
}

pub fn verify(id: felt252, challenge: felt252, signature: @WebauthnSignature) -> bool {
    if passkey_id(*signature.x, *signature.y) != id {
        return false;
    }
    let adata = signature.authenticator_data;
    if adata.len() < 37 || (adata.at(32).unwrap() & UP_FLAG) == 0 {
        return false;
    }
    let mut expected: ByteArray = "\"challenge\":\"";
    expected.append(@base64url(@challenge_bytes(challenge)));
    expected.append_byte('"');
    if !contains(signature.client_data_json, @expected)
        || !contains(signature.client_data_json, @"\"type\":\"webauthn.get\"") {
        return false;
    }
    let point: Option<Secp256r1Point> = Secp256Trait::<
        Secp256r1Point,
    >::secp256_ec_new_syscall(*signature.x, *signature.y)
        .unwrap_syscall();
    match point {
        Some(point) => is_valid_signature::<
            Secp256r1Point,
        >(signed_hash(adata, signature.client_data_json), *signature.r, *signature.s, point),
        None => false,
    }
}
