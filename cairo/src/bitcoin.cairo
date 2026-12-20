//! Bitcoin owners: a Bitcoin wallet (Unisat, Xverse, Leather, Sparrow, a Ledger...) approves by
//! signing the digest as a Bitcoin message (BIP-137: "Bitcoin Signed Message" over the digest
//! written as 0x + 64 hex digits). The owner's id is its public key (compressed), hashed: its
//! Bitcoin address never appears on chain.
use core::sha256::compute_sha256_byte_array;
use starknet::secp256_trait::{Secp256PointTrait, recover_public_key, signature_from_vrs};
use starknet::secp256k1::Secp256k1Point;

pub const BTC_OWNER_TAG: felt252 = 'EUTHYNA_BTC_OWNER_V1';

/// The owner id of a public key: Poseidon(tag, x, y parity).
pub fn bitcoin_owner_id(x: u256, y_odd: bool) -> felt252 {
    core::poseidon::poseidon_hash_span(
        array![BTC_OWNER_TAG, x.low.into(), x.high.into(), if y_odd {
            1
        } else {
            0
        }].span(),
    )
}

fn words_to_u256(words: [u32; 8]) -> u256 {
    let [a, b, c, d, e, f, g, h] = words;
    let high: u128 = a.into() * 0x1000000000000000000000000_u128
        + b.into() * 0x10000000000000000_u128
        + c.into() * 0x100000000_u128
        + d.into();
    let low: u128 = e.into() * 0x1000000000000000000000000_u128
        + f.into() * 0x10000000000000000_u128
        + g.into() * 0x100000000_u128
        + h.into();
    u256 { low, high }
}

/// sha256(sha256("\x18Bitcoin Signed Message:\n" || len || message)), message = "0x" + 64 hex.
pub fn bitcoin_message_hash(digest: felt252) -> u256 {
    let message = crate::email::approval_subject_hex(digest);
    let mut data: ByteArray = "\x18Bitcoin Signed Message:\n";
    data.append_byte(message.len().try_into().unwrap());
    data.append(@message);
    let [a, b, c, d, e, f, g, h] = compute_sha256_byte_array(@data);
    let mut inner: ByteArray = "";
    for w in array![a, b, c, d, e, f, g, h] {
        inner.append_word(w.into(), 4);
    }
    words_to_u256(compute_sha256_byte_array(@inner))
}

/// `[r_low, r_high, s_low, s_high, recovery_id (0 or 1)]` over `digest`, from the key `id`.
pub fn verify_bitcoin_approval(id: felt252, digest: felt252, signature: Span<felt252>) -> bool {
    if signature.len() != 5 {
        return false;
    }
    let (Some(r_low), Some(r_high), Some(s_low), Some(s_high)) = (
        (*signature[0]).try_into(),
        (*signature[1]).try_into(),
        (*signature[2]).try_into(),
        (*signature[3]).try_into(),
    ) else {
        return false;
    };
    let rec = *signature[4];
    if rec != 0 && rec != 1 {
        return false;
    }
    let sig = signature_from_vrs(
        if rec == 1 {
            28
        } else {
            27
        },
        u256 { low: r_low, high: r_high },
        u256 { low: s_low, high: s_high },
    );
    match recover_public_key::<Secp256k1Point>(bitcoin_message_hash(digest), sig) {
        Option::Some(point) => {
            let (x, y) = point.get_coordinates().unwrap();
            bitcoin_owner_id(x, y % 2 == 1) == id
        },
        Option::None => false,
    }
}
