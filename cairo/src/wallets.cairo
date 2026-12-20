//! Starknet and Solana wallets as owners or guardians.
//!
//! - A Starknet wallet (Argent, Braavos, any SNIP-6 account) signs the typed data
//!   `Approval { digest }` (SNIP-12 revision 1, domain `Euthyna` / `1` / chain id; starknet.js encodes the shortstrings "1" as 1). The proof asks
//!   the account itself (`is_valid_signature`), so multisig accounts, guardians and key rotations
//!   work as the account defines them. The owner's id is the account address; it only appears
//!   inside the proof.
//! - A Solana wallet (Phantom, Solflare, Backpack, a Ledger...) signs the message `0x<digest>`
//!   (64 hex digits) with ed25519. The owner's id is its public key, hashed. NOT USED by the API:
//!   this check takes ~3M Cairo steps, beyond the privacy prover's fixed trace size (2^20 rows).
//!   Solana wallets approve through a derived approval key instead (docs/API.md).
use core::poseidon::poseidon_hash_span;
use starknet::ContractAddress;
use crate::vault::{ISnip6Dispatcher, ISnip6DispatcherTrait};

pub const SOL_OWNER_TAG: felt252 = 'EUTHYNA_SOL_OWNER_V1';
pub const STARKNET_DOMAIN_TYPE_HASH: felt252 = selector!(
    "\"StarknetDomain\"(\"name\":\"shortstring\",\"version\":\"shortstring\",\"chainId\":\"shortstring\",\"revision\":\"shortstring\")",
);
pub const APPROVAL_TYPE_HASH: felt252 = selector!("\"Approval\"(\"digest\":\"felt\")");

/// SNIP-12 (revision 1) hash of `Approval { digest }` for `account` on `chain_id`.
pub fn starknet_wallet_message_hash(account: felt252, digest: felt252, chain_id: felt252) -> felt252 {
    let domain = poseidon_hash_span(
        array![STARKNET_DOMAIN_TYPE_HASH, 'Euthyna', 1, chain_id, 1].span(),
    );
    let message = poseidon_hash_span(array![APPROVAL_TYPE_HASH, digest].span());
    poseidon_hash_span(array!['StarkNet Message', domain, account, message].span())
}

/// The wallet's own signature (any length, as the account defines it) over the typed data.
pub fn verify_starknet_wallet_approval(id: felt252, digest: felt252, signature: Span<felt252>) -> bool {
    let account: ContractAddress = match id.try_into() {
        Some(a) => a,
        None => { return false; },
    };
    let chain_id = starknet::get_tx_info().unbox().chain_id;
    let mut sig = array![];
    for felt in signature {
        sig.append(*felt);
    }
    let answer = ISnip6Dispatcher { contract_address: account }
        .is_valid_signature(starknet_wallet_message_hash(id, digest, chain_id), sig);
    answer == starknet::VALIDATED || answer == 1
}

/// The owner id of an ed25519 public key (its 32 bytes, big-endian as a u256).
pub fn solana_owner_id(public_key: u256) -> felt252 {
    poseidon_hash_span(array![SOL_OWNER_TAG, public_key.low.into(), public_key.high.into()].span())
}

/// `[key_low, key_high, r_low, r_high, s_low, s_high]`: the public key and the 64-byte signature,
/// each 32 bytes read big-endian.
pub fn verify_solana_approval(id: felt252, digest: felt252, signature: Span<felt252>) -> bool {
    if signature.len() != 6 {
        return false;
    }
    let (Some(kl), Some(kh), Some(rl), Some(rh), Some(sl), Some(sh)) = (
        (*signature[0]).try_into(),
        (*signature[1]).try_into(),
        (*signature[2]).try_into(),
        (*signature[3]).try_into(),
        (*signature[4]).try_into(),
        (*signature[5]).try_into(),
    ) else {
        return false;
    };
    let key = u256 { low: kl, high: kh };
    if solana_owner_id(key) != id {
        return false;
    }
    let text = crate::email::approval_subject_hex(digest);
    let mut msg = array![];
    for i in 0..text.len() {
        msg.append(text.at(i).unwrap());
    }
    alexandria_math::ed25519::verify_signature(
        msg.span(), array![u256 { low: rl, high: rh }, u256 { low: sl, high: sh }].span(), key,
    )
}
