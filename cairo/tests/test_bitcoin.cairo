// Bitcoin owners: a BIP-137 signature made by client/bitcoin_owner.mjs (key 0x11…11, address
// 1Q1pE5vPGEEMqRcVRMbtBK842Y6Pzo6nK9) over the digest 0x1234abcd.
use euthyna_starknet::bitcoin::{bitcoin_message_hash, verify_bitcoin_approval};
use euthyna_starknet::vault::{Owner, SIGNER_BITCOIN, is_valid_signer_signature};

const ID: felt252 = 0x74b39675466e702f103a951dcb9d2f1d0c1b318d43dfd0c9f24a7800e4c9c41;
const DIGEST: felt252 = 0x1234abcd;

fn sig() -> Array<felt252> {
    array![
        0xaa79da28dcf2bba3b2146b2580ef9e9c, 0x93ed9952c45683e7316aeed8a65736ae,
        0xea5ce3dbc02381b8e97cc39f01ec9573, 0x286ddd84a9e7c8e9545e7a49b105c0fd, 0x0,
    ]
}

#[test]
fn message_hash_matches_the_client() {
    assert_eq!(
        bitcoin_message_hash(DIGEST),
        0x1b9e8e62c84fbc323a7cb3690b91713480f72c02b14cea2f7c22bda717faae1f
    );
}

#[test]
fn a_bitcoin_owner_approves() {
    assert!(verify_bitcoin_approval(ID, DIGEST, sig().span()));
    assert!(
        is_valid_signer_signature(Owner { kind: SIGNER_BITCOIN, id: ID }, DIGEST, sig().span())
    );
}

#[test]
fn another_digest_or_key_is_refused() {
    assert!(!verify_bitcoin_approval(ID, DIGEST + 1, sig().span()));
    assert!(!verify_bitcoin_approval(ID + 1, DIGEST, sig().span()));
    let mut bad = sig();
    bad = array![*bad[0], *bad[1], *bad[2], *bad[3], 0x1];
    assert!(!verify_bitcoin_approval(ID, DIGEST, bad.span()));
}
