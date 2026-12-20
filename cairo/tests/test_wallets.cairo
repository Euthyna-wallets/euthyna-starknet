// Starknet and Solana wallet owners. Vectors from client/scripts/wallet_vectors.mjs (starknet.js
// typed data, @noble/curves ed25519).
use snforge_std::{ContractClassTrait, DeclareResultTrait, declare, start_cheat_chain_id_global};
use euthyna_starknet::vault::{Owner, SIGNER_SOLANA, SIGNER_STARKNET_WALLET, is_valid_signer_signature};
use euthyna_starknet::wallets::{solana_owner_id, starknet_wallet_message_hash, verify_solana_approval};

const DIGEST: felt252 = 0x1234abcd;
const ACCOUNT: felt252 = 0x5ca1ab1e;
const SOL_ID: felt252 = 0x6ad4a1f3d0cdff44362c0d038c97f6b58e5de6d6f6335878352cd6fdddf7763;

fn sol_sig() -> Array<felt252> {
    array![0xe6e41546bd68133aabb42b7432b24ad0, 0x378777c932a32085af6b011ab74a22d0, 0xa05d04dcc4e14d0b58473b7c722913aa, 0x4dd66d0ad6c644dd62f5613f3b6644e7, 0xd3f8d027bc459f351053c6627df3603d, 0x45ca552ef3c044c6235df48b7c06d103, 0xdfd3409337d091a358cec1808e307a88, 0x5e6c668405be9ed1d13713bd969c220]
}

#[test]
fn typed_data_hash_matches_starknet_js() {
    assert_eq!(starknet_wallet_message_hash(ACCOUNT, DIGEST, 'SN_SEPOLIA'), 0x293aac3fcf05d1ef6598df9bada0fe16b085d9042e58821738bb0ab2f52da7a);
}

#[test]
fn a_starknet_wallet_approves_through_its_account() {
    start_cheat_chain_id_global('SN_SEPOLIA');
    let class = declare("TestStarkAccount").unwrap().contract_class();
    class.deploy_at(@array![0x2202275e27873286b71dae62930bbf6420d2e933bbc7cb08e09019e7218ad9c], ACCOUNT.try_into().unwrap()).unwrap();
    let owner = Owner { kind: SIGNER_STARKNET_WALLET, id: ACCOUNT };
    let sig = array![0x623c903742e158aa569ae8667fef04f0711fbb64f7221e41d94068a046e7e72, 0x58015866d9fc19e9018c68d8af99edcb6acdf2faa9cfbd5abf5b4aa05a2e229];
    assert!(is_valid_signer_signature(owner, DIGEST, sig.span()));
    assert!(!is_valid_signer_signature(owner, DIGEST + 1, sig.span()));
    start_cheat_chain_id_global('SN_MAIN');
    assert!(!is_valid_signer_signature(owner, DIGEST, sig.span()));
}

#[test]
fn a_solana_wallet_approves() {
    let s = sol_sig();
    assert_eq!(solana_owner_id(u256 { low: (*s[0]).try_into().unwrap(), high: (*s[1]).try_into().unwrap() }), SOL_ID);
    assert!(is_valid_signer_signature(Owner { kind: SIGNER_SOLANA, id: SOL_ID }, DIGEST, s.span()));
}

#[test]
fn another_digest_or_key_is_refused_on_solana() {
    assert!(!verify_solana_approval(SOL_ID, DIGEST + 1, sol_sig().span()));
    assert!(!verify_solana_approval(SOL_ID + 1, DIGEST, sol_sig().span()));
}
