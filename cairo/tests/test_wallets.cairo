// Starknet and Solana wallet owners. Vectors from client/scripts/wallet_vectors.mjs (starknet.js
// typed data, @noble/curves ed25519).
use snforge_std::{ContractClassTrait, DeclareResultTrait, declare, start_cheat_chain_id_global};
use euthyna_starknet::vault::{Owner, SIGNER_SOLANA, SIGNER_STARKNET_WALLET, is_valid_signer_signature};
use euthyna_starknet::wallets::{solana_owner_id, starknet_wallet_message_hash, verify_solana_approval};

const DIGEST: felt252 = 0x1234abcd;
const ACCOUNT: felt252 = 0x5ca1ab1e;
const SOL_ID: felt252 = 0x29b6b077fc1d15f3f908c68eaad2f3f157b40fc9c31b75d19c0b751db2dbd89;

fn sol_sig() -> Array<felt252> {
    array![0xd0224ab71a016baf8520a332c9778737, 0xd04ab232742bb4ab3a1368bd4615e4e6, 0x3d1067c8bf45d23c644c0f32e55ca45, 0x3d60f37d62c65310359f45bc27d0f8d3, 0x20c269d93b71131dede95b4068c6e605, 0x887a308e80c1ce58a391d0379340d3df]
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
