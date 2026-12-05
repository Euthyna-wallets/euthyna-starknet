//! Virtual Starknet OS helpers (SNIP-36 proof facts), mirroring the pattern of
//! `starkware-libs/starknet-privacy` (`privacy::utils`, `Privacy::validate_proof`).
//!
//! A virtual transaction executes off chain against a recent block and is proven; its L2->L1
//! messages are exposed to the real transaction as `tx_info.proof_facts.message_to_l1_hashes`.
use core::num::traits::Zero;
use core::poseidon::poseidon_hash_span;
use starknet::syscalls::{get_class_hash_at_syscall, get_execution_info_v3_syscall};
use starknet::{ContractAddress, SyscallResultTrait};

pub const VIRTUAL_SNOS: felt252 = 'VIRTUAL_SNOS';
pub const VIRTUAL_SNOS0: felt252 = 'VIRTUAL_SNOS0';
pub const TX_V3: felt252 = 3;
pub const ESTIMATION_BASE_TX_VERSION: felt252 = 0x100000000000000000000000000000000;

pub mod errors {
    pub const NON_ZERO_CALLER: felt252 = 'NON_ZERO_CALLER';
    pub const INVALID_TX_VERSION: felt252 = 'INVALID_TX_VERSION';
    pub const NON_ZERO_TIP: felt252 = 'NON_ZERO_TIP';
    pub const NON_ZERO_RESOURCE_PRICE: felt252 = 'NON_ZERO_RESOURCE_PRICE';
    pub const EMPTY_PROOF_FACTS: felt252 = 'EMPTY_PROOF_FACTS';
    pub const PROOF_FACTS_DESERIALIZE_ERROR: felt252 = 'PROOF_FACTS_DESERIALIZE_ERROR';
    pub const INVALID_PROOF_FACTS: felt252 = 'INVALID_PROOF_FACTS';
    pub const INVALID_PROGRAM_VARIANT: felt252 = 'INVALID_PROGRAM_VARIANT';
    pub const INVALID_OS_OUTPUT_VERSION: felt252 = 'INVALID_OS_OUTPUT_VERSION';
    pub const INVALID_BASE_BLOCK_NUMBER: felt252 = 'INVALID_BASE_BLOCK_NUMBER';
    pub const PROOF_EXPIRED: felt252 = 'PROOF_EXPIRED';
    pub const INVALID_PROOF_MSG: felt252 = 'INVALID_PROOF_MSG';
}

#[derive(Drop, Serde, Debug, Copy)]
pub struct ProofFacts {
    pub proof_version: felt252,
    pub program_variant: felt252,
    pub virtual_program_hash: felt252,
    pub starknet_os_output_version: felt252,
    pub base_block_number: u64,
    pub base_block_hash: felt252,
    pub starknet_os_config_hash: felt252,
    pub message_to_l1_hashes: Span<felt252>,
}

/// The call must come from the OS (an account entry point) in a V3 transaction with zero fees:
/// this contract only acts as the "account" of a virtual transaction, never of a real one.
pub fn assert_virtual_account_call() {
    let info = get_execution_info_v3_syscall().unwrap_syscall();
    assert(info.caller_address.is_zero(), errors::NON_ZERO_CALLER);
    let tx_info = info.tx_info;
    assert(
        tx_info.version == TX_V3 || tx_info.version == ESTIMATION_BASE_TX_VERSION + TX_V3,
        errors::INVALID_TX_VERSION,
    );
    assert(tx_info.tip.is_zero(), errors::NON_ZERO_TIP);
    for resource_bounds in tx_info.resource_bounds {
        assert(resource_bounds.max_price_per_unit.is_zero(), errors::NON_ZERO_RESOURCE_PRICE);
    }
}

/// L2->L1 message payload bound to the code that produced it: `[class_hash, ...body]`.
pub fn message_payload(contract_address: ContractAddress, body: Span<felt252>) -> Array<felt252> {
    let class_hash = get_class_hash_at_syscall(contract_address).unwrap_syscall();
    let mut payload = array![class_hash.into()];
    payload.append_span(body);
    payload
}

/// Hash of an L2->L1 message from `from_address` to address 0, as the OS outputs it.
pub fn message_hash(from_address: ContractAddress, payload: Span<felt252>) -> felt252 {
    let mut data: Array<felt252> = array![from_address.into(), Zero::zero()];
    payload.serialize(ref data);
    poseidon_hash_span(data.span())
}

/// Asserts the current (real) transaction carries proof facts of a recent virtual execution whose
/// only L2->L1 message is `expected_message_hash`.
pub fn assert_proven_message(expected_message_hash: felt252, proof_validity_blocks: u64) {
    let info = get_execution_info_v3_syscall().unwrap_syscall();
    let mut proof_facts_span = info.tx_info.proof_facts;
    assert(!proof_facts_span.is_empty(), errors::EMPTY_PROOF_FACTS);
    let proof_facts: ProofFacts = Serde::deserialize(ref proof_facts_span)
        .expect(errors::PROOF_FACTS_DESERIALIZE_ERROR);
    assert(proof_facts_span.is_empty(), errors::INVALID_PROOF_FACTS);
    assert(proof_facts.program_variant == VIRTUAL_SNOS, errors::INVALID_PROGRAM_VARIANT);
    assert(
        proof_facts.starknet_os_output_version == VIRTUAL_SNOS0, errors::INVALID_OS_OUTPUT_VERSION,
    );
    let current_block_number = info.block_info.block_number;
    assert(proof_facts.base_block_number < current_block_number, errors::INVALID_BASE_BLOCK_NUMBER);
    assert(
        current_block_number <= proof_facts.base_block_number + proof_validity_blocks,
        errors::PROOF_EXPIRED,
    );
    assert(
        proof_facts.message_to_l1_hashes == [expected_message_hash].span(),
        errors::INVALID_PROOF_MSG,
    );
}
