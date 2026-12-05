//! Agent account for the STRK20 privacy pool with a hidden role policy.
//!
//! Who signs what:
//! - Agent (Stark key, kept by nia-edge): private pool operations, through
//!   `is_custom_signature_valid`, only within the hidden policy. On the public path the agent may
//!   only `approve` the pool (to fund deposits).
//! - Owner (secp256k1 key, the NEAR MPC address derived for the Euthyna vault): anything, including
//!   `set_policy_commitment` / `set_agent_public_key` (self-calls).
//! - Vault (the Euthyna vault on Starknet): same rights as the owner, by approving the exact hash
//!   through its multisig (`Action::ApproveHash`); signature `[2]`.
//!
//! Security note: the pool falls back to `is_valid_signature` when custom validation fails
//! (`privacy::utils::assert_valid_signature`, cases II/III). `is_valid_signature` therefore accepts
//! ONLY the owner, otherwise the agent could bypass the policy.
use starknet::account::Call;
use starknet::{ContractAddress, EthAddress};

pub const ROLE_SIG_TAG: felt252 = 'EUTHYNA_ROLE_SIG_V1';
/// `selector!("is_custom_signature_valid")`, the SRC5 id the pool checks
/// (`privacy::utils::ICUSTOM_SIGNATURE_VALIDATION_ID`).
pub const ICUSTOM_SIGNATURE_VALIDATION_ID: felt252 = selector!("is_custom_signature_valid");
/// SNIP-6 / SRC5 interface ids (OpenZeppelin Contracts for Cairo).
pub const ISRC6_ID: felt252 = 0x2ceccef7f994940b3962a6c67e0ba4fcd37df7d131417c604f91e03caecc1cd;
pub const ISRC5_ID: felt252 = 0x3f918d17e5ee77373b56385708f855659a07f75997f365cf87748628532a055;
/// Signature kinds on the public (`__validate__`) path.
pub const SIG_KIND_AGENT: felt252 = 0;
pub const SIG_KIND_OWNER: felt252 = 1;
pub const SIG_KIND_VAULT: felt252 = 2;

pub mod errors {
    pub const INVALID_CALLER: felt252 = 'INVALID_CALLER';
    pub const INVALID_TX_VERSION: felt252 = 'INVALID_TX_VERSION';
    pub const INVALID_SIGNATURE: felt252 = 'INVALID_SIGNATURE';
    pub const AGENT_CALL_FORBIDDEN: felt252 = 'AGENT_CALL_FORBIDDEN';
    pub const ONLY_SELF: felt252 = 'ONLY_SELF';
    pub const NOT_POOL_CALL: felt252 = 'NOT_POOL_CALL';
    pub const WRONG_USER: felt252 = 'WRONG_USER';
    pub const BAD_CALLDATA: felt252 = 'BAD_CALLDATA';
    pub const BAD_POLICY: felt252 = 'BAD_POLICY';
    pub const COMMITMENT_MISMATCH: felt252 = 'COMMITMENT_MISMATCH';
}

#[starknet::interface]
pub trait IPrivateRoleAccount<T> {
    fn get_pool(self: @T) -> ContractAddress;
    fn get_owner(self: @T) -> EthAddress;
    fn get_vault(self: @T) -> ContractAddress;
    fn get_agent_public_key(self: @T) -> felt252;
    fn get_policy_commitment(self: @T) -> felt252;
    fn set_policy_commitment(ref self: T, policy_commitment: felt252);
    fn set_agent_public_key(ref self: T, agent_public_key: felt252);
}

#[starknet::interface]
pub trait ICustomSignatureValidation<T> {
    fn is_custom_signature_valid(
        self: @T, calls: Span<Call>, additional_data: Span<felt252>, signature: Span<felt252>,
    ) -> felt252;
}

#[starknet::interface]
pub trait IAccount<T> {
    fn __validate__(self: @T, calls: Array<Call>) -> felt252;
    fn __execute__(ref self: T, calls: Array<Call>);
    fn is_valid_signature(self: @T, hash: felt252, signature: Array<felt252>) -> felt252;
}

#[starknet::interface]
pub trait ISRC5<T> {
    fn supports_interface(self: @T, interface_id: felt252) -> bool;
}

/// Message the agent signs for a private pool transaction.
pub fn agent_message_hash(
    chain_id: felt252, account: ContractAddress, calls: Span<Call>, additional_data: Span<felt252>,
) -> felt252 {
    let mut calls_data = array![];
    calls.serialize(ref calls_data);
    core::poseidon::poseidon_hash_span(
        array![
            ROLE_SIG_TAG, chain_id, account.into(),
            core::poseidon::poseidon_hash_span(calls_data.span()),
            core::poseidon::poseidon_hash_span(additional_data),
        ]
            .span(),
    )
}

#[starknet::contract(account)]
pub mod PrivateRoleAccount {
    use core::ecdsa::check_ecdsa_signature;
    use core::num::traits::Zero;
    use starknet::account::Call;
    use starknet::secp256_trait::{Signature, signature_from_vrs};
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};
    use starknet::syscalls::call_contract_syscall;
    use starknet::{
        ContractAddress, EthAddress, SyscallResultTrait, VALIDATED, get_block_timestamp,
        get_caller_address, get_contract_address, get_tx_info,
    };
    use crate::policy::{PrivateRolePolicy, check_pool_actions, policy_commitment};
    use crate::pool_types::PoolClientAction;
    use crate::vault::{IEuthynaVaultDispatcher, IEuthynaVaultDispatcherTrait};
    use super::{
        ICUSTOM_SIGNATURE_VALIDATION_ID, ISRC5_ID, ISRC6_ID, SIG_KIND_AGENT, SIG_KIND_OWNER,
        SIG_KIND_VAULT, agent_message_hash, errors,
    };

    const TX_V3: felt252 = 3;
    const ESTIMATION_BASE_TX_VERSION: felt252 = 0x100000000000000000000000000000000;

    #[storage]
    struct Storage {
        pool: ContractAddress,
        owner: EthAddress,
        vault: ContractAddress,
        agent_public_key: felt252,
        policy_commitment: felt252,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    pub enum Event {
        PolicyCommitmentSet: PolicyCommitmentSet,
        AgentPublicKeySet: AgentPublicKeySet,
    }

    #[derive(Drop, starknet::Event)]
    pub struct PolicyCommitmentSet {
        pub policy_commitment: felt252,
    }

    #[derive(Drop, starknet::Event)]
    pub struct AgentPublicKeySet {
        pub agent_public_key: felt252,
    }

    #[constructor]
    fn constructor(
        ref self: ContractState,
        pool: ContractAddress,
        owner: EthAddress,
        agent_public_key: felt252,
        policy_commitment: felt252,
        vault: ContractAddress,
    ) {
        self.pool.write(pool);
        self.owner.write(owner);
        self.vault.write(vault);
        self.agent_public_key.write(agent_public_key);
        self.policy_commitment.write(policy_commitment);
    }

    #[abi(embed_v0)]
    impl PrivateRoleAccountImpl of super::IPrivateRoleAccount<ContractState> {
        fn get_pool(self: @ContractState) -> ContractAddress {
            self.pool.read()
        }

        fn get_owner(self: @ContractState) -> EthAddress {
            self.owner.read()
        }

        fn get_vault(self: @ContractState) -> ContractAddress {
            self.vault.read()
        }

        fn get_agent_public_key(self: @ContractState) -> felt252 {
            self.agent_public_key.read()
        }

        fn get_policy_commitment(self: @ContractState) -> felt252 {
            self.policy_commitment.read()
        }

        fn set_policy_commitment(ref self: ContractState, policy_commitment: felt252) {
            self.assert_only_self();
            self.policy_commitment.write(policy_commitment);
            self.emit(PolicyCommitmentSet { policy_commitment });
        }

        fn set_agent_public_key(ref self: ContractState, agent_public_key: felt252) {
            self.assert_only_self();
            self.agent_public_key.write(agent_public_key);
            self.emit(AgentPublicKeySet { agent_public_key });
        }
    }

    #[abi(embed_v0)]
    impl CustomSignatureValidationImpl of super::ICustomSignatureValidation<ContractState> {
        /// Called by the privacy pool inside the virtual (proven) execution.
        /// `signature = [r, s, ...serialized PrivateRolePolicy]`.
        fn is_custom_signature_valid(
            self: @ContractState,
            calls: Span<Call>,
            additional_data: Span<felt252>,
            signature: Span<felt252>,
        ) -> felt252 {
            // 1. Exactly one `compile_actions` call to our pool, for this account.
            assert(calls.len() == 1, errors::NOT_POOL_CALL);
            let call = calls[0];
            assert(*call.to == self.pool.read(), errors::NOT_POOL_CALL);
            assert(*call.selector == selector!("compile_actions"), errors::NOT_POOL_CALL);
            let mut calldata = *call.calldata;
            let (user_addr, _user_private_key, actions) = Serde::<
                (ContractAddress, felt252, Span<PoolClientAction>),
            >::deserialize(ref calldata)
                .expect(errors::BAD_CALLDATA);
            assert(calldata.is_empty(), errors::BAD_CALLDATA);
            let this = get_contract_address();
            assert(user_addr == this, errors::WRONG_USER);

            // 2. Agent signature.
            let mut signature = signature;
            let r = *signature.pop_front().expect(errors::INVALID_SIGNATURE);
            let s = *signature.pop_front().expect(errors::INVALID_SIGNATURE);
            let hash = agent_message_hash(get_tx_info().chain_id, this, calls, additional_data);
            assert(
                check_ecdsa_signature(hash, self.agent_public_key.read(), r, s),
                errors::INVALID_SIGNATURE,
            );

            // 3. Hidden policy matches the stored commitment.
            let policy: PrivateRolePolicy = Serde::deserialize(ref signature)
                .expect(errors::BAD_POLICY);
            assert(signature.is_empty(), errors::BAD_POLICY);
            assert(
                policy_commitment(@policy) == self.policy_commitment.read(),
                errors::COMMITMENT_MISMATCH,
            );

            // 4. Every action respects the policy.
            check_pool_actions(@policy, this, actions, get_block_timestamp());
            VALIDATED
        }
    }

    #[abi(embed_v0)]
    impl AccountImpl of super::IAccount<ContractState> {
        fn __validate__(self: @ContractState, calls: Array<Call>) -> felt252 {
            let tx_info = get_tx_info().unbox();
            let mut signature = tx_info.signature;
            let kind = *signature.pop_front().expect(errors::INVALID_SIGNATURE);
            if kind == SIG_KIND_OWNER || kind == SIG_KIND_VAULT {
                assert(
                    self.is_owner_signature(tx_info.transaction_hash, kind, signature),
                    errors::INVALID_SIGNATURE,
                );
                return VALIDATED;
            }
            assert(kind == SIG_KIND_AGENT, errors::INVALID_SIGNATURE);
            assert(signature.len() == 2, errors::INVALID_SIGNATURE);
            assert(
                check_ecdsa_signature(
                    tx_info.transaction_hash,
                    self.agent_public_key.read(),
                    *signature[0],
                    *signature[1],
                ),
                errors::INVALID_SIGNATURE,
            );
            // Public path for the agent: only `approve(pool, amount)` on a token.
            let pool: felt252 = self.pool.read().into();
            for call in calls.span() {
                assert(*call.selector == selector!("approve"), errors::AGENT_CALL_FORBIDDEN);
                assert(
                    call.calldata.len() == 3 && *call.calldata[0] == pool,
                    errors::AGENT_CALL_FORBIDDEN,
                );
            }
            VALIDATED
        }

        fn __execute__(ref self: ContractState, calls: Array<Call>) {
            assert(get_caller_address().is_zero(), errors::INVALID_CALLER);
            let version = get_tx_info().version;
            assert(
                version == TX_V3 || version == ESTIMATION_BASE_TX_VERSION + TX_V3,
                errors::INVALID_TX_VERSION,
            );
            for call in calls.span() {
                call_contract_syscall(*call.to, *call.selector, *call.calldata).unwrap_syscall();
            }
        }

        /// SNIP-6: owner only (see module note).
        fn is_valid_signature(
            self: @ContractState, hash: felt252, signature: Array<felt252>,
        ) -> felt252 {
            let mut signature = signature.span();
            match signature.pop_front() {
                Some(kind) => if self.is_owner_signature(hash, *kind, signature) {
                    VALIDATED
                } else {
                    0
                },
                None => 0,
            }
        }
    }

    #[abi(embed_v0)]
    impl SRC5Impl of super::ISRC5<ContractState> {
        fn supports_interface(self: @ContractState, interface_id: felt252) -> bool {
            interface_id == ISRC5_ID
                || interface_id == ISRC6_ID
                || interface_id == ICUSTOM_SIGNATURE_VALIDATION_ID
        }
    }

    #[generate_trait]
    impl InternalImpl of InternalTrait {
        fn assert_only_self(self: @ContractState) {
            assert(get_caller_address() == get_contract_address(), errors::ONLY_SELF);
        }

        /// `signature = [r_low, r_high, s_low, s_high, y_parity]`, secp256k1 over `hash` (as u256,
        /// big-endian 32 bytes), from the owner's Ethereum address.
        /// Vault: `signature = []`, the vault multisig approved `hash` for this account.
        fn is_owner_signature(
            self: @ContractState, hash: felt252, kind: felt252, signature: Span<felt252>,
        ) -> bool {
            if kind == SIG_KIND_VAULT {
                let vault = self.vault.read();
                return signature.is_empty()
                    && vault.is_non_zero()
                    && IEuthynaVaultDispatcher { contract_address: vault }
                        .is_hash_approved(get_contract_address(), hash);
            }
            if kind != SIG_KIND_OWNER || signature.len() != 5 {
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
            let y_parity = *signature[4];
            if y_parity != 0 && y_parity != 1 {
                return false;
            }
            let sig: Signature = signature_from_vrs(
                v: (y_parity + 27).try_into().unwrap(),
                r: u256 { low: r_low, high: r_high },
                s: u256 { low: s_low, high: s_high },
            );
            is_eth_signature_valid(hash.into(), sig, self.owner.read())
        }
    }

    fn is_eth_signature_valid(
        msg_hash: u256, signature: Signature, eth_address: EthAddress,
    ) -> bool {
        starknet::eth_signature::is_eth_signature_valid(msg_hash, signature, eth_address).is_ok()
    }
}
