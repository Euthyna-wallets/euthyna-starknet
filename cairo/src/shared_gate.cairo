//! Shared role gate: hidden rules for every vault's roles (AI agents, employees), proven in
//! batches by a bundler.
//!
//! Like an ERC-4337 bundler, the Euthyna relayer collects role requests from many vaults, checks
//! them, proves them together in ONE virtual execution (`authorize_batch`) and publishes them in
//! ONE transaction (`publish_batch`): the proof and its publication are paid once per batch.
//!
//! - Each role belongs to the vault that registered it; only that vault manages it.
//! - Each request is checked as in `RoleGate`: agent signature, hidden policy against its
//!   commitment, transaction rules, Ethereum-state conditions, private rolling budget. A budget
//!   note created earlier in the same batch can be spent later in it (several payments of one
//!   role).
//! - The batch emits one L2->L1 message listing, per request: role, vault, wallet, chain, policy
//!   commitment, budget epoch, transaction hash, budget nullifier, new budget note. Policies and
//!   budget states never appear.
//! - Each role signs with one wallet per chain, `chain_path(role path, chain)` (see `vault_hub`).
//! - `publish_batch` checks the proof carries that message, that every role still has the proven
//!   policy and epoch, consumes the budget notes in order, then asks the hub to sign each hash with
//!   the role's vault wallet.
use starknet::ContractAddress;
use starknet::account::Call;
use crate::eth_tx::Eip1559Tx;
use crate::gate_policy::GatePolicy;
use crate::role_gate::BudgetWitness;

pub const BATCH_TAG: felt252 = 'EUTHYNA_GATE_BATCH_V2';
pub const ENTRY_LEN: usize = 10;

pub mod errors {
    pub const NOT_A_VAULT: felt252 = 'NOT_A_VAULT';
    pub const NOT_ROLE_VAULT: felt252 = 'NOT_ROLE_VAULT';
    pub const ROLE_EXISTS: felt252 = 'ROLE_EXISTS';
    pub const UNKNOWN_ROLE: felt252 = 'UNKNOWN_ROLE';
    pub const BAD_REQUEST: felt252 = 'BAD_REQUEST';
    pub const EMPTY_BATCH: felt252 = 'EMPTY_BATCH';
    pub const STALE_ROLE: felt252 = 'STALE_ROLE';
    pub const BUDGET_NOTE_SPENT: felt252 = 'BUDGET_NOTE_SPENT';
}

#[derive(Serde, Copy, Drop, PartialEq, Debug, starknet::Store)]
pub struct Role {
    pub vault: ContractAddress,
    pub public_key: felt252,
    pub policy_commitment: felt252,
    /// Vault wallet the role may use (MPC derivation "euthyna/<vault>/<path_id>").
    pub path_id: felt252,
    pub budget_epoch: felt252,
    pub active: bool,
}

/// One role request, as the bundler receives it (never published).
#[derive(Serde, Drop)]
pub struct RoleRequest {
    pub role_id: felt252,
    pub tx: Eip1559Tx,
    pub policy: GatePolicy,
    pub witness: BudgetWitness,
    pub state_blocks: Span<u256>,
    pub r: felt252,
    pub s: felt252,
}

/// One published authorization.
#[derive(Serde, Copy, Drop, PartialEq, Debug)]
pub struct BatchEntry {
    pub role_id: felt252,
    pub vault: ContractAddress,
    pub path_id: felt252,
    pub chain_id: u64,
    pub policy_commitment: felt252,
    pub budget_epoch: felt252,
    pub payload_hash: u256,
    pub budget_nullifier: felt252,
    pub new_budget_note: felt252,
}

#[starknet::interface]
pub trait ISharedGate<T> {
    fn get_hub(self: @T) -> ContractAddress;
    fn get_role(self: @T, role_id: felt252) -> Role;
    fn is_budget_note(self: @T, commitment: felt252) -> bool;
    fn is_budget_nullifier(self: @T, nullifier: felt252) -> bool;
    /// Called by a vault (an approved `Action::Call`): the role belongs to that vault.
    fn register_role(
        ref self: T,
        role_id: felt252,
        public_key: felt252,
        policy_commitment: felt252,
        path_id: felt252,
        initial_budget_note: felt252,
    );
    fn set_role_policy(ref self: T, role_id: felt252, policy_commitment: felt252);
    fn set_role_key(ref self: T, role_id: felt252, public_key: felt252);
    fn reset_budget(ref self: T, role_id: felt252, budget_note: felt252);
    fn revoke_role(ref self: T, role_id: felt252);
    /// Real transaction, with the batch proof attached.
    fn publish_batch(ref self: T, entries: Span<BatchEntry>);
}

#[starknet::interface]
pub trait IVirtualBatchAccount<T> {
    fn __validate__(self: @T, calls: Array<Call>) -> felt252;
    fn __execute__(ref self: T, calls: Array<Call>);
}

pub fn batch_message_body(entries: Span<BatchEntry>) -> Array<felt252> {
    let mut body = array![BATCH_TAG, entries.len().into()];
    for entry in entries {
        body.append(*entry.role_id);
        body.append((*entry.vault).into());
        body.append(*entry.path_id);
        body.append((*entry.chain_id).into());
        body.append(*entry.policy_commitment);
        body.append(*entry.budget_epoch);
        body.append((*entry.payload_hash).low.into());
        body.append((*entry.payload_hash).high.into());
        body.append(*entry.budget_nullifier);
        body.append(*entry.new_budget_note);
    }
    body
}

#[starknet::contract(account)]
pub mod SharedGate {
    use core::dict::Felt252Dict;
    use core::ecdsa::check_ecdsa_signature;
    use starknet::account::Call;
    use starknet::storage::{
        Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess,
        StoragePointerWriteAccess,
    };
    use starknet::syscalls::send_message_to_l1_syscall;
    use starknet::{
        ContractAddress, SyscallResultTrait, VALIDATED, get_block_timestamp, get_caller_address,
        get_contract_address, get_tx_info,
    };
    use crate::eth_tx::signing_hash;
    use crate::fact_registry::{
        BlockHeaderField, IEvmFactRegistryDispatcher, IEvmFactRegistryDispatcherTrait,
    };
    use crate::gate_policy::{EthStateCondition, check_eth_tx, gate_policy_commitment};
    use crate::role_gate::{
        agent_request_hash, budget_note_commitment, budget_nullifier, next_budget_note,
    };
    use crate::vault_hub::{IVaultHubDispatcher, IVaultHubDispatcherTrait};
    use crate::virtual_os::{
        assert_proven_message, assert_virtual_account_call, message_hash, message_payload,
    };
    use super::{BatchEntry, Role, RoleRequest, batch_message_body, errors};

    #[storage]
    struct Storage {
        hub: ContractAddress,
        fact_registry: ContractAddress,
        proof_validity_blocks: u64,
        roles: Map<felt252, Role>,
        budget_notes: Map<felt252, bool>,
        budget_nullifiers: Map<felt252, bool>,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    pub enum Event {
        RoleRegistered: RoleRegistered,
        RoleUpdated: RoleUpdated,
        BatchPublished: BatchPublished,
    }

    #[derive(Drop, starknet::Event)]
    pub struct RoleRegistered {
        #[key]
        pub role_id: felt252,
        #[key]
        pub vault: ContractAddress,
    }

    #[derive(Drop, starknet::Event)]
    pub struct RoleUpdated {
        #[key]
        pub role_id: felt252,
    }

    #[derive(Drop, starknet::Event)]
    pub struct BatchPublished {
        pub size: u32,
    }

    #[constructor]
    fn constructor(
        ref self: ContractState,
        hub: ContractAddress,
        proof_validity_blocks: u64,
        fact_registry: ContractAddress,
    ) {
        self.hub.write(hub);
        self.proof_validity_blocks.write(proof_validity_blocks);
        self.fact_registry.write(fact_registry);
    }

    #[abi(embed_v0)]
    impl SharedGateImpl of super::ISharedGate<ContractState> {
        fn get_hub(self: @ContractState) -> ContractAddress {
            self.hub.read()
        }

        fn get_role(self: @ContractState, role_id: felt252) -> Role {
            self.roles.read(role_id)
        }

        fn is_budget_note(self: @ContractState, commitment: felt252) -> bool {
            self.budget_notes.read(commitment)
        }

        fn is_budget_nullifier(self: @ContractState, nullifier: felt252) -> bool {
            self.budget_nullifiers.read(nullifier)
        }

        fn register_role(
            ref self: ContractState,
            role_id: felt252,
            public_key: felt252,
            policy_commitment: felt252,
            path_id: felt252,
            initial_budget_note: felt252,
        ) {
            let vault = get_caller_address();
            assert(
                IVaultHubDispatcher { contract_address: self.hub.read() }.is_vault(vault),
                errors::NOT_A_VAULT,
            );
            assert(self.roles.read(role_id).public_key == 0, errors::ROLE_EXISTS);
            assert(public_key != 0, errors::BAD_REQUEST);
            self
                .roles
                .write(
                    role_id,
                    Role {
                        vault,
                        public_key,
                        policy_commitment,
                        path_id,
                        budget_epoch: 0,
                        active: true,
                    },
                );
            self.budget_notes.write(initial_budget_note, true);
            self.emit(RoleRegistered { role_id, vault });
        }

        fn set_role_policy(ref self: ContractState, role_id: felt252, policy_commitment: felt252) {
            let mut role = self.owned_role(role_id);
            role.policy_commitment = policy_commitment;
            self.roles.write(role_id, role);
            self.emit(RoleUpdated { role_id });
        }

        fn set_role_key(ref self: ContractState, role_id: felt252, public_key: felt252) {
            assert(public_key != 0, errors::BAD_REQUEST);
            let mut role = self.owned_role(role_id);
            role.public_key = public_key;
            self.roles.write(role_id, role);
            self.emit(RoleUpdated { role_id });
        }

        fn reset_budget(ref self: ContractState, role_id: felt252, budget_note: felt252) {
            let mut role = self.owned_role(role_id);
            role.budget_epoch += 1;
            self.roles.write(role_id, role);
            self.budget_notes.write(budget_note, true);
            self.emit(RoleUpdated { role_id });
        }

        fn revoke_role(ref self: ContractState, role_id: felt252) {
            let mut role = self.owned_role(role_id);
            role.active = false;
            self.roles.write(role_id, role);
            self.emit(RoleUpdated { role_id });
        }

        fn publish_batch(ref self: ContractState, entries: Span<BatchEntry>) {
            assert(!entries.is_empty(), errors::EMPTY_BATCH);
            let this = get_contract_address();
            let payload = message_payload(this, batch_message_body(entries).span());
            assert_proven_message(
                message_hash(this, payload.span()), self.proof_validity_blocks.read(),
            );
            let hub = IVaultHubDispatcher { contract_address: self.hub.read() };
            for entry in entries {
                // Only for the role as proven: a rotated policy, a reset budget or a revocation
                // since the proof voids it.
                let role = self.roles.read(*entry.role_id);
                assert(
                    role.active
                        && role.vault == *entry.vault
                        && role.path_id == *entry.path_id
                        && role.policy_commitment == *entry.policy_commitment
                        && role.budget_epoch == *entry.budget_epoch,
                    errors::STALE_ROLE,
                );
                if *entry.budget_nullifier != 0 {
                    assert(
                        !self.budget_nullifiers.read(*entry.budget_nullifier),
                        errors::BUDGET_NOTE_SPENT,
                    );
                    self.budget_nullifiers.write(*entry.budget_nullifier, true);
                    self.budget_notes.write(*entry.new_budget_note, true);
                }
                // The hub refuses a hash already requested for that vault wallet (no replay).
                hub
                    .request_shared_signature(
                        *entry.vault, *entry.path_id, (*entry.chain_id).into(), *entry.payload_hash,
                    );
            }
            self.emit(BatchPublished { size: entries.len() });
        }
    }

    /// Virtual transaction entry points (zero-fee, proven off chain, never accepted on chain).
    #[abi(embed_v0)]
    impl VirtualBatchImpl of super::IVirtualBatchAccount<ContractState> {
        fn __validate__(self: @ContractState, calls: Array<Call>) -> felt252 {
            assert_virtual_account_call();
            VALIDATED
        }

        /// `calls = [Call { to: gate, selector: "authorize_batch", calldata: Span<RoleRequest> }]`
        fn __execute__(ref self: ContractState, calls: Array<Call>) {
            assert_virtual_account_call();
            assert(calls.len() == 1, errors::BAD_REQUEST);
            let call = calls[0];
            let this = get_contract_address();
            assert(*call.to == this, errors::BAD_REQUEST);
            assert(*call.selector == selector!("authorize_batch"), errors::BAD_REQUEST);
            let mut calldata = *call.calldata;
            let requests = Serde::<Span<RoleRequest>>::deserialize(ref calldata)
                .expect(errors::BAD_REQUEST);
            assert(calldata.is_empty() && !requests.is_empty(), errors::BAD_REQUEST);

            let chain_id = get_tx_info().chain_id;
            let now = get_block_timestamp();
            // Budget notes created / spent earlier in this batch.
            let mut new_notes: Felt252Dict<bool> = Default::default();
            let mut spent: Felt252Dict<bool> = Default::default();
            let mut entries: Array<BatchEntry> = array![];
            for request in requests {
                let role = self.roles.read(*request.role_id);
                assert(role.active, errors::UNKNOWN_ROLE);
                let payload_hash = signing_hash(request.tx);
                let request_hash = agent_request_hash(
                    chain_id, this, *request.role_id, payload_hash,
                );
                assert(
                    check_ecdsa_signature(request_hash, role.public_key, *request.r, *request.s),
                    errors::BAD_REQUEST,
                );
                assert(
                    gate_policy_commitment(request.policy) == role.policy_commitment,
                    errors::BAD_REQUEST,
                );
                let amount = check_eth_tx(request.policy, request.tx, now);
                self.check_conditions(*request.policy.conditions, *request.state_blocks, now);
                let (nullifier, new_note) = if *request.policy.budget.period == 0 {
                    (0, 0)
                } else {
                    let witness = request.witness;
                    let current = budget_note_commitment(
                        this, *request.role_id, role.budget_epoch, witness.note,
                    );
                    assert(
                        self.budget_notes.read(current) || new_notes.get(current),
                        crate::role_gate::errors::UNKNOWN_BUDGET_NOTE,
                    );
                    let nullifier = budget_nullifier(this, *request.role_id, *witness.note.salt);
                    assert(
                        !self.budget_nullifiers.read(nullifier) && !spent.get(nullifier),
                        errors::BUDGET_NOTE_SPENT,
                    );
                    spent.insert(nullifier, true);
                    let next = next_budget_note(
                        witness.note,
                        *request.policy.budget.period,
                        *request.policy.budget.limit,
                        amount,
                        now,
                        *witness.new_salt,
                    );
                    let new_note = budget_note_commitment(
                        this, *request.role_id, role.budget_epoch, @next,
                    );
                    new_notes.insert(new_note, true);
                    (nullifier, new_note)
                };
                entries
                    .append(
                        BatchEntry {
                            role_id: *request.role_id,
                            vault: role.vault,
                            path_id: role.path_id,
                            chain_id: *request.tx.chain_id,
                            policy_commitment: role.policy_commitment,
                            budget_epoch: role.budget_epoch,
                            payload_hash,
                            budget_nullifier: nullifier,
                            new_budget_note: new_note,
                        },
                    );
            }
            let payload = message_payload(this, batch_message_body(entries.span()).span());
            send_message_to_l1_syscall(to_address: 0, payload: payload.span()).unwrap_syscall();
        }
    }

    #[generate_trait]
    impl InternalImpl of InternalTrait {
        fn owned_role(self: @ContractState, role_id: felt252) -> Role {
            let role = self.roles.read(role_id);
            assert(role.public_key != 0, errors::UNKNOWN_ROLE);
            assert(get_caller_address() == role.vault, errors::NOT_ROLE_VAULT);
            role
        }

        fn check_conditions(
            self: @ContractState, conditions: Span<EthStateCondition>, blocks: Span<u256>, now: u64,
        ) {
            assert(conditions.len() == blocks.len(), errors::BAD_REQUEST);
            if conditions.is_empty() {
                return;
            }
            let registry = IEvmFactRegistryDispatcher {
                contract_address: self.fact_registry.read(),
            };
            let mut i = 0;
            while i != conditions.len() {
                let condition = *conditions[i];
                let block = *blocks[i];
                let value = registry
                    .storageSlotSafe(condition.chain_id, block, condition.account, condition.slot)
                    .expect(crate::role_gate::errors::ETH_STATE_NOT_PROVEN);
                assert(
                    condition.min_value <= value && value <= condition.max_value,
                    crate::role_gate::errors::ETH_STATE_CONDITION,
                );
                let timestamp = registry
                    .headerFieldSafe(condition.chain_id, block, BlockHeaderField::TIMESTAMP)
                    .expect(crate::role_gate::errors::ETH_STATE_NOT_PROVEN);
                assert(
                    now.into() <= timestamp + condition.max_age.into(),
                    crate::role_gate::errors::ETH_STATE_TOO_OLD,
                );
                i += 1;
            }
        }
    }
}
