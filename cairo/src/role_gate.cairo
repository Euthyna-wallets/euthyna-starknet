//! Role gate: hidden-policy check for agents acting on EVM chains, signed by the NEAR MPC.
//!
//! 1. Virtual (proven, off chain): the gate is the "account" of a zero-fee virtual transaction.
//!    `__execute__` receives the agent request (Ethereum tx, hidden policy, budget witness,
//!    Ethereum-state witness, agent signature), checks everything and emits one L2->L1 message:
//!    [class_hash, TAG, agent, path, chain, policy commitment, H, budget nullifier, new budget
//!    note].
//! 2. Real (public): anyone calls `publish` with the proof attached. The gate checks the proof
//!    carries that exact message, consumes the budget note and emits
//!    `Authorized { agent_id, path_id, payload_hash }`.
//! 3. The hub signs `payload_hash` (the EIP-1559 signing hash) with the agent's wallet on the
//!    transaction's chain, `wallet_path(vault, path_id, secp256k1, chain)`: one address on every
//!    EVM chain (`role_tree::wallet_chain`).
//!
//! Legacy: this gate belongs to one vault and its records are public (agent, wallet secret). The
//! shared gate (`shared_gate`) is the private one.
//!
//! Rolling budget: the agent's (window start, amount spent) lives in a private note. On chain
//! there is only a set of note commitments and a set of nullifiers, both random-looking: nobody
//! can tell how much an agent spent or how much is left. A note can be spent once, so concurrent
//! requests from the same note cannot both be published.
use core::poseidon::poseidon_hash_span;
use starknet::ContractAddress;
use starknet::account::Call;

pub const AUTH_TAG: felt252 = 'EUTHYNA_GATE_AUTH_V3';
pub const AGENT_SIG_TAG: felt252 = 'EUTHYNA_GATE_SIG_V1';
pub const BUDGET_NOTE_TAG: felt252 = 'EUTHYNA_BUDGET_NOTE_V1';
pub const BUDGET_NULLIFIER_TAG: felt252 = 'EUTHYNA_BUDGET_NF_V1';

pub mod errors {
    pub const ONLY_ADMIN: felt252 = 'ONLY_ADMIN';
    pub const UNKNOWN_AGENT: felt252 = 'UNKNOWN_AGENT';
    pub const AGENT_EXISTS: felt252 = 'AGENT_EXISTS';
    pub const INVALID_SIGNATURE: felt252 = 'INVALID_SIGNATURE';
    pub const COMMITMENT_MISMATCH: felt252 = 'COMMITMENT_MISMATCH';
    pub const BAD_REQUEST: felt252 = 'BAD_REQUEST';
    pub const ALREADY_PUBLISHED: felt252 = 'ALREADY_PUBLISHED';
    pub const UNKNOWN_BUDGET_NOTE: felt252 = 'UNKNOWN_BUDGET_NOTE';
    pub const BUDGET_NOTE_SPENT: felt252 = 'BUDGET_NOTE_SPENT';
    pub const BUDGET_EXCEEDED: felt252 = 'BUDGET_EXCEEDED';
    pub const ETH_STATE_NOT_PROVEN: felt252 = 'ETH_STATE_NOT_PROVEN';
    pub const ETH_STATE_CONDITION: felt252 = 'ETH_STATE_CONDITION';
    pub const ETH_STATE_TOO_OLD: felt252 = 'ETH_STATE_TOO_OLD';
}

#[derive(Serde, Copy, Drop, PartialEq, Debug, starknet::Store)]
pub struct AgentRecord {
    pub public_key: felt252,
    pub policy_commitment: felt252,
    /// The vault wallet secret the agent signs with (see `role_tree::wallet_path`).
    pub path_id: felt252,
    /// Bumped by `reset_budget`: older budget notes become invalid.
    pub budget_epoch: felt252,
    pub active: bool,
}

/// Private budget state the agent keeps off chain.
#[derive(Serde, Copy, Drop, PartialEq, Debug)]
pub struct BudgetNote {
    pub window_start: u64,
    pub spent: u256,
    pub salt: felt252,
}

/// Witness of a request: current note and the salt of the next one.
#[derive(Serde, Copy, Drop, PartialEq, Debug)]
pub struct BudgetWitness {
    pub note: BudgetNote,
    pub new_salt: felt252,
}

#[starknet::interface]
pub trait IRoleGate<T> {
    fn get_admin(self: @T) -> starknet::ContractAddress;
    fn get_fact_registry(self: @T) -> starknet::ContractAddress;
    /// Vault hub that turns published authorizations into NEAR signature requests (zero: none).
    fn get_hub(self: @T) -> starknet::ContractAddress;
    fn get_agent(self: @T, agent_id: felt252) -> AgentRecord;
    fn is_published(self: @T, payload_hash: u256) -> bool;
    fn is_budget_note(self: @T, commitment: felt252) -> bool;
    fn is_budget_nullifier(self: @T, nullifier: felt252) -> bool;
    fn register_agent(
        ref self: T,
        agent_id: felt252,
        public_key: felt252,
        policy_commitment: felt252,
        path_id: felt252,
        initial_budget_note: felt252,
    );
    fn set_agent_policy(ref self: T, agent_id: felt252, policy_commitment: felt252);
    /// Invalidates every budget note of the agent and registers a new one (new epoch).
    fn reset_budget(ref self: T, agent_id: felt252, budget_note: felt252);
    fn revoke_agent(ref self: T, agent_id: felt252);
    /// Real transaction: publishes an authorization proven by a virtual execution.
    fn publish(
        ref self: T,
        agent_id: felt252,
        chain_id: u64,
        payload_hash: u256,
        budget_nullifier: felt252,
        new_budget_note: felt252,
    );
}

#[starknet::interface]
pub trait IVirtualAccount<T> {
    fn __validate__(self: @T, calls: Array<Call>) -> felt252;
    fn __execute__(ref self: T, calls: Array<Call>);
}

/// Message the agent signs: binds the Ethereum signing hash to this gate and chain.
pub fn agent_request_hash(
    chain_id: felt252, gate: ContractAddress, agent_id: felt252, payload_hash: u256,
) -> felt252 {
    poseidon_hash_span(
        array![
            AGENT_SIG_TAG, chain_id, gate.into(), agent_id, payload_hash.low.into(),
            payload_hash.high.into(),
        ]
            .span(),
    )
}

pub fn budget_note_commitment(
    gate: ContractAddress, agent_id: felt252, epoch: felt252, note: @BudgetNote,
) -> felt252 {
    poseidon_hash_span(
        array![
            BUDGET_NOTE_TAG, gate.into(), agent_id, epoch, (*note.window_start).into(),
            (*note.spent).low.into(), (*note.spent).high.into(), *note.salt,
        ]
            .span(),
    )
}

/// Only the salt (known to the agent) links a nullifier to its note.
pub fn budget_nullifier(gate: ContractAddress, agent_id: felt252, salt: felt252) -> felt252 {
    poseidon_hash_span(array![BUDGET_NULLIFIER_TAG, gate.into(), agent_id, salt].span())
}

/// Next budget state after spending `amount` at `now`.
pub fn next_budget_note(
    note: @BudgetNote, period: u64, limit: u256, amount: u256, now: u64, new_salt: felt252,
) -> BudgetNote {
    let (window_start, spent) = if now >= *note.window_start + period {
        (now, amount)
    } else {
        (*note.window_start, *note.spent + amount)
    };
    assert(spent <= limit, errors::BUDGET_EXCEEDED);
    BudgetNote { window_start, spent, salt: new_salt }
}

pub fn auth_message_body(
    agent_id: felt252,
    path_id: felt252,
    chain_id: u64,
    policy_commitment: felt252,
    payload_hash: u256,
    budget_nullifier: felt252,
    new_budget_note: felt252,
) -> Array<felt252> {
    array![
        AUTH_TAG, agent_id, path_id, chain_id.into(), policy_commitment, payload_hash.low.into(),
        payload_hash.high.into(), budget_nullifier, new_budget_note,
    ]
}

#[starknet::contract(account)]
pub mod RoleGate {
    use core::ecdsa::check_ecdsa_signature;
    use core::num::traits::Zero;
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
    use crate::eth_tx::{Eip1559Tx, signing_hash};
    use crate::fact_registry::{
        BlockHeaderField, IEvmFactRegistryDispatcher, IEvmFactRegistryDispatcherTrait,
    };
    use crate::gate_policy::{
        EthStateCondition, GatePolicy, check_eth_tx, gate_policy_commitment, reference_prices,
    };
    use crate::vault_hub::{IVaultHubDispatcher, IVaultHubDispatcherTrait};
    use crate::virtual_os::{
        assert_proven_message, assert_virtual_account_call, message_hash, message_payload,
    };
    use super::{
        AgentRecord, BudgetWitness, agent_request_hash, auth_message_body, budget_note_commitment,
        budget_nullifier, errors, next_budget_note,
    };

    #[storage]
    struct Storage {
        admin: ContractAddress,
        fact_registry: ContractAddress,
        hub: ContractAddress,
        proof_validity_blocks: u64,
        agents: Map<felt252, AgentRecord>,
        published: Map<u256, bool>,
        budget_notes: Map<felt252, bool>,
        budget_nullifiers: Map<felt252, bool>,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    pub enum Event {
        Authorized: Authorized,
        AgentRegistered: AgentRegistered,
        AgentPolicySet: AgentPolicySet,
        AgentBudgetReset: AgentBudgetReset,
        AgentRevoked: AgentRevoked,
    }

    /// Read by the NEAR relay: keys = [selector, agent_id], data = [path_id, hash.low, hash.high].
    #[derive(Drop, starknet::Event)]
    pub struct Authorized {
        #[key]
        pub agent_id: felt252,
        pub path_id: felt252,
        pub payload_hash: u256,
    }

    #[derive(Drop, starknet::Event)]
    pub struct AgentRegistered {
        #[key]
        pub agent_id: felt252,
        pub path_id: felt252,
    }

    #[derive(Drop, starknet::Event)]
    pub struct AgentPolicySet {
        #[key]
        pub agent_id: felt252,
    }

    #[derive(Drop, starknet::Event)]
    pub struct AgentBudgetReset {
        #[key]
        pub agent_id: felt252,
    }

    #[derive(Drop, starknet::Event)]
    pub struct AgentRevoked {
        #[key]
        pub agent_id: felt252,
    }

    #[constructor]
    fn constructor(
        ref self: ContractState,
        admin: ContractAddress,
        proof_validity_blocks: u64,
        fact_registry: ContractAddress,
        hub: ContractAddress,
    ) {
        self.hub.write(hub);
        self.admin.write(admin);
        self.proof_validity_blocks.write(proof_validity_blocks);
        self.fact_registry.write(fact_registry);
    }

    #[abi(embed_v0)]
    impl RoleGateImpl of super::IRoleGate<ContractState> {
        fn get_admin(self: @ContractState) -> ContractAddress {
            self.admin.read()
        }

        fn get_fact_registry(self: @ContractState) -> ContractAddress {
            self.fact_registry.read()
        }

        fn get_hub(self: @ContractState) -> ContractAddress {
            self.hub.read()
        }

        fn get_agent(self: @ContractState, agent_id: felt252) -> AgentRecord {
            self.agents.read(agent_id)
        }

        fn is_published(self: @ContractState, payload_hash: u256) -> bool {
            self.published.read(payload_hash)
        }

        fn is_budget_note(self: @ContractState, commitment: felt252) -> bool {
            self.budget_notes.read(commitment)
        }

        fn is_budget_nullifier(self: @ContractState, nullifier: felt252) -> bool {
            self.budget_nullifiers.read(nullifier)
        }

        fn register_agent(
            ref self: ContractState,
            agent_id: felt252,
            public_key: felt252,
            policy_commitment: felt252,
            path_id: felt252,
            initial_budget_note: felt252,
        ) {
            self.assert_admin();
            assert(self.agents.read(agent_id).public_key == 0, errors::AGENT_EXISTS);
            self
                .agents
                .write(
                    agent_id,
                    AgentRecord {
                        public_key, policy_commitment, path_id, budget_epoch: 0, active: true,
                    },
                );
            self.budget_notes.write(initial_budget_note, true);
            self.emit(AgentRegistered { agent_id, path_id });
        }

        fn set_agent_policy(
            ref self: ContractState, agent_id: felt252, policy_commitment: felt252,
        ) {
            self.assert_admin();
            let mut record = self.agents.read(agent_id);
            assert(record.public_key != 0, errors::UNKNOWN_AGENT);
            record.policy_commitment = policy_commitment;
            self.agents.write(agent_id, record);
            self.emit(AgentPolicySet { agent_id });
        }

        fn reset_budget(ref self: ContractState, agent_id: felt252, budget_note: felt252) {
            self.assert_admin();
            let mut record = self.agents.read(agent_id);
            assert(record.public_key != 0, errors::UNKNOWN_AGENT);
            record.budget_epoch += 1;
            self.agents.write(agent_id, record);
            self.budget_notes.write(budget_note, true);
            self.emit(AgentBudgetReset { agent_id });
        }

        fn revoke_agent(ref self: ContractState, agent_id: felt252) {
            self.assert_admin();
            let mut record = self.agents.read(agent_id);
            assert(record.public_key != 0, errors::UNKNOWN_AGENT);
            record.active = false;
            self.agents.write(agent_id, record);
            self.emit(AgentRevoked { agent_id });
        }

        fn publish(
            ref self: ContractState,
            agent_id: felt252,
            chain_id: u64,
            payload_hash: u256,
            budget_nullifier: felt252,
            new_budget_note: felt252,
        ) {
            // Only valid for the agent's current, active policy: rotating or revoking it
            // invalidates proofs made earlier.
            let record = self.agents.read(agent_id);
            assert(record.active, errors::UNKNOWN_AGENT);
            assert(!self.published.read(payload_hash), errors::ALREADY_PUBLISHED);
            let this = get_contract_address();
            let body = auth_message_body(
                agent_id,
                record.path_id,
                chain_id,
                record.policy_commitment,
                payload_hash,
                budget_nullifier,
                new_budget_note,
            );
            let payload = message_payload(this, body.span());
            assert_proven_message(
                message_hash(this, payload.span()), self.proof_validity_blocks.read(),
            );
            if budget_nullifier != 0 {
                assert(!self.budget_nullifiers.read(budget_nullifier), errors::BUDGET_NOTE_SPENT);
                self.budget_nullifiers.write(budget_nullifier, true);
                self.budget_notes.write(new_budget_note, true);
            }
            self.published.write(payload_hash, true);
            self.emit(Authorized { agent_id, path_id: record.path_id, payload_hash });
            let hub = self.hub.read();
            if hub.is_non_zero() {
                IVaultHubDispatcher { contract_address: hub }
                    .request_gate_signature(record.path_id, chain_id.into(), payload_hash);
            }
        }
    }

    /// Entry points of the virtual transaction. Never usable in a real transaction: they require a
    /// zero-fee V3 transaction, which the sequencer does not accept.
    #[abi(embed_v0)]
    impl VirtualAccountImpl of super::IVirtualAccount<ContractState> {
        fn __validate__(self: @ContractState, calls: Array<Call>) -> felt252 {
            assert_virtual_account_call();
            VALIDATED
        }

        /// `calls = [Call { to: gate, selector: "authorize",
        ///   calldata: (agent_id, tx, policy, budget_witness, state_blocks, r, s) }]`
        fn __execute__(ref self: ContractState, calls: Array<Call>) {
            assert_virtual_account_call();
            assert(calls.len() == 1, errors::BAD_REQUEST);
            let call = calls[0];
            let this = get_contract_address();
            assert(*call.to == this, errors::BAD_REQUEST);
            assert(*call.selector == selector!("authorize"), errors::BAD_REQUEST);
            let mut calldata = *call.calldata;
            let (agent_id, tx, policy, witness, state_blocks, r, s) = Serde::<
                (felt252, Eip1559Tx, GatePolicy, BudgetWitness, Span<u256>, felt252, felt252),
            >::deserialize(ref calldata)
                .expect(errors::BAD_REQUEST);
            assert(calldata.is_empty(), errors::BAD_REQUEST);

            // Who: the registered agent, with its current hidden policy.
            let record = self.agents.read(agent_id);
            assert(record.active, errors::UNKNOWN_AGENT);
            let payload_hash = signing_hash(@tx);
            let request_hash = agent_request_hash(
                get_tx_info().chain_id, this, agent_id, payload_hash,
            );
            assert(
                check_ecdsa_signature(request_hash, record.public_key, r, s),
                errors::INVALID_SIGNATURE,
            );
            assert(
                gate_policy_commitment(@policy) == record.policy_commitment,
                errors::COMMITMENT_MISMATCH,
            );

            // What: the transaction itself.
            let now = get_block_timestamp();
            let amount = check_eth_tx(@policy, @tx, now, reference_prices(@policy));

            // When: Ethereum state conditions, proven by the fact registry.
            self.check_conditions(policy.conditions, state_blocks, now);

            // How much: rolling budget across all chains.
            let (nullifier, new_note) = if policy.budget.period == 0 {
                (0, 0)
            } else {
                let current = budget_note_commitment(
                    this, agent_id, record.budget_epoch, @witness.note,
                );
                assert(self.budget_notes.read(current), errors::UNKNOWN_BUDGET_NOTE);
                let nullifier = budget_nullifier(this, agent_id, witness.note.salt);
                assert(!self.budget_nullifiers.read(nullifier), errors::BUDGET_NOTE_SPENT);
                let next = next_budget_note(
                    @witness.note,
                    policy.budget.period,
                    policy.budget.limit,
                    amount,
                    now,
                    witness.new_salt,
                );
                (nullifier, budget_note_commitment(this, agent_id, record.budget_epoch, @next))
            };

            let body = auth_message_body(
                agent_id,
                record.path_id,
                tx.chain_id,
                record.policy_commitment,
                payload_hash,
                nullifier,
                new_note,
            );
            let payload = message_payload(this, body.span());
            send_message_to_l1_syscall(to_address: 0, payload: payload.span()).unwrap_syscall();
        }
    }

    #[generate_trait]
    impl InternalImpl of InternalTrait {
        fn assert_admin(self: @ContractState) {
            assert(get_caller_address() == self.admin.read(), errors::ONLY_ADMIN);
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
                    .expect(errors::ETH_STATE_NOT_PROVEN);
                assert(
                    condition.min_value <= value && value <= condition.max_value,
                    errors::ETH_STATE_CONDITION,
                );
                let timestamp = registry
                    .headerFieldSafe(condition.chain_id, block, BlockHeaderField::TIMESTAMP)
                    .expect(errors::ETH_STATE_NOT_PROVEN);
                assert(
                    now.into() <= timestamp + condition.max_age.into(), errors::ETH_STATE_TOO_OLD,
                );
                i += 1;
            }
        }
    }
}
