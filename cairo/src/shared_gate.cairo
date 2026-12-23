//! Shared role gate: hidden rules for every vault's roles (AI agents, employees), proven in
//! batches by a bundler, published without naming any vault or role.
//!
//! Like an ERC-4337 bundler, the Euthyna relayer collects role requests from many vaults, checks
//! them, proves them together in ONE virtual execution (`authorize_batch`) and publishes them in
//! ONE transaction (`publish_batch`): the proof and its publication are paid once per batch.
//!
//! - Roles are leaves of a Merkle tree (`role_tree`). A vault inserts, updates and revokes its own
//!   leaves; the gate computes each leaf from the caller, so a leaf always names the vault that
//!   inserted it.
//! - A request proves it opens a leaf of a recent root (index and leaf stay hidden), is signed by
//!   the role's key, meets the hidden policy (transaction rules, Ethereum-state conditions) and
//!   spends a private budget note.
//! - The batch emits one L2->L1 message listing, per request: root, wallet path, chain,
//!   transaction hash, budget nullifier, new budget note. No vault, no role, no policy, no budget.
//! - `publish_batch` checks the proof carries that message and each root is recent, consumes the
//!   budget notes in order, then asks the hub to sign each hash with its wallet path.
//!
//! - Prices: a request's budget counts in dollars at live prices (`price_board`) while they are
//!   recent, else at the prices the owners approved with the role.
//!
//! Revocation (and any update) takes effect once the roots before it are too old: within
//! `root_validity_blocks` blocks (just long enough for a proof already running to be published).
use starknet::ContractAddress;
use starknet::account::Call;
use crate::gate_policy::{GatePolicy, PriceRule};
use crate::role_gate::BudgetWitness;

/// A live price older than this is not used (seconds).
pub const PRICE_MAX_AGE: u64 = 86400;

pub const BATCH_TAG: felt252 = 'EUTHYNA_GATE_BATCH_V5';
pub const ENTRY_LEN: usize = 7;
pub const ROLE_SIG_TAG: felt252 = 'EUTHYNA_ROLE_SIG_V2';
pub const ROLE_NOTE_TAG: felt252 = 'EUTHYNA_ROLE_NOTE_V1';
pub const ROLE_NF_TAG: felt252 = 'EUTHYNA_ROLE_NF_V1';
/// Roles without a budget still publish a nullifier and a note (from these tags), so an entry does
/// not tell whether its role has a budget.
pub const NO_BUDGET_NF_TAG: felt252 = 'EUTHYNA_NO_BUDGET_NF_V1';
pub const NO_BUDGET_NOTE_TAG: felt252 = 'EUTHYNA_NO_BUDGET_NOTE_V1';
/// Dummy entries (padding): a path no wallet can have (no `wallet_path` preimage), a random-looking
/// hash, nullifier and note, all from a seed the bundler keeps.
pub const DUMMY_PATH_TAG: felt252 = 'EUTHYNA_DUMMY_PATH_V1';
pub const DUMMY_HASH_TAG: felt252 = 'EUTHYNA_DUMMY_HASH_V1';
pub const DUMMY_NF_TAG: felt252 = 'EUTHYNA_DUMMY_NF_V1';
pub const DUMMY_NOTE_TAG: felt252 = 'EUTHYNA_DUMMY_NOTE_V1';
/// Role property proofs (phase 7): "the role of key K in vault V spends at most X a day, expires
/// before T...", for an auditor who knows V and K. Tag: `H(ROLE_DISCLOSE_TAG, V, K, challenge)`.
pub const ROLE_DISCLOSE_TAG: felt252 = 'EUTHYNA_ROLE_DISCLOSE_V1';
pub const ROLE_PROPERTY_TAG: felt252 = 'EUTHYNA_ROLE_PROPERTIES_V1';
/// Budget limit (USD, 6 decimals) at most `bound`, with a period at least one day.
pub const RPROP_BUDGET_LTE: u8 = 1;
pub const RPROP_EXPIRES_BEFORE: u8 = 2;
pub const RPROP_MAX_VALUE_LTE: u8 = 3;
/// Final above at most `bound` (large payments wait for L1), and set.
pub const RPROP_FINAL_ABOVE_LTE: u8 = 4;
/// Signs only on EVM chain `bound` (every chain id of the policy equals it, no permissions).
pub const RPROP_ONLY_CHAIN: u8 = 5;

pub fn role_disclosure_tag(vault: felt252, public_key: felt252, challenge: felt252) -> felt252 {
    core::poseidon::poseidon_hash_span(
        array![ROLE_DISCLOSE_TAG, vault, public_key, challenge].span(),
    )
}

pub fn role_properties_body(
    tag: felt252, at: u64, properties: Span<(u8, felt252)>,
) -> Array<felt252> {
    let mut body = array![ROLE_PROPERTY_TAG, tag, at.into(), properties.len().into()];
    for p in properties {
        let (kind, bound) = *p;
        body.append(kind.into());
        body.append(bound);
    }
    body
}

pub fn role_has_property(policy: @GatePolicy, kind: u8, bound: felt252) -> bool {
    let b: u256 = bound.into();
    if kind == RPROP_BUDGET_LTE {
        *policy.budget.period >= 86400 && *policy.budget.limit <= b
    } else if kind == RPROP_EXPIRES_BEFORE {
        (*policy.expires_at).into() <= b
    } else if kind == RPROP_MAX_VALUE_LTE {
        *policy.max_value <= b
    } else if kind == RPROP_FINAL_ABOVE_LTE {
        *policy.final_above != 0 && *policy.final_above <= b
    } else if kind == RPROP_ONLY_CHAIN {
        let mut all = !(*policy.chains).is_empty() && *policy.permissions_root == 0;
        for c in *policy.chains {
            let id: u256 = (*c.id).into();
            if id != b {
                all = false;
            }
        }
        all
    } else {
        false
    }
}

pub mod errors {
    pub const NOT_A_VAULT: felt252 = 'NOT_A_VAULT';
    pub const NOT_ROLE_VAULT: felt252 = 'NOT_ROLE_VAULT';
    pub const BAD_REQUEST: felt252 = 'BAD_REQUEST';
    pub const EMPTY_BATCH: felt252 = 'EMPTY_BATCH';
    pub const STALE_ROOT: felt252 = 'STALE_ROOT';
    pub const UNKNOWN_BUDGET_NOTE: felt252 = 'UNKNOWN_BUDGET_NOTE';
    pub const BUDGET_NOTE_SPENT: felt252 = 'BUDGET_NOTE_SPENT';
    pub const BUDGET_NOTE_EXISTS: felt252 = 'BUDGET_NOTE_EXISTS';
    pub const BAD_SIGNATURE: felt252 = 'BAD_SIGNATURE';
    pub const BAD_INNER: felt252 = 'BAD_INNER';
    pub const NOT_SHIELDED_VAULTS: felt252 = 'NOT_SHIELDED_VAULTS';
    pub const BAD_OWNER_TAG: felt252 = 'BAD_OWNER_TAG';
    pub const BAD_LAYOUT: felt252 = 'BAD_LAYOUT';
    pub const PROPERTY_FALSE: felt252 = 'PROPERTY_FALSE';
}

/// What opens a role leaf (known to the role, its vault's owners and the prover).
#[derive(Serde, Copy, Drop, PartialEq, Debug)]
pub struct RoleOpening {
    /// A vault contract's address, or a shielded vault's id.
    pub vault: felt252,
    pub public_key: felt252,
    pub wallet_secret: felt252,
    pub role_secret: felt252,
    pub epoch: felt252,
    pub index: u64,
    pub siblings: Span<felt252>,
}

/// One role request, as the bundler receives it (never published).
#[derive(Serde, Drop)]
pub struct RoleRequest {
    pub role: RoleOpening,
    /// An EVM transaction, typed data, a personal message, a Solana message or a Bitcoin
    /// transaction (`payloads`).
    pub payload: crate::payloads::RolePayload,
    pub policy: GatePolicy,
    /// The permissions the payload uses: 0 or 1 for an EVM transaction (0: the simple rules), 1
    /// for typed data, personal messages and Bitcoin, one per instruction for Solana.
    pub permission: Span<crate::conditions::PermissionWitness>,
    pub witness: BudgetWitness,
    pub state_blocks: Span<u256>,
    pub r: felt252,
    pub s: felt252,
}

/// A padding entry. `root`: a recent root (as a real request would open); `chain_id`: the chain
/// it pretends to pay on.
#[derive(Serde, Copy, Drop, PartialEq, Debug)]
pub struct DummyRequest {
    pub seed: felt252,
    pub root: felt252,
    pub domain: u64,
    pub chain: felt252,
}

/// The entry a dummy request publishes (only its seed tells it apart).
pub fn dummy_entry(dummy: @DummyRequest) -> BatchEntry {
    let h = |tag: felt252| core::poseidon::poseidon_hash_span(array![tag, *dummy.seed].span());
    let low: u256 = h(DUMMY_HASH_TAG).into();
    let high: u256 = core::poseidon::poseidon_hash_span(
        array![DUMMY_HASH_TAG, *dummy.seed, 1].span(),
    )
        .into();
    BatchEntry {
        root: *dummy.root,
        path_id: h(DUMMY_PATH_TAG),
        domain: *dummy.domain,
        chain: *dummy.chain,
        payload_hash: u256 { low: low.low, high: high.low },
        budget_nullifier: h(DUMMY_NF_TAG),
        new_budget_note: h(DUMMY_NOTE_TAG),
        final_l1: false,
    }
}

/// One published authorization: nothing in it names a vault or a role.
#[derive(Serde, Copy, Drop, PartialEq, Debug)]
pub struct BatchEntry {
    pub root: felt252,
    pub path_id: felt252,
    pub domain: u64,
    /// EVM chain id, or a chain name (`'solana'`, `'bitcoin'`...).
    pub chain: felt252,
    pub payload_hash: u256,
    pub budget_nullifier: felt252,
    pub new_budget_note: felt252,
    /// Signed only after L1 acceptance (the role's `final_above`).
    pub final_l1: bool,
}

#[starknet::interface]
pub trait ISharedGate<T> {
    fn get_hub(self: @T) -> ContractAddress;
    fn get_price_board(self: @T) -> ContractAddress;
    /// What each price of a policy counts for now (USD, 18 decimals): what a proof made on this
    /// block uses.
    fn get_prices(self: @T, rules: Span<PriceRule>) -> Span<u256>;
    fn get_root(self: @T) -> felt252;
    fn is_known_root(self: @T, root: felt252) -> bool;
    fn get_next_index(self: @T) -> u64;
    /// Node of the role tree (level 0: leaves), zero subtree roots where nothing was inserted.
    fn get_node(self: @T, level: u32, index: u64) -> felt252;
    fn get_leaf_vault(self: @T, index: u64) -> ContractAddress;
    fn is_budget_note(self: @T, commitment: felt252) -> bool;
    fn is_budget_nullifier(self: @T, nullifier: felt252) -> bool;
    /// Called by a vault (an approved `Action::Call`): inserts `role_leaf(caller, inner)` and the
    /// role's first budget note. Returns the leaf index.
    fn register_role(ref self: T, inner: felt252, budget_note: felt252) -> u64;
    /// The leaf's vault replaces it (new key, policy, wallet or epoch). `budget_note`: the first
    /// note of a new epoch (0: none).
    fn update_role(ref self: T, index: u64, inner: felt252, budget_note: felt252);
    fn revoke_role(ref self: T, index: u64);
    /// Shielded vaults only: inserts a leaf the proof computed from the vault's hidden id.
    /// `owner_tag`: a hash only that vault can reproduce, required to change the leaf later.
    fn insert_shielded_role(
        ref self: T, leaf: felt252, budget_note: felt252, owner_tag: felt252,
    ) -> u64;
    /// Shielded vaults only: replaces (or revokes, leaf 0) a leaf whose owner tag the proof
    /// reproduced.
    fn set_shielded_role(
        ref self: T, index: u64, owner_tag: felt252, leaf: felt252, budget_note: felt252,
    );
    fn get_leaf_owner_tag(self: @T, index: u64) -> felt252;
    /// Real transaction, with the batch proof attached.
    fn publish_batch(ref self: T, entries: Span<BatchEntry>);
    /// Real transaction with a role property proof attached: records the statement.
    fn attest_role_properties(ref self: T, tag: felt252, at: u64, properties: Span<(u8, felt252)>);
    fn role_attested_at(self: @T, statement: felt252) -> u64;
}

#[starknet::interface]
pub trait IVirtualBatchAccount<T> {
    fn __validate__(self: @T, calls: Array<Call>) -> felt252;
    fn __execute__(ref self: T, calls: Array<Call>);
}

/// What the role's key signs: this gate, its role leaf and the transaction hash.
pub fn role_request_hash(
    chain_id: felt252, gate: ContractAddress, leaf: felt252, payload_hash: u256,
) -> felt252 {
    core::poseidon::poseidon_hash_span(
        array![
            ROLE_SIG_TAG, chain_id, gate.into(), leaf, payload_hash.low.into(),
            payload_hash.high.into(),
        ]
            .span(),
    )
}

/// A budget note of a role: only the role secret links it to the role.
pub fn role_note_commitment(
    gate: ContractAddress,
    role_secret: felt252,
    epoch: felt252,
    note: @crate::role_gate::BudgetNote,
) -> felt252 {
    core::poseidon::poseidon_hash_span(
        array![
            ROLE_NOTE_TAG, gate.into(), role_secret, epoch, (*note.window_start).into(),
            (*note.spent).low.into(), (*note.spent).high.into(), *note.salt,
        ]
            .span(),
    )
}

pub fn role_note_nullifier(gate: ContractAddress, role_secret: felt252, salt: felt252) -> felt252 {
    core::poseidon::poseidon_hash_span(array![ROLE_NF_TAG, gate.into(), role_secret, salt].span())
}

pub fn batch_message_body(entries: Span<BatchEntry>) -> Array<felt252> {
    let mut body = array![BATCH_TAG, entries.len().into()];
    for entry in entries {
        body.append(*entry.root);
        body.append(*entry.path_id);
        body.append((*entry.domain).into());
        body.append(*entry.chain);
        body.append((*entry.payload_hash).low.into());
        body.append((*entry.payload_hash).high.into());
        body.append(*entry.budget_nullifier);
        body.append(*entry.new_budget_note);
        body.append(if *entry.final_l1 {
            1
        } else {
            0
        });
    }
    body
}

#[starknet::contract(account)]
pub mod SharedGate {
    use core::dict::Felt252Dict;
    use core::ecdsa::check_ecdsa_signature;
    use core::num::traits::Zero;
    use starknet::account::Call;
    use starknet::storage::{
        Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess,
        StoragePointerWriteAccess,
    };
    use starknet::syscalls::send_message_to_l1_syscall;
    use starknet::{
        ContractAddress, SyscallResultTrait, VALIDATED, get_block_number, get_block_timestamp,
        get_caller_address, get_contract_address, get_tx_info,
    };
    use crate::fact_registry::{
        BlockHeaderField, IEvmFactRegistryDispatcher, IEvmFactRegistryDispatcherTrait,
    };
    use crate::gate_policy::{EthStateCondition, GatePolicy, PriceRule, gate_policy_commitment};
    use crate::payloads::check_payload;
    use crate::price_board::{IPriceBoardDispatcher, IPriceBoardDispatcherTrait};
    use crate::role_gate::next_budget_note;
    use crate::role_tree::{
        ROLE_TREE_DEPTH, hash_pair, merkle_root, role_inner, role_leaf, wallet_path, zero_node,
    };
    use crate::vault_hub::{IVaultHubDispatcher, IVaultHubDispatcherTrait};
    use crate::virtual_os::{
        assert_proven_message, assert_virtual_account_call, message_hash, message_payload,
    };
    use super::{
        BatchEntry, DummyRequest, NO_BUDGET_NF_TAG, NO_BUDGET_NOTE_TAG, PRICE_MAX_AGE, RoleOpening,
        RoleRequest, batch_message_body, dummy_entry, errors, role_disclosure_tag, role_has_property,
        role_note_commitment, role_note_nullifier, role_properties_body, role_request_hash,
    };

    #[storage]
    struct Storage {
        hub: ContractAddress,
        fact_registry: ContractAddress,
        price_board: ContractAddress,
        proof_validity_blocks: u64,
        root_validity_blocks: u64,
        /// (level, index) -> node; unset nodes are the zero subtree roots.
        nodes: Map<(u32, u64), felt252>,
        zeros: Map<u32, felt252>,
        next_index: u64,
        root: felt252,
        /// Block at which a root stopped being current (0: never was, or is current).
        root_retired_at: Map<felt252, u64>,
        leaf_vault: Map<u64, ContractAddress>,
        /// Leaves of shielded vaults: a hash of the vault's id (never published) and a salt.
        leaf_owner_tag: Map<u64, felt252>,
        budget_notes: Map<felt252, bool>,
        budget_nullifiers: Map<felt252, bool>,
        attested: Map<felt252, u64>,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    pub enum Event {
        RoleLeaf: RoleLeaf,
        BatchPublished: BatchPublished,
    }

    /// A leaf was inserted, replaced or revoked (leaf 0). The vault is public at this point (it is
    /// the caller); the leaf hides the role, and requests never say which leaf they open.
    #[derive(Drop, starknet::Event)]
    pub struct RoleLeaf {
        #[key]
        pub index: u64,
        pub leaf: felt252,
        pub root: felt252,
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
        root_validity_blocks: u64,
        fact_registry: ContractAddress,
        price_board: ContractAddress,
    ) {
        self.hub.write(hub);
        self.proof_validity_blocks.write(proof_validity_blocks);
        self.root_validity_blocks.write(root_validity_blocks);
        self.fact_registry.write(fact_registry);
        self.price_board.write(price_board);
        let mut level = 0;
        while level != ROLE_TREE_DEPTH + 1 {
            self.zeros.write(level, zero_node(level));
            level += 1;
        }
        self.root.write(zero_node(ROLE_TREE_DEPTH));
    }

    #[abi(embed_v0)]
    impl SharedGateImpl of super::ISharedGate<ContractState> {
        fn get_hub(self: @ContractState) -> ContractAddress {
            self.hub.read()
        }

        fn get_price_board(self: @ContractState) -> ContractAddress {
            self.price_board.read()
        }

        fn get_prices(self: @ContractState, rules: Span<PriceRule>) -> Span<u256> {
            self.resolve_prices(rules, get_block_timestamp())
        }

        fn get_root(self: @ContractState) -> felt252 {
            self.root.read()
        }

        fn is_known_root(self: @ContractState, root: felt252) -> bool {
            self.known_root(root)
        }

        fn get_next_index(self: @ContractState) -> u64 {
            self.next_index.read()
        }

        fn get_node(self: @ContractState, level: u32, index: u64) -> felt252 {
            self.node(level, index)
        }

        fn get_leaf_vault(self: @ContractState, index: u64) -> ContractAddress {
            self.leaf_vault.read(index)
        }

        fn is_budget_note(self: @ContractState, commitment: felt252) -> bool {
            self.budget_notes.read(commitment)
        }

        fn is_budget_nullifier(self: @ContractState, nullifier: felt252) -> bool {
            self.budget_nullifiers.read(nullifier)
        }

        fn register_role(ref self: ContractState, inner: felt252, budget_note: felt252) -> u64 {
            let vault = get_caller_address();
            assert(
                IVaultHubDispatcher { contract_address: self.hub.read() }.is_vault(vault),
                errors::NOT_A_VAULT,
            );
            assert(inner != 0, errors::BAD_INNER);
            let index = self.next_index.read();
            assert(index < self.capacity(), crate::role_tree::errors::TREE_FULL);
            self.next_index.write(index + 1);
            self.leaf_vault.write(index, vault);
            self.add_note(budget_note);
            self.set_leaf(index, role_leaf(vault.into(), inner));
            index
        }

        fn update_role(ref self: ContractState, index: u64, inner: felt252, budget_note: felt252) {
            let vault = self.owned(index);
            assert(inner != 0, errors::BAD_INNER);
            self.add_note(budget_note);
            self.set_leaf(index, role_leaf(vault.into(), inner));
        }

        fn revoke_role(ref self: ContractState, index: u64) {
            self.owned(index);
            self.set_leaf(index, 0);
        }

        fn insert_shielded_role(
            ref self: ContractState, leaf: felt252, budget_note: felt252, owner_tag: felt252,
        ) -> u64 {
            let shielded = self.assert_shielded();
            assert(leaf != 0, errors::BAD_INNER);
            assert(owner_tag != 0, errors::BAD_OWNER_TAG);
            let index = self.next_index.read();
            assert(index < self.capacity(), crate::role_tree::errors::TREE_FULL);
            self.next_index.write(index + 1);
            self.leaf_vault.write(index, shielded);
            self.leaf_owner_tag.write(index, owner_tag);
            self.add_note(budget_note);
            self.set_leaf(index, leaf);
            index
        }

        fn set_shielded_role(
            ref self: ContractState,
            index: u64,
            owner_tag: felt252,
            leaf: felt252,
            budget_note: felt252,
        ) {
            self.owned(index);
            assert(
                owner_tag != 0 && self.leaf_owner_tag.read(index) == owner_tag,
                errors::BAD_OWNER_TAG,
            );
            self.add_note(budget_note);
            self.set_leaf(index, leaf);
        }

        fn get_leaf_owner_tag(self: @ContractState, index: u64) -> felt252 {
            self.leaf_owner_tag.read(index)
        }

        fn attest_role_properties(
            ref self: ContractState, tag: felt252, at: u64, properties: Span<(u8, felt252)>,
        ) {
            let this = get_contract_address();
            let body = role_properties_body(tag, at, properties);
            let payload = message_payload(this, body.span());
            assert_proven_message(
                message_hash(this, payload.span()), self.proof_validity_blocks.read(),
            );
            let statement = core::poseidon::poseidon_hash_span(body.span());
            if self.attested.read(statement) == 0 {
                self.attested.write(statement, get_block_number());
            }
        }

        fn role_attested_at(self: @ContractState, statement: felt252) -> u64 {
            self.attested.read(statement)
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
                // A role updated or revoked since an old root no longer passes once that root is
                // too old.
                assert(self.known_root(*entry.root), errors::STALE_ROOT);
                // Every entry spends a nullifier (budget, no budget or dummy alike).
                assert(
                    !self.budget_nullifiers.read(*entry.budget_nullifier),
                    errors::BUDGET_NOTE_SPENT,
                );
                self.budget_nullifiers.write(*entry.budget_nullifier, true);
                self.budget_notes.write(*entry.new_budget_note, true);
                // The hub refuses a hash already requested for that wallet (no replay).
                hub
                    .request_shared_signature(
                        *entry.path_id,
                        *entry.domain,
                        *entry.chain,
                        *entry.payload_hash,
                        *entry.final_l1,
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

        /// `calls = [Call { to: gate, selector: "authorize_batch", calldata: (Span<RoleRequest>,
        /// Span<DummyRequest>, layout: Span<bool>) }]`; `layout[i]`: the next dummy (true) or the
        /// next request's entries (false), so dummies sit anywhere in the batch.
        fn __execute__(ref self: ContractState, calls: Array<Call>) {
            assert_virtual_account_call();
            assert(calls.len() == 1, errors::BAD_REQUEST);
            let call = calls[0];
            let this = get_contract_address();
            assert(*call.to == this, errors::BAD_REQUEST);
            let mut calldata = *call.calldata;
            if *call.selector == selector!("prove_role_properties") {
                self.prove_role_properties(calldata);
                return;
            }
            assert(*call.selector == selector!("authorize_batch"), errors::BAD_REQUEST);
            let requests = Serde::<Span<RoleRequest>>::deserialize(ref calldata)
                .expect(errors::BAD_REQUEST);
            let dummies = Serde::<Span<DummyRequest>>::deserialize(ref calldata)
                .expect(errors::BAD_REQUEST);
            let layout = Serde::<Span<bool>>::deserialize(ref calldata).expect(errors::BAD_REQUEST);
            assert(calldata.is_empty() && !layout.is_empty(), errors::BAD_REQUEST);
            assert(layout.len() == requests.len() + dummies.len(), errors::BAD_LAYOUT);

            let chain_id = get_tx_info().chain_id;
            let now = get_block_timestamp();
            // Budget notes created / spent earlier in this batch.
            let mut new_notes: Felt252Dict<bool> = Default::default();
            let mut spent: Felt252Dict<bool> = Default::default();
            let mut real: Array<BatchEntry> = array![];
            // Entries of each request (several for a Bitcoin transaction: one per input).
            let mut counts: Array<u32> = array![];
            for request in requests {
                let role = request.role;
                // Who: a leaf of a recent root, opened in the proof only.
                let inner = role_inner(
                    *role.public_key,
                    gate_policy_commitment(request.policy),
                    *role.wallet_secret,
                    *role.role_secret,
                    *role.epoch,
                );
                let leaf = role_leaf(*role.vault, inner);
                let root = merkle_root(leaf, *role.index, *role.siblings);
                assert(self.known_root(root), errors::STALE_ROOT);
                // What and when: the payload against the hidden policy and the permissions it
                // opens.
                let (targets, digest, amount) = check_payload(
                    request.policy,
                    request.payload,
                    *request.permission,
                    now,
                    self.resolve_prices(*request.policy.prices, now),
                );
                assert(
                    check_ecdsa_signature(
                        role_request_hash(chain_id, this, leaf, digest),
                        *role.public_key,
                        *request.r,
                        *request.s,
                    ),
                    errors::BAD_SIGNATURE,
                );
                self.check_conditions(*request.policy.conditions, *request.state_blocks, now);
                // How much: the role's private budget note.
                let (nullifier, new_note) = if *request.policy.budget.period == 0 {
                    let nullifier = core::poseidon::poseidon_hash_span(
                        array![
                            NO_BUDGET_NF_TAG, this.into(), *role.role_secret,
                            *request.witness.new_salt
                        ]
                            .span(),
                    );
                    assert(
                        !self.budget_nullifiers.read(nullifier) && !spent.get(nullifier),
                        errors::BUDGET_NOTE_SPENT,
                    );
                    spent.insert(nullifier, true);
                    let note = core::poseidon::poseidon_hash_span(
                        array![
                            NO_BUDGET_NOTE_TAG, this.into(), *role.role_secret,
                            *request.witness.new_salt
                        ]
                            .span(),
                    );
                    (nullifier, note)
                } else {
                    let witness = request.witness;
                    let current = role_note_commitment(
                        this, *role.role_secret, *role.epoch, witness.note,
                    );
                    assert(
                        self.budget_notes.read(current) || new_notes.get(current),
                        errors::UNKNOWN_BUDGET_NOTE,
                    );
                    let nullifier = role_note_nullifier(
                        this, *role.role_secret, *witness.note.salt,
                    );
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
                    let new_note = role_note_commitment(
                        this, *role.role_secret, *role.epoch, @next,
                    );
                    new_notes.insert(new_note, true);
                    (nullifier, new_note)
                };
                // Where: the role's wallet on each target's curve and chain; the vault stays inside
                // the hash. Extra targets (Bitcoin inputs) get their own nullifier and note.
                let final_above = *request.policy.final_above;
                let final_l1 = final_above != 0 && amount >= final_above;
                let mut k: u32 = 0;
                for target in targets.span() {
                    let (nf, note) = if k == 0 {
                        (nullifier, new_note)
                    } else {
                        let extra_nf = core::poseidon::poseidon_hash_span(
                            array![NO_BUDGET_NF_TAG, this.into(), nullifier, k.into()].span(),
                        );
                        assert(!self.budget_nullifiers.read(extra_nf), errors::BUDGET_NOTE_SPENT);
                        (
                            extra_nf,
                            core::poseidon::poseidon_hash_span(
                                array![NO_BUDGET_NOTE_TAG, this.into(), nullifier, k.into()].span(),
                            ),
                        )
                    };
                    real
                        .append(
                            BatchEntry {
                                root,
                                path_id: wallet_path(
                                    *role.vault, *role.wallet_secret, *target.domain, *target.chain,
                                ),
                                domain: *target.domain,
                                chain: *target.chain,
                                payload_hash: *target.hash,
                                budget_nullifier: nf,
                                new_budget_note: note,
                                final_l1,
                            },
                        );
                    k += 1;
                }
                counts.append(k);
            }
            // Interleave the dummies as the layout says.
            let mut entries: Array<BatchEntry> = array![];
            let mut next_real = 0;
            let mut next_request = 0;
            let mut next_dummy = 0;
            for is_dummy in layout {
                if *is_dummy {
                    let dummy = dummies[next_dummy];
                    assert(self.known_root(*dummy.root), errors::STALE_ROOT);
                    let entry = dummy_entry(dummy);
                    assert(
                        !self.budget_nullifiers.read(entry.budget_nullifier)
                            && !spent.get(entry.budget_nullifier),
                        errors::BUDGET_NOTE_SPENT,
                    );
                    spent.insert(entry.budget_nullifier, true);
                    entries.append(entry);
                    next_dummy += 1;
                } else {
                    let n = *counts[next_request];
                    let mut c = 0;
                    while c != n {
                        entries.append(*real[next_real]);
                        next_real += 1;
                        c += 1;
                    }
                    next_request += 1;
                }
            }
            let payload = message_payload(this, batch_message_body(entries.span()).span());
            send_message_to_l1_syscall(to_address: 0, payload: payload.span()).unwrap_syscall();
        }
    }

    #[generate_trait]
    impl InternalImpl of InternalTrait {
        /// Virtual: `(opening, policy, challenge, properties)`; the role's leaf is in a recent
        /// root; every property holds. Message: `role_properties_body`.
        fn prove_role_properties(ref self: ContractState, calldata: Span<felt252>) {
            let mut data = calldata;
            let role = Serde::<RoleOpening>::deserialize(ref data).expect(errors::BAD_REQUEST);
            let policy = Serde::<GatePolicy>::deserialize(ref data).expect(errors::BAD_REQUEST);
            let challenge = Serde::<felt252>::deserialize(ref data).expect(errors::BAD_REQUEST);
            let properties = Serde::<Span<(u8, felt252)>>::deserialize(ref data)
                .expect(errors::BAD_REQUEST);
            assert(data.is_empty() && !properties.is_empty(), errors::BAD_REQUEST);
            let inner = role_inner(
                role.public_key,
                gate_policy_commitment(@policy),
                role.wallet_secret,
                role.role_secret,
                role.epoch,
            );
            let leaf = role_leaf(role.vault, inner);
            assert(
                self.known_root(merkle_root(leaf, role.index, role.siblings)), errors::STALE_ROOT,
            );
            for p in properties {
                let (kind, bound) = *p;
                assert(role_has_property(@policy, kind, bound), errors::PROPERTY_FALSE);
            }
            let tag = role_disclosure_tag(role.vault, role.public_key, challenge);
            let this = get_contract_address();
            let body = role_properties_body(tag, get_block_timestamp(), properties);
            send_message_to_l1_syscall(
                to_address: 0, payload: message_payload(this, body.span()).span(),
            )
                .unwrap_syscall();
        }

        /// The policy's prices now: live ones while they are recent (never under half of what the
        /// owners approved: a broken oracle cannot open a budget), else the owners'.
        fn resolve_prices(self: @ContractState, rules: Span<PriceRule>, now: u64) -> Span<u256> {
            let board = self.price_board.read();
            let mut out: Array<u256> = array![];
            for rule in rules {
                let mut price = *rule.reference;
                if *rule.pair != 0 && board.is_non_zero() {
                    let (live, at) = IPriceBoardDispatcher { contract_address: board }
                        .get_price(*rule.pair);
                    if live != 0 && now <= at + PRICE_MAX_AGE {
                        price = core::cmp::max(live, price / 2);
                    }
                }
                out.append(price.into());
            }
            out.span()
        }

        fn assert_shielded(self: @ContractState) -> ContractAddress {
            let shielded = IVaultHubDispatcher { contract_address: self.hub.read() }
                .get_shielded_vaults();
            assert(
                shielded.is_non_zero() && get_caller_address() == shielded,
                errors::NOT_SHIELDED_VAULTS,
            );
            shielded
        }

        fn capacity(self: @ContractState) -> u64 {
            let mut capacity: u64 = 1;
            let mut i = 0;
            while i != ROLE_TREE_DEPTH {
                capacity *= 2;
                i += 1;
            }
            capacity
        }

        fn owned(self: @ContractState, index: u64) -> ContractAddress {
            let vault = self.leaf_vault.read(index);
            assert(vault.is_non_zero() && get_caller_address() == vault, errors::NOT_ROLE_VAULT);
            vault
        }

        fn add_note(ref self: ContractState, note: felt252) {
            if note == 0 {
                return;
            }
            // Idempotent: another vault inserting the same commitment first cannot block this one
            // (a note opens only with its role secret).
            self.budget_notes.write(note, true);
        }

        fn node(self: @ContractState, level: u32, index: u64) -> felt252 {
            let value = self.nodes.read((level, index));
            if level == 0 || value != 0 {
                value
            } else {
                self.zeros.read(level)
            }
        }

        fn known_root(self: @ContractState, root: felt252) -> bool {
            if root == self.root.read() {
                return true;
            }
            let retired = self.root_retired_at.read(root);
            retired != 0 && get_block_number() <= retired + self.root_validity_blocks.read()
        }

        fn set_leaf(ref self: ContractState, index: u64, leaf: felt252) {
            self.nodes.write((0, index), leaf);
            let mut node = leaf;
            let mut position = index;
            let mut level = 0;
            while level != ROLE_TREE_DEPTH {
                let sibling = self.node(level, position ^ 1);
                node =
                    if position % 2 == 0 {
                        hash_pair(node, sibling)
                    } else {
                        hash_pair(sibling, node)
                    };
                position /= 2;
                level += 1;
                self.nodes.write((level, position), node);
            }
            let old = self.root.read();
            if old != node {
                self.root_retired_at.write(old, get_block_number());
                self.root_retired_at.write(node, 0);
                self.root.write(node);
            }
            self.emit(RoleLeaf { index, leaf, root: node });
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
