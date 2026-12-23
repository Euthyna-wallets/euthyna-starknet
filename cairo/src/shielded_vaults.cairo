//! Shielded vaults: a multisig that is only a commitment.
//!
//! A vault's state (owners, threshold, guardians, delays, a pending change, a nonce) is never on
//! chain: only `state_commitment(state)`. Every action is proven in a virtual execution (like the
//! shared gate's requests): the prover opens the current state, checks the owners' (or guardians')
//! signatures against the threshold, applies the action and outputs one L2->L1 message per action:
//! the old state's nullifier, the new state's commitment, and the action's public effect.
//!
//! What the public sees per action: a random nullifier, a random commitment, an encrypted state
//! blob (for the owners) and the effect: a signature request on a wallet path, or a role leaf
//! inserted / replaced in the shared gate. Never the vault, its owners, its threshold or who
//! approved.
//!
//! - The vault's id is `H(ID_TAG, seed, first configuration)`: it names its wallets
//!   (`role_tree::wallet_path`) and its role leaves, inside hashes only. A first state can be
//!   registered by anyone, so it proves itself: its id must be the hash of its own configuration
//!   (`first_state`). Knowing a vault's seed is not enough to speak for it: another configuration
//!   is another vault, with other wallets.
//! - Every later state comes from a proven action. It follows from the state before and the action
//!   alone (no salt, nothing the prover chooses): whoever has both can compute it, so a prover
//!   that publishes an unreadable blob takes nothing away.
//! - Owners sign `approval_digest(old commitment, action hash)`: an approval is valid for one state
//!   and one action. Owner kinds as in `vault`: Ethereum keys, passkeys, Bitcoin, Starknet and
//!   Solana wallets; mailboxes (`email`) for guardians. Ethereum owners can sign the action itself
//!   as typed data (`clear_signing`): what their wallet displays is what the proof rebuilds.
//! - Admin changes (owners, guardians, thresholds, delays) wait `admin_delay`: `ProposeConfig`
//!   sets the change, `ApplyConfig` installs it after the delay, `CancelChange` drops it.
//! - Recovery: guardians' `ProposeRecovery` sets new owners and threshold, installed by
//!   `ApplyRecovery` after `recovery_delay` unless the owners cancel it (`CancelRecovery`).
//! - The two wait side by side: guardians cannot stop the change that removes them, and a recovery
//!   asked by guardians who are no longer in charge is dropped when the change applies.
//! - One state at a time: an action spends the state it opens (its nullifier), so two actions of
//!   the same vault are ordered; a batch can chain them.
use starknet::ContractAddress;
use starknet::account::Call;
use crate::eth_tx::Eip1559Tx;
use crate::vault::{Owner, SIGNER_ETHEREUM};

pub const STATE_TAG: felt252 = 'EUTHYNA_SHIELDED_STATE_V2';
pub const NF_TAG: felt252 = 'EUTHYNA_SHIELDED_NF_V2';
pub const ID_TAG: felt252 = 'EUTHYNA_SHIELDED_ID_V2';
pub const APPROVAL_TAG: felt252 = 'EUTHYNA_SHIELDED_APPROVE_V2';
pub const ACTION_TAG: felt252 = 'EUTHYNA_SHIELDED_ACTION_V2';
pub const CONFIG_TAG: felt252 = 'EUTHYNA_SHIELDED_CONFIG_V2';
pub const OWNER_TAG_TAG: felt252 = 'EUTHYNA_LEAF_OWNER_V1';
pub const BATCH_TAG: felt252 = 'EUTHYNA_SHIELDED_BATCH_V1';
pub const ENTRY_LEN: usize = 10;
pub const MAX_SIGNERS: u32 = 20;
/// A year: a change needs its delay to be undone, so a typo here would lock the owners out.
pub const MAX_DELAY: u64 = 31_536_000;

pub const EFFECT_NONE: felt252 = 0;
pub const EFFECT_SIGN: felt252 = 1;
pub const EFFECT_INSERT_ROLE: felt252 = 2;
pub const EFFECT_SET_ROLE: felt252 = 3;

/// Property proofs (phase 7): "the vault behind disclosure tag T has threshold >= 2" and the like,
/// attested on chain without revealing the vault, its owners or its other settings. The tag is
/// `H(DISCLOSE_TAG, vault id, challenge)`: only who knows the vault id (shared privately with an
/// auditor) and the auditor's challenge can link it to the vault.
pub const DISCLOSE_TAG: felt252 = 'EUTHYNA_DISCLOSE_V1';
pub const PROPERTY_TAG: felt252 = 'EUTHYNA_PROPERTIES_V1';
pub const PROP_THRESHOLD_GTE: u8 = 1;
pub const PROP_OWNERS_LTE: u8 = 2;
pub const PROP_OWNERS_GTE: u8 = 3;
pub const PROP_ADMIN_DELAY_GTE: u8 = 4;
/// Recovery disabled, or its delay at least `bound`.
pub const PROP_RECOVERY_DELAY_GTE: u8 = 5;
pub const PROP_GUARDIANS_GTE: u8 = 6;
/// `bound = H(kind, id)` of an owner (`owner_hash`).
pub const PROP_IS_OWNER: u8 = 7;
pub const PROP_NO_PENDING: u8 = 8;
pub const PROP_IS_GUARDIAN: u8 = 9;

pub fn disclosure_tag(vault_id: felt252, challenge: felt252) -> felt252 {
    core::poseidon::poseidon_hash_span(array![DISCLOSE_TAG, vault_id, challenge].span())
}

pub fn owner_hash(owner: @Owner) -> felt252 {
    core::poseidon::poseidon_hash_span(array![(*owner.kind).into(), *owner.id].span())
}

/// The message (and statement) of a property proof: `[PROPERTY_TAG, tag, at, n, (kind, bound)*]`.
pub fn properties_body(tag: felt252, at: u64, properties: Span<(u8, felt252)>) -> Array<felt252> {
    let mut body = array![PROPERTY_TAG, tag, at.into(), properties.len().into()];
    for p in properties {
        let (kind, bound) = *p;
        body.append(kind.into());
        body.append(bound);
    }
    body
}

pub fn property_statement(tag: felt252, at: u64, properties: Span<(u8, felt252)>) -> felt252 {
    core::poseidon::poseidon_hash_span(properties_body(tag, at, properties).span())
}

fn owner_in(list: Span<Owner>, hash: felt252) -> bool {
    for o in list {
        if owner_hash(o) == hash {
            return true;
        }
    }
    false
}

/// Whether `state` has property `(kind, bound)`.
pub fn has_property(state: @VaultState, kind: u8, bound: felt252) -> bool {
    let c = state.config;
    let b: u256 = bound.into();
    if kind == PROP_THRESHOLD_GTE {
        (*c.threshold).into() >= b
    } else if kind == PROP_OWNERS_LTE {
        (*c.owners).len().into() <= b
    } else if kind == PROP_OWNERS_GTE {
        (*c.owners).len().into() >= b
    } else if kind == PROP_ADMIN_DELAY_GTE {
        (*c.admin_delay).into() >= b
    } else if kind == PROP_RECOVERY_DELAY_GTE {
        *c.guardian_threshold == 0 || (*c.recovery_delay).into() >= b
    } else if kind == PROP_GUARDIANS_GTE {
        (*c.guardians).len().into() >= b
    } else if kind == PROP_IS_OWNER {
        owner_in(*c.owners, bound)
    } else if kind == PROP_IS_GUARDIAN {
        owner_in(*c.guardians, bound)
    } else if kind == PROP_NO_PENDING {
        *state.change == 0 && *state.recovery == 0
    } else {
        false
    }
}

pub mod errors {
    pub const PROPERTY_FALSE: felt252 = 'PROPERTY_FALSE';
    pub const BAD_REQUEST: felt252 = 'BAD_REQUEST';
    pub const EMPTY_BATCH: felt252 = 'EMPTY_BATCH';
    pub const UNKNOWN_STATE: felt252 = 'UNKNOWN_STATE';
    pub const STATE_SPENT: felt252 = 'STATE_SPENT';
    pub const THRESHOLD_NOT_MET: felt252 = 'THRESHOLD_NOT_MET';
    pub const NOT_A_SIGNER: felt252 = 'NOT_A_SIGNER';
    pub const DUPLICATE_SIGNER: felt252 = 'DUPLICATE_SIGNER';
    pub const INVALID_SIGNATURE: felt252 = 'INVALID_SIGNATURE';
    pub const BAD_CONFIG: felt252 = 'BAD_CONFIG';
    pub const NOTHING_PENDING: felt252 = 'NOTHING_PENDING';
    pub const NOT_A_FIRST_STATE: felt252 = 'NOT_A_FIRST_STATE';
    pub const DELAY_NOT_ELAPSED: felt252 = 'DELAY_NOT_ELAPSED';
    pub const PENDING_MISMATCH: felt252 = 'PENDING_MISMATCH';
    pub const RECOVERY_DISABLED: felt252 = 'RECOVERY_DISABLED';
    pub const BAD_CHAIN: felt252 = 'BAD_CHAIN';
    pub const BAD_BLOB: felt252 = 'BAD_BLOB';
}

/// Who decides for a vault, and how.
#[derive(Serde, Copy, Drop, PartialEq, Debug)]
pub struct VaultConfig {
    pub owners: Span<Owner>,
    pub threshold: u32,
    pub guardians: Span<Owner>,
    /// 0 disables recovery.
    pub guardian_threshold: u32,
    pub admin_delay: u64,
    pub recovery_delay: u64,
}

/// A vault's whole state: only its commitment is ever on chain.
#[derive(Serde, Copy, Drop, PartialEq, Debug)]
pub struct VaultState {
    /// `vault_id(seed, first configuration)`: never changes.
    pub id: felt252,
    /// Secret (owners and the service that proves for them): hides commitments and nullifiers.
    pub seed: felt252,
    pub config: VaultConfig,
    pub nonce: u64,
    /// The owners' change that waits: `config_hash` of the new configuration (0: none).
    pub change: felt252,
    pub change_after: u64,
    /// The guardians' recovery that waits: `recovery_hash` of the new owners and threshold (0:
    /// none).
    pub recovery: felt252,
    pub recovery_after: u64,
}

#[derive(Serde, Drop, Clone, Debug, PartialEq)]
pub enum ShieldedAction {
    /// `(wallet_secret, domain, chain, payload)`: sign with the vault's wallet on that chain.
    SignForeign: (felt252, u64, felt252, ByteArray),
    /// `(inner, first budget note, owner salt)`: insert a role leaf in the shared gate.
    RegisterRole: (felt252, felt252, felt252),
    /// `(index, owner salt, inner, budget note)`: replace a role leaf (inner 0: revoke).
    SetRole: (u64, felt252, felt252, felt252),
    /// Owners: a new configuration, installed after `admin_delay` (replaces one that waits).
    ProposeConfig: VaultConfig,
    /// Guardians: new owners and threshold, installed after `recovery_delay` (replaces one that
    /// waits: the delay starts again).
    ProposeRecovery: (Span<Owner>, u32),
    /// Owners: drop the change that waits.
    CancelChange,
    /// Owners: drop the recovery that waits.
    CancelRecovery,
    /// Anyone holding the state, after the delay: installs the change (what was proposed).
    ApplyConfig: VaultConfig,
    /// Anyone holding the state, after the delay: installs the recovery (what was proposed).
    ApplyRecovery: (Span<Owner>, u32),
    /// `(wallet_secret, transaction)`: an EVM transaction of the vault's wallet. The contract
    /// hashes it itself, so owners who sign typed data read it in their wallet.
    SignEvm: (felt252, Eip1559Tx),
}

/// `signature`: of the approval digest, as each kind signs it (`vault::is_valid_signer_signature`);
/// for an Ethereum owner, followed by `1`: of the action as typed data.
#[derive(Serde, Copy, Drop, Debug)]
pub struct Approval {
    pub signer: Owner,
    pub signature: Span<felt252>,
}

/// One proven action, as the bundler receives it (never published).
#[derive(Serde, Drop)]
pub struct ShieldedRequest {
    pub state: VaultState,
    pub action: ShieldedAction,
    pub approvals: Span<Approval>,
    /// Poseidon hash of the encrypted state published with the action. The prover chooses it: a
    /// wrong one hides nothing from the owners, who can compute the next state themselves.
    pub blob_hash: felt252,
}

/// What a publication carries for one action: no vault, no owner.
#[derive(Serde, Copy, Drop, PartialEq, Debug)]
pub struct ShieldedEntry {
    pub nullifier: felt252,
    pub new_commitment: felt252,
    pub effect: felt252,
    /// Sign: path, domain, chain. Insert role: leaf, budget note, owner tag. Set role: index,
    /// owner tag, leaf; budget note in `d`.
    pub a: felt252,
    pub b: felt252,
    pub c: felt252,
    pub d: felt252,
    /// Sign: the payload hash (u256 halves).
    pub hash_low: felt252,
    pub hash_high: felt252,
    pub blob_hash: felt252,
}

#[starknet::interface]
pub trait IShieldedVaults<T> {
    fn get_hub(self: @T) -> ContractAddress;
    fn get_gate(self: @T) -> ContractAddress;
    /// A state that came out of a proven action.
    fn is_state(self: @T, commitment: felt252) -> bool;
    /// A first state someone registered: it only counts if it proves itself (`first_state`).
    fn is_first_state(self: @T, commitment: felt252) -> bool;
    fn is_spent(self: @T, nullifier: felt252) -> bool;
    /// Anyone (usually the relayer) registers a new vault's first state, with the blob its owners
    /// read it from. Registering it again only publishes another blob.
    fn create(ref self: T, commitment: felt252, blob: Span<felt252>);
    /// Real transaction with the batch proof attached; `blobs[i]` hashes to `entries[i].blob_hash`.
    fn publish_batch(ref self: T, entries: Span<ShieldedEntry>, blobs: Span<Span<felt252>>);
    /// Real transaction with a property proof attached: records the statement.
    fn attest_properties(ref self: T, tag: felt252, at: u64, properties: Span<(u8, felt252)>);
    /// Block at which `property_statement(tag, at, properties)` was attested (0: never).
    fn attested_at(self: @T, statement: felt252) -> u64;
}

#[starknet::interface]
pub trait IVirtualShieldedAccount<T> {
    fn __validate__(self: @T, calls: Array<Call>) -> felt252;
    fn __execute__(ref self: T, calls: Array<Call>);
}

/// Who created the vault and how is in its id: a forged configuration is another vault.
pub fn vault_id(seed: felt252, first_config: @VaultConfig) -> felt252 {
    core::poseidon::poseidon_hash_span(array![ID_TAG, seed, config_hash(first_config)].span())
}

/// The only first state a seed and a configuration give.
pub fn first_state(seed: felt252, config: VaultConfig) -> VaultState {
    VaultState {
        id: vault_id(seed, @config),
        seed,
        config,
        nonce: 0,
        change: 0,
        change_after: 0,
        recovery: 0,
        recovery_after: 0,
    }
}

pub fn state_commitment(state: @VaultState) -> felt252 {
    let mut data = array![STATE_TAG];
    state.serialize(ref data);
    core::poseidon::poseidon_hash_span(data.span())
}

/// Spends a state: only the seed (never published) links it to its vault, and the id ties it to
/// this vault alone (another vault made with the same seed spends its own).
pub fn state_nullifier(seed: felt252, id: felt252, nonce: u64) -> felt252 {
    core::poseidon::poseidon_hash_span(array![NF_TAG, seed, id, nonce.into()].span())
}

pub fn config_hash(config: @VaultConfig) -> felt252 {
    let mut data = array![CONFIG_TAG];
    config.serialize(ref data);
    core::poseidon::poseidon_hash_span(data.span())
}

/// Recovery's pending hash: only owners and threshold.
pub fn recovery_hash(owners: Span<Owner>, threshold: u32) -> felt252 {
    let mut data = array![CONFIG_TAG, 'recovery'];
    owners.serialize(ref data);
    threshold.serialize(ref data);
    core::poseidon::poseidon_hash_span(data.span())
}

pub fn action_hash(action: @ShieldedAction) -> felt252 {
    let mut data = array![ACTION_TAG];
    action.serialize(ref data);
    core::poseidon::poseidon_hash_span(data.span())
}

/// What owners (or guardians) sign: this action on this state, on this contract and network.
pub fn approval_digest(
    chain_id: felt252, contract: ContractAddress, commitment: felt252, action_hash: felt252,
) -> felt252 {
    core::poseidon::poseidon_hash_span(
        array![APPROVAL_TAG, chain_id, contract.into(), commitment, action_hash].span(),
    )
}

/// Tag of a role leaf a shielded vault inserted: only that vault reproduces it.
pub fn leaf_owner_tag(vault_id: felt252, salt: felt252) -> felt252 {
    core::poseidon::poseidon_hash_span(array![OWNER_TAG_TAG, vault_id, salt].span())
}

pub fn batch_message_body(entries: Span<ShieldedEntry>) -> Array<felt252> {
    let mut body = array![BATCH_TAG, entries.len().into()];
    for entry in entries {
        body.append(*entry.nullifier);
        body.append(*entry.new_commitment);
        body.append(*entry.effect);
        body.append(*entry.a);
        body.append(*entry.b);
        body.append(*entry.c);
        body.append(*entry.d);
        body.append(*entry.hash_low);
        body.append(*entry.hash_high);
        body.append(*entry.blob_hash);
    }
    body
}

pub fn validate_config(config: @VaultConfig) {
    let owners = (*config.owners).len();
    assert(owners != 0 && owners <= MAX_SIGNERS, errors::BAD_CONFIG);
    assert(*config.threshold != 0 && *config.threshold <= owners, errors::BAD_CONFIG);
    let guardians = (*config.guardians).len();
    assert(guardians <= MAX_SIGNERS, errors::BAD_CONFIG);
    assert(*config.guardian_threshold <= guardians, errors::BAD_CONFIG);
    assert(
        *config.admin_delay <= MAX_DELAY && *config.recovery_delay <= MAX_DELAY, errors::BAD_CONFIG,
    );
    assert_signers(*config.owners);
    assert_signers(*config.guardians);
}

/// Distinct, each of a kind that can sign.
fn assert_signers(list: Span<Owner>) {
    let mut i = 0;
    while i != list.len() {
        let signer = *list[i];
        assert(signer.id != 0 && signer.kind <= crate::vault::SIGNER_SOLANA, errors::BAD_CONFIG);
        let mut j = i + 1;
        while j != list.len() {
            assert(*list[i] != *list[j], errors::BAD_CONFIG);
            j += 1;
        }
        i += 1;
    }
}

fn contains(list: Span<Owner>, who: Owner) -> bool {
    for item in list {
        if *item == who {
            return true;
        }
    }
    false
}

/// At least `threshold` distinct members of `signers` approved `action`, whose approval digest (on
/// the vault's state) is `digest`.
pub fn assert_approved(
    signers: Span<Owner>,
    threshold: u32,
    approvals: Span<Approval>,
    digest: felt252,
    action: @ShieldedAction,
) {
    let mut seen: Array<Owner> = array![];
    // The typed data's hash, once, if someone signed it.
    let mut typed: Option<u256> = None;
    for approval in approvals {
        let signer = *approval.signer;
        assert(contains(signers, signer), errors::NOT_A_SIGNER);
        assert(!contains(seen.span(), signer), errors::DUPLICATE_SIGNER);
        let signature = *approval.signature;
        let valid = if signer.kind == SIGNER_ETHEREUM
            && signature.len() == 6
            && *signature[5] == 1 {
            let hash = match typed {
                Some(hash) => hash,
                None => crate::clear_signing::typed_approval(action, digest),
            };
            typed = Some(hash);
            crate::vault::is_eth_signature(signer.id, hash, signature.slice(0, 5))
        } else {
            crate::vault::is_valid_signer_signature(signer, digest, signature)
        };
        assert(valid, errors::INVALID_SIGNATURE);
        seen.append(signer);
    }
    assert(threshold != 0 && seen.len() >= threshold, errors::THRESHOLD_NOT_MET);
}

#[starknet::contract(account)]
pub mod ShieldedVaults {
    use core::dict::Felt252Dict;
    use starknet::account::Call;
    use starknet::storage::{
        Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess,
        StoragePointerWriteAccess,
    };
    use starknet::syscalls::send_message_to_l1_syscall;
    use starknet::{
        ContractAddress, SyscallResultTrait, VALIDATED, get_block_timestamp, get_contract_address,
        get_tx_info,
    };
    use crate::eth_tx::signing_hash;
    use crate::role_tree::{role_leaf, wallet_path};
    use crate::shared_gate::{ISharedGateDispatcher, ISharedGateDispatcherTrait};
    use crate::vault::DOMAIN_SECP256K1;
    use crate::vault_hub::{IVaultHubDispatcher, IVaultHubDispatcherTrait, payload_hash};
    use crate::virtual_os::{
        assert_proven_message, assert_virtual_account_call, message_hash, message_payload,
    };
    use super::{
        EFFECT_INSERT_ROLE, EFFECT_NONE, EFFECT_SET_ROLE, EFFECT_SIGN, ShieldedAction,
        ShieldedEntry, ShieldedRequest, VaultState, action_hash, approval_digest, assert_approved,
        batch_message_body, config_hash, disclosure_tag, errors, first_state, has_property,
        leaf_owner_tag, properties_body, recovery_hash, state_commitment, state_nullifier,
        validate_config,
    };

    #[storage]
    struct Storage {
        hub: ContractAddress,
        gate: ContractAddress,
        proof_validity_blocks: u64,
        /// Out of proven actions only.
        states: Map<felt252, bool>,
        /// Registered by anyone (`create`): each must prove itself when it is opened.
        first_states: Map<felt252, bool>,
        nullifiers: Map<felt252, bool>,
        attested: Map<felt252, u64>,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    pub enum Event {
        StatePublished: StatePublished,
        PropertiesAttested: PropertiesAttested,
    }

    #[derive(Drop, starknet::Event)]
    pub struct PropertiesAttested {
        #[key]
        pub tag: felt252,
        pub statement: felt252,
    }

    /// A new state and the blob its owners read it from (encrypted to them by the client).
    #[derive(Drop, starknet::Event)]
    pub struct StatePublished {
        #[key]
        pub commitment: felt252,
        pub blob: Span<felt252>,
    }

    #[constructor]
    fn constructor(
        ref self: ContractState,
        hub: ContractAddress,
        gate: ContractAddress,
        proof_validity_blocks: u64,
    ) {
        self.hub.write(hub);
        self.gate.write(gate);
        self.proof_validity_blocks.write(proof_validity_blocks);
    }

    #[abi(embed_v0)]
    impl ShieldedVaultsImpl of super::IShieldedVaults<ContractState> {
        fn get_hub(self: @ContractState) -> ContractAddress {
            self.hub.read()
        }

        fn get_gate(self: @ContractState) -> ContractAddress {
            self.gate.read()
        }

        fn is_state(self: @ContractState, commitment: felt252) -> bool {
            self.states.read(commitment)
        }

        fn is_first_state(self: @ContractState, commitment: felt252) -> bool {
            self.first_states.read(commitment)
        }

        fn is_spent(self: @ContractState, nullifier: felt252) -> bool {
            self.nullifiers.read(nullifier)
        }

        fn create(ref self: ContractState, commitment: felt252, blob: Span<felt252>) {
            // Unchecked here, and kept apart from the proven states: whoever opens it must show it
            // is the first state of its own seed and configuration. Again is fine: someone who
            // copies a commitment to publish it first, with a useless blob, changes nothing.
            assert(commitment != 0, errors::BAD_REQUEST);
            self.first_states.write(commitment, true);
            self.emit(StatePublished { commitment, blob });
        }

        fn attest_properties(
            ref self: ContractState, tag: felt252, at: u64, properties: Span<(u8, felt252)>,
        ) {
            let this = get_contract_address();
            let body = properties_body(tag, at, properties);
            let payload = message_payload(this, body.span());
            assert_proven_message(
                message_hash(this, payload.span()), self.proof_validity_blocks.read(),
            );
            let statement = core::poseidon::poseidon_hash_span(body.span());
            if self.attested.read(statement) == 0 {
                self.attested.write(statement, starknet::get_block_number());
            }
            self.emit(PropertiesAttested { tag, statement });
        }

        fn attested_at(self: @ContractState, statement: felt252) -> u64 {
            self.attested.read(statement)
        }

        fn publish_batch(
            ref self: ContractState, entries: Span<ShieldedEntry>, blobs: Span<Span<felt252>>,
        ) {
            assert(!entries.is_empty(), errors::EMPTY_BATCH);
            assert(blobs.len() == entries.len(), errors::BAD_BLOB);
            let this = get_contract_address();
            let payload = message_payload(this, batch_message_body(entries).span());
            assert_proven_message(
                message_hash(this, payload.span()), self.proof_validity_blocks.read(),
            );
            let hub = IVaultHubDispatcher { contract_address: self.hub.read() };
            let gate = ISharedGateDispatcher { contract_address: self.gate.read() };
            let mut i = 0;
            while i != entries.len() {
                let entry = *entries[i];
                let blob = *blobs[i];
                assert(
                    core::poseidon::poseidon_hash_span(blob) == entry.blob_hash, errors::BAD_BLOB,
                );
                assert(!self.nullifiers.read(entry.nullifier), errors::STATE_SPENT);
                self.nullifiers.write(entry.nullifier, true);
                self.states.write(entry.new_commitment, true);
                if entry.effect == EFFECT_SIGN {
                    let domain: u64 = entry.b.try_into().unwrap();
                    hub
                        .request_shielded_signature(
                            entry.a,
                            domain,
                            u256 {
                                low: entry.hash_low.try_into().unwrap(),
                                high: entry.hash_high.try_into().unwrap(),
                            },
                        );
                } else if entry.effect == EFFECT_INSERT_ROLE {
                    gate.insert_shielded_role(entry.a, entry.b, entry.c);
                } else if entry.effect == EFFECT_SET_ROLE {
                    gate.set_shielded_role(entry.a.try_into().unwrap(), entry.b, entry.c, entry.d);
                }
                self.emit(StatePublished { commitment: entry.new_commitment, blob });
                i += 1;
            }
        }
    }

    /// Virtual transaction entry points (zero-fee, proven off chain, never accepted on chain).
    #[abi(embed_v0)]
    impl VirtualImpl of super::IVirtualShieldedAccount<ContractState> {
        fn __validate__(self: @ContractState, calls: Array<Call>) -> felt252 {
            assert_virtual_account_call();
            VALIDATED
        }

        /// `calls = [Call { to: this, selector: "authorize_actions", calldata:
        /// Span<ShieldedRequest> }]`
        fn __execute__(ref self: ContractState, calls: Array<Call>) {
            assert_virtual_account_call();
            assert(calls.len() == 1, errors::BAD_REQUEST);
            let call = calls[0];
            let this = get_contract_address();
            assert(*call.to == this, errors::BAD_REQUEST);
            let mut calldata = *call.calldata;
            if *call.selector == selector!("prove_properties") {
                self.prove_properties(calldata);
                return;
            }
            assert(*call.selector == selector!("authorize_actions"), errors::BAD_REQUEST);
            let requests = Serde::<Span<ShieldedRequest>>::deserialize(ref calldata)
                .expect(errors::BAD_REQUEST);
            assert(calldata.is_empty() && !requests.is_empty(), errors::BAD_REQUEST);
            let chain_id = get_tx_info().chain_id;
            let now = get_block_timestamp();
            // States created / spent earlier in this batch (a vault can chain actions).
            let mut created: Felt252Dict<bool> = Default::default();
            let mut spent: Felt252Dict<bool> = Default::default();
            let mut entries: Array<ShieldedEntry> = array![];
            for request in requests {
                let state = *request.state;
                let commitment = state_commitment(@state);
                self.assert_known(@state, commitment, created.get(commitment));
                let nullifier = state_nullifier(state.seed, state.id, state.nonce);
                assert(
                    !self.nullifiers.read(nullifier) && !spent.get(nullifier), errors::STATE_SPENT,
                );
                spent.insert(nullifier, true);
                validate_config(@state.config);
                let digest = approval_digest(
                    chain_id, this, commitment, action_hash(request.action),
                );
                let id = state.id;
                let mut next = state;
                next.nonce = state.nonce + 1;
                let mut effect = EFFECT_NONE;
                let (mut a, mut b, mut c, mut d) = (0, 0, 0, 0);
                let mut hash: u256 = 0;
                match request.action.clone() {
                    ShieldedAction::SignForeign((wallet_secret, domain, chain, payload)) => {
                        self.owners_approved(@state, *request.approvals, digest, request.action);
                        assert(chain != 0, errors::BAD_CHAIN);
                        hash = payload_hash(domain, @payload);
                        effect = EFFECT_SIGN;
                        a = wallet_path(id, wallet_secret, domain, chain);
                        b = domain.into();
                        c = chain;
                    },
                    ShieldedAction::SignEvm((
                        wallet_secret, tx,
                    )) => {
                        self.owners_approved(@state, *request.approvals, digest, request.action);
                        assert(tx.chain_id != 0, errors::BAD_CHAIN);
                        hash = signing_hash(@tx);
                        effect = EFFECT_SIGN;
                        a = wallet_path(id, wallet_secret, DOMAIN_SECP256K1, tx.chain_id.into());
                        b = DOMAIN_SECP256K1.into();
                        c = tx.chain_id.into();
                    },
                    ShieldedAction::RegisterRole((inner, budget_note, owner_salt)) => {
                        self.owners_approved(@state, *request.approvals, digest, request.action);
                        assert(inner != 0, errors::BAD_REQUEST);
                        effect = EFFECT_INSERT_ROLE;
                        a = role_leaf(id, inner);
                        b = budget_note;
                        c = leaf_owner_tag(id, owner_salt);
                    },
                    ShieldedAction::SetRole((index, owner_salt, inner, budget_note)) => {
                        self.owners_approved(@state, *request.approvals, digest, request.action);
                        effect = EFFECT_SET_ROLE;
                        a = index.into();
                        b = leaf_owner_tag(id, owner_salt);
                        c = if inner == 0 {
                            0
                        } else {
                            role_leaf(id, inner)
                        };
                        d = budget_note;
                    },
                    ShieldedAction::ProposeConfig(config) => {
                        self.owners_approved(@state, *request.approvals, digest, request.action);
                        validate_config(@config);
                        next.change = config_hash(@config);
                        next.change_after = now + state.config.admin_delay;
                    },
                    ShieldedAction::ProposeRecovery((owners, threshold)) => {
                        let guardians = state.config.guardian_threshold;
                        assert(guardians != 0, errors::RECOVERY_DISABLED);
                        assert_approved(
                            state.config.guardians,
                            guardians,
                            *request.approvals,
                            digest,
                            request.action,
                        );
                        // Refused now if it could not be installed later.
                        let mut recovered = state.config;
                        recovered.owners = owners;
                        recovered.threshold = threshold;
                        validate_config(@recovered);
                        next.recovery = recovery_hash(owners, threshold);
                        next.recovery_after = now + state.config.recovery_delay;
                    },
                    ShieldedAction::CancelChange => {
                        self.owners_approved(@state, *request.approvals, digest, request.action);
                        assert(state.change != 0, errors::NOTHING_PENDING);
                        next.change = 0;
                        next.change_after = 0;
                    },
                    ShieldedAction::CancelRecovery => {
                        self.owners_approved(@state, *request.approvals, digest, request.action);
                        assert(state.recovery != 0, errors::NOTHING_PENDING);
                        next.recovery = 0;
                        next.recovery_after = 0;
                    },
                    ShieldedAction::ApplyConfig(config) => {
                        assert(state.change != 0, errors::NOTHING_PENDING);
                        assert(now >= state.change_after, errors::DELAY_NOT_ELAPSED);
                        assert(config_hash(@config) == state.change, errors::PENDING_MISMATCH);
                        validate_config(@config);
                        // A recovery asked by other guardians, or under other rules, goes with
                        // them.
                        if config.guardians != state.config.guardians
                            || config.guardian_threshold != state.config.guardian_threshold
                            || config.recovery_delay != state.config.recovery_delay {
                            next.recovery = 0;
                            next.recovery_after = 0;
                        }
                        next.config = config;
                        next.change = 0;
                        next.change_after = 0;
                    },
                    ShieldedAction::ApplyRecovery((
                        owners, threshold,
                    )) => {
                        assert(state.recovery != 0, errors::NOTHING_PENDING);
                        assert(now >= state.recovery_after, errors::DELAY_NOT_ELAPSED);
                        assert(
                            recovery_hash(owners, threshold) == state.recovery,
                            errors::PENDING_MISMATCH,
                        );
                        next.config.owners = owners;
                        next.config.threshold = threshold;
                        validate_config(@next.config);
                        next.recovery = 0;
                        next.recovery_after = 0;
                        // What the former owners had asked goes with them.
                        next.change = 0;
                        next.change_after = 0;
                    },
                }
                let new_commitment = state_commitment(@next);
                created.insert(new_commitment, true);
                entries
                    .append(
                        ShieldedEntry {
                            nullifier,
                            new_commitment,
                            effect,
                            a,
                            b,
                            c,
                            d,
                            hash_low: hash.low.into(),
                            hash_high: hash.high.into(),
                            blob_hash: *request.blob_hash,
                        },
                    );
            }
            let payload = message_payload(this, batch_message_body(entries.span()).span());
            send_message_to_l1_syscall(to_address: 0, payload: payload.span()).unwrap_syscall();
        }
    }

    #[generate_trait]
    impl InternalImpl of InternalTrait {
        /// Virtual: `(state, challenge, properties)`; the state must be current (known, not
        /// spent); every property must hold. Message: `properties_body`.
        fn prove_properties(ref self: ContractState, calldata: Span<felt252>) {
            let mut data = calldata;
            let state = Serde::<VaultState>::deserialize(ref data).expect(errors::BAD_REQUEST);
            let challenge = Serde::<felt252>::deserialize(ref data).expect(errors::BAD_REQUEST);
            let properties = Serde::<Span<(u8, felt252)>>::deserialize(ref data)
                .expect(errors::BAD_REQUEST);
            assert(data.is_empty() && !properties.is_empty(), errors::BAD_REQUEST);
            self.assert_known(@state, state_commitment(@state), false);
            assert(
                !self.nullifiers.read(state_nullifier(state.seed, state.id, state.nonce)),
                errors::STATE_SPENT,
            );
            for p in properties {
                let (kind, bound) = *p;
                assert(has_property(@state, kind, bound), errors::PROPERTY_FALSE);
            }
            let tag = disclosure_tag(state.id, challenge);
            let this = get_contract_address();
            let body = properties_body(tag, get_block_timestamp(), properties);
            send_message_to_l1_syscall(
                to_address: 0, payload: message_payload(this, body.span()).span(),
            )
                .unwrap_syscall();
        }

        /// A state that counts: out of a proven action (on chain, or `earlier` in this batch), or a
        /// registered first state that proves itself.
        fn assert_known(
            self: @ContractState, state: @VaultState, commitment: felt252, earlier: bool,
        ) {
            if *state.nonce == 0 {
                assert(
                    *state == first_state(*state.seed, *state.config), errors::NOT_A_FIRST_STATE,
                );
                assert(self.first_states.read(commitment), errors::UNKNOWN_STATE);
            } else {
                assert(earlier || self.states.read(commitment), errors::UNKNOWN_STATE);
            }
        }

        fn owners_approved(
            self: @ContractState,
            state: @VaultState,
            approvals: Span<super::Approval>,
            digest: felt252,
            action: @ShieldedAction,
        ) {
            assert_approved(
                *state.config.owners, *state.config.threshold, approvals, digest, action,
            );
        }
    }
}
