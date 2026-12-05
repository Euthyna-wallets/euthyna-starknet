//! Euthyna vault on Starknet.
//!
//! The organisation's authority: owners, threshold, admin delay, and the actions they approve.
//! Wallets on other chains are keys of the NEAR MPC network, derived from (NEAR signer arm,
//! "euthyna/<vault>/<path_id>"); the NEAR arm signs only what `VaultHub` publishes for this vault.
//!
//! Proposals store only the hash of the action: the content stays private until execution.
//! Owners:
//! - Starknet accounts (any wallet: Ready, Braavos, multisig...) approve by calling `approve`;
//! - Ethereum keys (MetaMask, Rabby, Ledger...) approve with `personal_sign` over the approval
//!   digest, relayed by anyone (`approve_with_signature`).
//! Admin actions (owners, threshold, delay) wait `admin_delay` seconds after reaching the
//! threshold.
use starknet::ContractAddress;
use starknet::account::Call;

pub const OWNER_STARKNET: u8 = 0;
pub const OWNER_ETHEREUM: u8 = 1;
pub const DOMAIN_SECP256K1: u64 = 0;
pub const DOMAIN_ED25519: u64 = 1;
pub const APPROVAL_TAG: felt252 = 'EUTHYNA_VAULT_APPROVAL_V1';
pub const ACTION_TAG: felt252 = 'EUTHYNA_VAULT_ACTION_V1';

pub mod errors {
    pub const NOT_OWNER: felt252 = 'NOT_OWNER';
    pub const ONLY_SELF: felt252 = 'ONLY_SELF';
    pub const UNKNOWN_PROPOSAL: felt252 = 'UNKNOWN_PROPOSAL';
    pub const ALREADY_APPROVED: felt252 = 'ALREADY_APPROVED';
    pub const ALREADY_EXECUTED: felt252 = 'ALREADY_EXECUTED';
    pub const ACTION_MISMATCH: felt252 = 'ACTION_MISMATCH';
    pub const THRESHOLD_NOT_MET: felt252 = 'THRESHOLD_NOT_MET';
    pub const DELAY_NOT_ELAPSED: felt252 = 'DELAY_NOT_ELAPSED';
    pub const INVALID_SIGNATURE: felt252 = 'INVALID_SIGNATURE';
    pub const BAD_THRESHOLD: felt252 = 'BAD_THRESHOLD';
    pub const OWNER_EXISTS: felt252 = 'OWNER_EXISTS';
    pub const BAD_OWNER: felt252 = 'BAD_OWNER';
}

#[derive(Serde, Copy, Drop, PartialEq, Debug, starknet::Store)]
pub struct Owner {
    pub kind: u8,
    /// Starknet account address, or Ethereum address.
    pub id: felt252,
}

#[derive(Serde, Drop, Clone)]
pub enum Action {
    /// Ask the NEAR MPC to sign `payload` with the vault wallet `path_id`
    /// (secp256k1: 32-byte hash for EVM / Bitcoin; ed25519: Solana message bytes).
    SignForeign: (felt252, u64, ByteArray),
    /// Starknet calls made by the vault (its own tokens, administration of its gate, ...).
    Call: Span<Call>,
    /// Owner approval of a hash for an account the vault owns (e.g. a STRK20 private transaction
    /// of a `PrivateRoleAccount`): only the hash is public.
    ApproveHash: (ContractAddress, felt252),
    AddOwner: Owner,
    RemoveOwner: Owner,
    SetThreshold: u32,
    SetAdminDelay: u64,
}

#[derive(Serde, Copy, Drop, PartialEq, Debug, starknet::Store)]
pub struct Proposal {
    pub action_hash: felt252,
    pub proposed_at: u64,
    pub executed: bool,
}

#[starknet::interface]
pub trait IEuthynaVault<T> {
    fn get_hub(self: @T) -> ContractAddress;
    fn get_owners(self: @T) -> Array<Owner>;
    fn get_threshold(self: @T) -> u32;
    fn get_admin_delay(self: @T) -> u64;
    fn get_proposal(self: @T, id: u64) -> Proposal;
    fn approvals(self: @T, id: u64) -> u32;
    fn is_hash_approved(self: @T, account: ContractAddress, hash: felt252) -> bool;
    fn approval_digest(self: @T, id: u64) -> felt252;
    fn propose(ref self: T, action_hash: felt252) -> u64;
    fn approve(ref self: T, id: u64);
    fn approve_with_signature(
        ref self: T, id: u64, eth_owner: felt252, r: u256, s: u256, y_parity: bool,
    );
    /// Anyone can execute once the threshold (and the delay for admin actions) is met.
    fn execute(ref self: T, id: u64, action: Action);
}

pub fn action_hash(action: @Action) -> felt252 {
    let mut data = array![ACTION_TAG];
    action.serialize(ref data);
    core::poseidon::poseidon_hash_span(data.span())
}

pub fn is_admin_action(action: @Action) -> bool {
    match action {
        Action::AddOwner(_) | Action::RemoveOwner(_) | Action::SetThreshold(_) |
        Action::SetAdminDelay(_) => true,
        _ => false,
    }
}

/// `personal_sign` hash of a 32-byte message: keccak256("\x19Ethereum Signed Message:\n32" || m).
pub fn eth_personal_sign_hash(message: u256) -> u256 {
    let mut data: ByteArray = "\x19Ethereum Signed Message:\n32";
    data.append_word(message.high.into(), 16);
    data.append_word(message.low.into(), 16);
    crate::eth_tx::keccak_be(@data)
}

#[starknet::contract]
pub mod EuthynaVault {
    use core::num::traits::Zero;
    use starknet::secp256_trait::signature_from_vrs;
    use starknet::storage::{
        Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess,
        StoragePointerWriteAccess,
    };
    use starknet::syscalls::call_contract_syscall;
    use starknet::{
        ContractAddress, EthAddress, SyscallResultTrait, get_block_timestamp, get_caller_address,
        get_contract_address, get_tx_info,
    };
    use crate::vault_hub::{IVaultHubDispatcher, IVaultHubDispatcherTrait};
    use super::{
        APPROVAL_TAG, Action, OWNER_ETHEREUM, OWNER_STARKNET, Owner, Proposal, action_hash, errors,
        eth_personal_sign_hash, is_admin_action,
    };

    #[storage]
    struct Storage {
        hub: ContractAddress,
        owners: Map<u32, Owner>,
        owner_count: u32,
        threshold: u32,
        admin_delay: u64,
        next_proposal: u64,
        proposals: Map<u64, Proposal>,
        /// (proposal, owner kind, owner id) -> approved
        approved: Map<(u64, u8, felt252), bool>,
        /// When the threshold was first met (admin delay starts there).
        threshold_met_at: Map<u64, u64>,
        approved_hashes: Map<(ContractAddress, felt252), bool>,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    pub enum Event {
        Proposed: Proposed,
        Approved: Approved,
        Executed: Executed,
    }

    #[derive(Drop, starknet::Event)]
    pub struct Proposed {
        #[key]
        pub id: u64,
        pub action_hash: felt252,
    }

    #[derive(Drop, starknet::Event)]
    pub struct Approved {
        #[key]
        pub id: u64,
        pub owner: Owner,
    }

    #[derive(Drop, starknet::Event)]
    pub struct Executed {
        #[key]
        pub id: u64,
    }

    #[constructor]
    fn constructor(
        ref self: ContractState,
        hub: ContractAddress,
        owners: Span<Owner>,
        threshold: u32,
        admin_delay: u64,
    ) {
        self.hub.write(hub);
        for owner in owners {
            self.add_owner(*owner);
        }
        self.set_threshold(threshold);
        self.admin_delay.write(admin_delay);
    }

    #[abi(embed_v0)]
    impl VaultImpl of super::IEuthynaVault<ContractState> {
        fn get_hub(self: @ContractState) -> ContractAddress {
            self.hub.read()
        }

        fn get_owners(self: @ContractState) -> Array<Owner> {
            let mut out = array![];
            let mut i = 0;
            while i != self.owner_count.read() {
                out.append(self.owners.read(i));
                i += 1;
            }
            out
        }

        fn get_threshold(self: @ContractState) -> u32 {
            self.threshold.read()
        }

        fn get_admin_delay(self: @ContractState) -> u64 {
            self.admin_delay.read()
        }

        fn get_proposal(self: @ContractState, id: u64) -> Proposal {
            self.proposals.read(id)
        }

        fn approvals(self: @ContractState, id: u64) -> u32 {
            let mut count = 0;
            let mut i = 0;
            while i != self.owner_count.read() {
                let owner = self.owners.read(i);
                if self.approved.read((id, owner.kind, owner.id)) {
                    count += 1;
                }
                i += 1;
            }
            count
        }

        fn is_hash_approved(self: @ContractState, account: ContractAddress, hash: felt252) -> bool {
            self.approved_hashes.read((account, hash))
        }

        fn approval_digest(self: @ContractState, id: u64) -> felt252 {
            let proposal = self.proposals.read(id);
            core::poseidon::poseidon_hash_span(
                array![
                    APPROVAL_TAG, get_tx_info().chain_id, get_contract_address().into(), id.into(),
                    proposal.action_hash,
                ]
                    .span(),
            )
        }

        fn propose(ref self: ContractState, action_hash: felt252) -> u64 {
            let owner = self.caller_owner();
            let id = self.next_proposal.read() + 1;
            self.next_proposal.write(id);
            self
                .proposals
                .write(
                    id,
                    Proposal { action_hash, proposed_at: get_block_timestamp(), executed: false },
                );
            self.emit(Proposed { id, action_hash });
            self.record_approval(id, owner);
            id
        }

        fn approve(ref self: ContractState, id: u64) {
            let owner = self.caller_owner();
            self.record_approval(id, owner);
        }

        fn approve_with_signature(
            ref self: ContractState, id: u64, eth_owner: felt252, r: u256, s: u256, y_parity: bool,
        ) {
            let owner = Owner { kind: OWNER_ETHEREUM, id: eth_owner };
            assert(self.is_owner(owner), errors::NOT_OWNER);
            let digest: u256 = self.approval_digest(id).into();
            let signature = signature_from_vrs(if y_parity {
                28
            } else {
                27
            }, r, s);
            let eth_address: EthAddress = eth_owner.try_into().expect(errors::BAD_OWNER);
            assert(
                starknet::eth_signature::is_eth_signature_valid(
                    eth_personal_sign_hash(digest), signature, eth_address,
                )
                    .is_ok(),
                errors::INVALID_SIGNATURE,
            );
            self.record_approval(id, owner);
        }

        fn execute(ref self: ContractState, id: u64, action: Action) {
            let mut proposal = self.proposals.read(id);
            assert(proposal.action_hash != 0, errors::UNKNOWN_PROPOSAL);
            assert(!proposal.executed, errors::ALREADY_EXECUTED);
            assert(action_hash(@action) == proposal.action_hash, errors::ACTION_MISMATCH);
            // Counted on the current owner set: a removed owner's approval no longer counts.
            assert(self.approvals(id) >= self.threshold.read(), errors::THRESHOLD_NOT_MET);
            if is_admin_action(@action) {
                let met_at = self.threshold_met_at.read(id);
                assert(
                    met_at != 0 && get_block_timestamp() >= met_at + self.admin_delay.read(),
                    errors::DELAY_NOT_ELAPSED,
                );
            }
            proposal.executed = true;
            self.proposals.write(id, proposal);
            self.perform(action);
            self.emit(Executed { id });
        }
    }

    #[generate_trait]
    impl InternalImpl of InternalTrait {
        fn is_owner(self: @ContractState, owner: Owner) -> bool {
            let mut i = 0;
            let mut found = false;
            while i != self.owner_count.read() {
                if self.owners.read(i) == owner {
                    found = true;
                    break;
                }
                i += 1;
            }
            found
        }

        fn caller_owner(self: @ContractState) -> Owner {
            let owner = Owner { kind: OWNER_STARKNET, id: get_caller_address().into() };
            assert(self.is_owner(owner), errors::NOT_OWNER);
            owner
        }

        fn record_approval(ref self: ContractState, id: u64, owner: Owner) {
            let proposal = self.proposals.read(id);
            assert(proposal.action_hash != 0, errors::UNKNOWN_PROPOSAL);
            assert(!proposal.executed, errors::ALREADY_EXECUTED);
            assert(!self.approved.read((id, owner.kind, owner.id)), errors::ALREADY_APPROVED);
            self.approved.write((id, owner.kind, owner.id), true);
            self.emit(Approved { id, owner });
            if self.threshold_met_at.read(id) == 0 && self.approvals(id) >= self.threshold.read() {
                self.threshold_met_at.write(id, get_block_timestamp());
            }
        }

        fn add_owner(ref self: ContractState, owner: Owner) {
            assert(owner.kind == OWNER_STARKNET || owner.kind == OWNER_ETHEREUM, errors::BAD_OWNER);
            assert(owner.id.is_non_zero(), errors::BAD_OWNER);
            if owner.kind == OWNER_ETHEREUM {
                let _: EthAddress = owner.id.try_into().expect(errors::BAD_OWNER);
            }
            assert(!self.is_owner(owner), errors::OWNER_EXISTS);
            let count = self.owner_count.read();
            self.owners.write(count, owner);
            self.owner_count.write(count + 1);
        }

        fn remove_owner(ref self: ContractState, owner: Owner) {
            let count = self.owner_count.read();
            let mut i = 0;
            let mut index = count;
            while i != count {
                if self.owners.read(i) == owner {
                    index = i;
                    break;
                }
                i += 1;
            }
            assert(index != count, errors::NOT_OWNER);
            self.owners.write(index, self.owners.read(count - 1));
            self.owner_count.write(count - 1);
            assert(self.threshold.read() <= count - 1, errors::BAD_THRESHOLD);
        }

        fn set_threshold(ref self: ContractState, threshold: u32) {
            assert(threshold >= 1 && threshold <= self.owner_count.read(), errors::BAD_THRESHOLD);
            self.threshold.write(threshold);
        }

        fn perform(ref self: ContractState, action: Action) {
            match action {
                Action::SignForeign((path_id, domain, payload)) => {
                    IVaultHubDispatcher { contract_address: self.hub.read() }
                        .request_signature(path_id, domain, payload);
                },
                Action::Call(calls) => {
                    for call in calls {
                        call_contract_syscall(*call.to, *call.selector, *call.calldata)
                            .unwrap_syscall();
                    }
                },
                Action::ApproveHash((account, hash)) => {
                    self.approved_hashes.write((account, hash), true);
                },
                Action::AddOwner(owner) => self.add_owner(owner),
                Action::RemoveOwner(owner) => self.remove_owner(owner),
                Action::SetThreshold(threshold) => self.set_threshold(threshold),
                Action::SetAdminDelay(delay) => self.admin_delay.write(delay),
            }
        }
    }
}
