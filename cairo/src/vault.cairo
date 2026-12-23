//! Euthyna vault on Starknet.
//!
//! The organisation's authority: owners, threshold, admin delay, guardians, and the actions they
//! approve. Wallets on other chains are keys of the NEAR MPC network, derived from (NEAR signer
//! arm, "euthyna/<vault>/<path_id>"): they depend on the vault address only, so replacing owners
//! (rotation, recovery) never changes any wallet address.
//!
//! Signers (owners and guardians), any mix:
//! - Starknet account (Ready, Braavos, multisig...): calls `approve`, or relays its SNIP-6
//! signature;
//! - Ethereum key (MetaMask, Rabby, Ledger...): `personal_sign` of the digest, relayed by anyone;
//! - passkey (Face ID, Touch ID, Android, YubiKey): WebAuthn assertion over the digest.
//!
//! Proposals store only the hash of the action: the content stays private until execution.
//! Admin actions (owners, guardians, thresholds, delays) wait `admin_delay` after the threshold.
//!
//! Recovery: guardians can replace the whole owner set, after `recovery_delay` from the moment
//! the guardian threshold is reached. During that delay the owners can cancel it
//! (`Action::CancelRecovery`, no delay).
use starknet::ContractAddress;
use starknet::account::Call;

pub const SIGNER_STARKNET: u8 = 0;
pub const SIGNER_ETHEREUM: u8 = 1;
pub const SIGNER_PASSKEY: u8 = 2;
/// An email guardian (`email` module): DKIM-signed email whose subject holds the digest.
pub const SIGNER_EMAIL: u8 = 3;
/// A Bitcoin wallet (`bitcoin` module): BIP-137 message signature of the digest.
pub const SIGNER_BITCOIN: u8 = 4;
/// A Starknet wallet (`wallets` module): SNIP-12 typed data checked by the account.
pub const SIGNER_STARKNET_WALLET: u8 = 5;
/// A Solana wallet (`wallets` module): ed25519 signature of the message `0x<digest>`.
pub const SIGNER_SOLANA: u8 = 6;
pub const OWNER_STARKNET: u8 = SIGNER_STARKNET;
pub const OWNER_ETHEREUM: u8 = SIGNER_ETHEREUM;
pub const OWNER_PASSKEY: u8 = SIGNER_PASSKEY;
pub const DOMAIN_SECP256K1: u64 = 0;
pub const DOMAIN_ED25519: u64 = 1;
pub const APPROVAL_TAG: felt252 = 'EUTHYNA_VAULT_APPROVAL_V1';
pub const ACTION_TAG: felt252 = 'EUTHYNA_VAULT_ACTION_V1';
pub const RECOVERY_TAG: felt252 = 'EUTHYNA_VAULT_RECOVERY_V1';
pub const OWNERS_TAG: felt252 = 'EUTHYNA_VAULT_OWNERS_V1';
pub const PROPOSE_TAG: felt252 = 'EUTHYNA_VAULT_PROPOSE_V1';

pub mod errors {
    pub const NOT_OWNER: felt252 = 'NOT_OWNER';
    pub const NOT_GUARDIAN: felt252 = 'NOT_GUARDIAN';
    pub const UNKNOWN_PROPOSAL: felt252 = 'UNKNOWN_PROPOSAL';
    pub const UNKNOWN_RECOVERY: felt252 = 'UNKNOWN_RECOVERY';
    pub const ALREADY_APPROVED: felt252 = 'ALREADY_APPROVED';
    pub const ALREADY_EXECUTED: felt252 = 'ALREADY_EXECUTED';
    pub const RECOVERY_CANCELLED: felt252 = 'RECOVERY_CANCELLED';
    pub const RECOVERY_DISABLED: felt252 = 'RECOVERY_DISABLED';
    pub const ACTION_MISMATCH: felt252 = 'ACTION_MISMATCH';
    pub const OWNERS_MISMATCH: felt252 = 'OWNERS_MISMATCH';
    pub const THRESHOLD_NOT_MET: felt252 = 'THRESHOLD_NOT_MET';
    pub const DELAY_NOT_ELAPSED: felt252 = 'DELAY_NOT_ELAPSED';
    pub const INVALID_SIGNATURE: felt252 = 'INVALID_SIGNATURE';
    pub const BAD_THRESHOLD: felt252 = 'BAD_THRESHOLD';
    pub const OWNER_EXISTS: felt252 = 'OWNER_EXISTS';
    pub const GUARDIAN_EXISTS: felt252 = 'GUARDIAN_EXISTS';
    pub const BAD_SIGNER: felt252 = 'BAD_SIGNER';
}

/// Owner or guardian. `id`: Starknet account address, Ethereum address, or `passkey_id(x, y)`.
#[derive(Serde, Copy, Drop, PartialEq, Debug, starknet::Store)]
pub struct Owner {
    pub kind: u8,
    pub id: felt252,
}

#[derive(Serde, Drop, Clone, Debug)]
pub struct VaultConfig {
    pub owners: Span<Owner>,
    pub threshold: u32,
    pub admin_delay: u64,
    pub guardians: Span<Owner>,
    /// 0 disables recovery.
    pub guardian_threshold: u32,
    pub recovery_delay: u64,
}

#[derive(Serde, Drop, Clone)]
pub enum Action {
    /// Ask the NEAR MPC to sign `payload` with a vault wallet: `(wallet_secret, domain, chain,
    /// payload)` (secp256k1: 32-byte hash for EVM / Bitcoin; ed25519: Solana message bytes).
    /// `chain`: an EVM chain id or a short string ('bitcoin', 'solana'...). The wallet is
    /// `role_tree::wallet_path(vault, wallet_secret, domain, chain)`: one per curve and chain.
    SignForeign: (felt252, u64, felt252, ByteArray),
    /// Starknet calls made by the vault (its own tokens, administration of its gate, ...).
    Call: Span<Call>,
    /// Owner approval of a hash for an account the vault owns (e.g. a STRK20 private transaction
    /// of a `PrivateRoleAccount`): only the hash is public.
    ApproveHash: (ContractAddress, felt252),
    AddOwner: Owner,
    RemoveOwner: Owner,
    SetThreshold: u32,
    SetAdminDelay: u64,
    AddGuardian: Owner,
    RemoveGuardian: Owner,
    SetGuardianThreshold: u32,
    SetRecoveryDelay: u64,
    /// Owners stop a recovery started by guardians (immediate).
    CancelRecovery: u64,
}

#[derive(Serde, Copy, Drop, PartialEq, Debug, starknet::Store)]
pub struct Proposal {
    pub action_hash: felt252,
    pub proposed_at: u64,
    pub executed: bool,
}

#[derive(Serde, Copy, Drop, PartialEq, Debug, starknet::Store)]
pub struct Recovery {
    /// `owners_hash(new owners, new threshold)`.
    pub owners_hash: felt252,
    pub executed: bool,
    pub cancelled: bool,
}

/// SNIP-6 (Starknet account signature check).
#[starknet::interface]
pub trait ISnip6<T> {
    fn is_valid_signature(self: @T, hash: felt252, signature: Array<felt252>) -> felt252;
}

#[starknet::interface]
pub trait IEuthynaVault<T> {
    fn get_hub(self: @T) -> ContractAddress;
    fn get_owners(self: @T) -> Array<Owner>;
    fn get_threshold(self: @T) -> u32;
    fn get_admin_delay(self: @T) -> u64;
    fn get_guardians(self: @T) -> Array<Owner>;
    fn get_guardian_threshold(self: @T) -> u32;
    fn get_recovery_delay(self: @T) -> u64;
    fn get_proposal(self: @T, id: u64) -> Proposal;
    fn approvals(self: @T, id: u64) -> u32;
    fn is_hash_approved(self: @T, account: ContractAddress, hash: felt252) -> bool;
    fn approval_digest(self: @T, id: u64) -> felt252;
    fn propose(ref self: T, action_hash: felt252) -> u64;
    /// Gasless proposal: any owner kind signs `propose_digest(action_hash)`, anyone relays.
    fn propose_with_signature(
        ref self: T, action_hash: felt252, signer: Owner, signature: Span<felt252>,
    ) -> u64;
    /// Bound to a per-vault nonce: a relayed proposal signature can be used once.
    fn propose_digest(self: @T, action_hash: felt252) -> felt252;
    /// Starknet owner, calling directly.
    fn approve(ref self: T, id: u64);
    /// Any owner kind, signature relayed by anyone.
    fn approve_with_signature(ref self: T, id: u64, signer: Owner, signature: Span<felt252>);
    /// Anyone can execute once the threshold (and the delay for admin actions) is met.
    fn execute(ref self: T, id: u64, action: Action);
    fn get_recovery(self: @T, id: u64) -> Recovery;
    fn recovery_approvals(self: @T, id: u64) -> u32;
    fn recovery_digest(self: @T, id: u64) -> felt252;
    /// Anyone can open a recovery request; only guardians' approvals give it effect.
    fn propose_recovery(ref self: T, owners_hash: felt252) -> u64;
    fn approve_recovery(ref self: T, id: u64);
    fn approve_recovery_with_signature(
        ref self: T, id: u64, guardian: Owner, signature: Span<felt252>,
    );
    fn execute_recovery(ref self: T, id: u64, owners: Span<Owner>, threshold: u32);
}

pub fn action_hash(action: @Action) -> felt252 {
    let mut data = array![ACTION_TAG];
    action.serialize(ref data);
    core::poseidon::poseidon_hash_span(data.span())
}

pub fn owners_hash(owners: Span<Owner>, threshold: u32) -> felt252 {
    let mut data = array![OWNERS_TAG];
    owners.serialize(ref data);
    threshold.serialize(ref data);
    core::poseidon::poseidon_hash_span(data.span())
}

pub fn is_admin_action(action: @Action) -> bool {
    match action {
        Action::AddOwner(_) | Action::RemoveOwner(_) | Action::SetThreshold(_) |
        Action::SetAdminDelay(_) | Action::AddGuardian(_) | Action::RemoveGuardian(_) |
        Action::SetGuardianThreshold(_) | Action::SetRecoveryDelay(_) => true,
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

/// `[r_low, r_high, s_low, s_high, y_parity]` over `hash`, by the Ethereum address `id`.
pub fn is_eth_signature(id: felt252, hash: u256, signature: Span<felt252>) -> bool {
    if signature.len() != 5 {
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
    let eth_address: starknet::EthAddress = match id.try_into() {
        Some(a) => a,
        None => { return false; },
    };
    let sig = starknet::secp256_trait::signature_from_vrs(
        if y_parity == 1 {
            28
        } else {
            27
        },
        u256 { low: r_low, high: r_high },
        u256 { low: s_low, high: s_high },
    );
    starknet::eth_signature::is_eth_signature_valid(hash, sig, eth_address).is_ok()
}

/// Signature of `signer` over `digest`:
/// - Starknet: SNIP-6 `is_valid_signature` of the account;
/// - Ethereum: `[r_low, r_high, s_low, s_high, y_parity]`, `personal_sign`;
/// - passkey: serialized `WebauthnSignature` with `digest` as challenge.
pub fn is_valid_signer_signature(signer: Owner, digest: felt252, signature: Span<felt252>) -> bool {
    if signer.kind == SIGNER_STARKNET {
        let account: ContractAddress = match signer.id.try_into() {
            Some(a) => a,
            None => { return false; },
        };
        let mut sig = array![];
        for felt in signature {
            sig.append(*felt);
        }
        return ISnip6Dispatcher { contract_address: account }
            .is_valid_signature(digest, sig) == starknet::VALIDATED;
    }
    if signer.kind == SIGNER_ETHEREUM {
        return is_eth_signature(signer.id, eth_personal_sign_hash(digest.into()), signature);
    }
    if signer.kind == SIGNER_PASSKEY {
        let mut data = signature;
        return match Serde::<crate::webauthn::WebauthnSignature>::deserialize(ref data) {
            Some(webauthn) => data.is_empty()
                && crate::webauthn::verify(signer.id, digest, @webauthn),
            None => false,
        };
    }
    if signer.kind == SIGNER_BITCOIN {
        return crate::bitcoin::verify_bitcoin_approval(signer.id, digest, signature);
    }
    if signer.kind == SIGNER_STARKNET_WALLET {
        return crate::wallets::verify_starknet_wallet_approval(signer.id, digest, signature);
    }
    if signer.kind == SIGNER_SOLANA {
        return crate::wallets::verify_solana_approval(signer.id, digest, signature);
    }
    if signer.kind == SIGNER_EMAIL {
        let mut data = signature;
        return match Serde::<crate::email::EmailSignature>::deserialize(ref data) {
            Some(email) => data.is_empty()
                && crate::email::verify_email_approval(signer.id, digest, @email),
            None => false,
        };
    }
    false
}

#[starknet::contract]
pub mod EuthynaVault {
    use core::num::traits::Zero;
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
        APPROVAL_TAG, Action, Owner, PROPOSE_TAG, Proposal, RECOVERY_TAG, Recovery, SIGNER_ETHEREUM,
        SIGNER_PASSKEY, SIGNER_STARKNET, VaultConfig, action_hash, errors, is_admin_action,
        is_valid_signer_signature, owners_hash,
    };

    #[storage]
    struct Storage {
        hub: ContractAddress,
        owners: Map<u32, Owner>,
        owner_count: u32,
        threshold: u32,
        admin_delay: u64,
        guardians: Map<u32, Owner>,
        guardian_count: u32,
        guardian_threshold: u32,
        recovery_delay: u64,
        next_proposal: u64,
        propose_nonce: u64,
        proposals: Map<u64, Proposal>,
        /// (proposal, signer kind, signer id) -> approved
        approved: Map<(u64, u8, felt252), bool>,
        /// When the threshold was first met (admin delay starts there).
        threshold_met_at: Map<u64, u64>,
        approved_hashes: Map<(ContractAddress, felt252), bool>,
        next_recovery: u64,
        recoveries: Map<u64, Recovery>,
        recovery_approved: Map<(u64, u8, felt252), bool>,
        recovery_met_at: Map<u64, u64>,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    pub enum Event {
        Proposed: Proposed,
        Approved: Approved,
        Executed: Executed,
        RecoveryProposed: RecoveryProposed,
        RecoveryApproved: RecoveryApproved,
        RecoveryExecuted: RecoveryExecuted,
        RecoveryCancelled: RecoveryCancelled,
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

    #[derive(Drop, starknet::Event)]
    pub struct RecoveryProposed {
        #[key]
        pub id: u64,
        pub owners_hash: felt252,
    }

    #[derive(Drop, starknet::Event)]
    pub struct RecoveryApproved {
        #[key]
        pub id: u64,
        pub guardian: Owner,
    }

    #[derive(Drop, starknet::Event)]
    pub struct RecoveryExecuted {
        #[key]
        pub id: u64,
    }

    #[derive(Drop, starknet::Event)]
    pub struct RecoveryCancelled {
        #[key]
        pub id: u64,
    }

    #[constructor]
    fn constructor(ref self: ContractState, hub: ContractAddress, config: VaultConfig) {
        self.hub.write(hub);
        for owner in config.owners {
            self.add_owner(*owner);
        }
        self.set_threshold(config.threshold);
        self.admin_delay.write(config.admin_delay);
        for guardian in config.guardians {
            self.add_guardian(*guardian);
        }
        self.set_guardian_threshold(config.guardian_threshold);
        self.recovery_delay.write(config.recovery_delay);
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

        fn get_guardians(self: @ContractState) -> Array<Owner> {
            let mut out = array![];
            let mut i = 0;
            while i != self.guardian_count.read() {
                out.append(self.guardians.read(i));
                i += 1;
            }
            out
        }

        fn get_guardian_threshold(self: @ContractState) -> u32 {
            self.guardian_threshold.read()
        }

        fn get_recovery_delay(self: @ContractState) -> u64 {
            self.recovery_delay.read()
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
            self.digest(APPROVAL_TAG, id, self.proposals.read(id).action_hash)
        }

        fn propose(ref self: ContractState, action_hash: felt252) -> u64 {
            let owner = self.caller_owner();
            self.create_proposal(action_hash, owner)
        }

        fn propose_with_signature(
            ref self: ContractState, action_hash: felt252, signer: Owner, signature: Span<felt252>,
        ) -> u64 {
            assert(self.is_owner(signer), errors::NOT_OWNER);
            assert(
                is_valid_signer_signature(signer, self.propose_digest(action_hash), signature),
                errors::INVALID_SIGNATURE,
            );
            self.propose_nonce.write(self.propose_nonce.read() + 1);
            self.create_proposal(action_hash, signer)
        }

        fn propose_digest(self: @ContractState, action_hash: felt252) -> felt252 {
            self.digest(PROPOSE_TAG, self.propose_nonce.read(), action_hash)
        }

        fn approve(ref self: ContractState, id: u64) {
            let owner = self.caller_owner();
            self.record_approval(id, owner);
        }

        fn approve_with_signature(
            ref self: ContractState, id: u64, signer: Owner, signature: Span<felt252>,
        ) {
            assert(self.is_owner(signer), errors::NOT_OWNER);
            assert(
                is_valid_signer_signature(signer, self.approval_digest(id), signature),
                errors::INVALID_SIGNATURE,
            );
            self.record_approval(id, signer);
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

        fn get_recovery(self: @ContractState, id: u64) -> Recovery {
            self.recoveries.read(id)
        }

        fn recovery_approvals(self: @ContractState, id: u64) -> u32 {
            let mut count = 0;
            let mut i = 0;
            while i != self.guardian_count.read() {
                let guardian = self.guardians.read(i);
                if self.recovery_approved.read((id, guardian.kind, guardian.id)) {
                    count += 1;
                }
                i += 1;
            }
            count
        }

        fn recovery_digest(self: @ContractState, id: u64) -> felt252 {
            self.digest(RECOVERY_TAG, id, self.recoveries.read(id).owners_hash)
        }

        fn propose_recovery(ref self: ContractState, owners_hash: felt252) -> u64 {
            assert(self.guardian_threshold.read() != 0, errors::RECOVERY_DISABLED);
            assert(owners_hash != 0, errors::OWNERS_MISMATCH);
            let id = self.next_recovery.read() + 1;
            self.next_recovery.write(id);
            self.recoveries.write(id, Recovery { owners_hash, executed: false, cancelled: false });
            self.emit(RecoveryProposed { id, owners_hash });
            id
        }

        fn approve_recovery(ref self: ContractState, id: u64) {
            let guardian = Owner { kind: SIGNER_STARKNET, id: get_caller_address().into() };
            assert(self.is_guardian(guardian), errors::NOT_GUARDIAN);
            self.record_recovery_approval(id, guardian);
        }

        fn approve_recovery_with_signature(
            ref self: ContractState, id: u64, guardian: Owner, signature: Span<felt252>,
        ) {
            assert(self.is_guardian(guardian), errors::NOT_GUARDIAN);
            assert(
                is_valid_signer_signature(guardian, self.recovery_digest(id), signature),
                errors::INVALID_SIGNATURE,
            );
            self.record_recovery_approval(id, guardian);
        }

        fn execute_recovery(ref self: ContractState, id: u64, owners: Span<Owner>, threshold: u32) {
            let mut recovery = self.recoveries.read(id);
            self.assert_recovery_open(recovery);
            assert(owners_hash(owners, threshold) == recovery.owners_hash, errors::OWNERS_MISMATCH);
            let guardian_threshold = self.guardian_threshold.read();
            assert(guardian_threshold != 0, errors::RECOVERY_DISABLED);
            assert(self.recovery_approvals(id) >= guardian_threshold, errors::THRESHOLD_NOT_MET);
            let met_at = self.recovery_met_at.read(id);
            assert(
                met_at != 0 && get_block_timestamp() >= met_at + self.recovery_delay.read(),
                errors::DELAY_NOT_ELAPSED,
            );
            recovery.executed = true;
            self.recoveries.write(id, recovery);
            self.owner_count.write(0);
            for owner in owners {
                self.add_owner(*owner);
            }
            self.set_threshold(threshold);
            self.emit(RecoveryExecuted { id });
        }
    }

    #[generate_trait]
    impl InternalImpl of InternalTrait {
        fn create_proposal(ref self: ContractState, action_hash: felt252, owner: Owner) -> u64 {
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

        fn digest(self: @ContractState, tag: felt252, id: u64, content: felt252) -> felt252 {
            core::poseidon::poseidon_hash_span(
                array![
                    tag, get_tx_info().chain_id, get_contract_address().into(), id.into(), content
                ]
                    .span(),
            )
        }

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

        fn is_guardian(self: @ContractState, guardian: Owner) -> bool {
            let mut i = 0;
            let mut found = false;
            while i != self.guardian_count.read() {
                if self.guardians.read(i) == guardian {
                    found = true;
                    break;
                }
                i += 1;
            }
            found
        }

        fn caller_owner(self: @ContractState) -> Owner {
            let owner = Owner { kind: SIGNER_STARKNET, id: get_caller_address().into() };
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

        fn assert_recovery_open(self: @ContractState, recovery: Recovery) {
            assert(recovery.owners_hash != 0, errors::UNKNOWN_RECOVERY);
            assert(!recovery.executed, errors::ALREADY_EXECUTED);
            assert(!recovery.cancelled, errors::RECOVERY_CANCELLED);
        }

        fn record_recovery_approval(ref self: ContractState, id: u64, guardian: Owner) {
            self.assert_recovery_open(self.recoveries.read(id));
            let key = (id, guardian.kind, guardian.id);
            assert(!self.recovery_approved.read(key), errors::ALREADY_APPROVED);
            self.recovery_approved.write(key, true);
            self.emit(RecoveryApproved { id, guardian });
            if self.recovery_met_at.read(id) == 0
                && self.recovery_approvals(id) >= self.guardian_threshold.read() {
                self.recovery_met_at.write(id, get_block_timestamp());
            }
        }

        fn check_signer(self: @ContractState, signer: Owner) {
            assert(
                signer.kind == SIGNER_STARKNET
                    || signer.kind == SIGNER_ETHEREUM
                    || signer.kind == SIGNER_PASSKEY,
                errors::BAD_SIGNER,
            );
            assert(signer.id.is_non_zero(), errors::BAD_SIGNER);
            if signer.kind == SIGNER_ETHEREUM {
                let _: EthAddress = signer.id.try_into().expect(errors::BAD_SIGNER);
            }
        }

        fn add_owner(ref self: ContractState, owner: Owner) {
            self.check_signer(owner);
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

        fn add_guardian(ref self: ContractState, guardian: Owner) {
            self.check_signer(guardian);
            assert(!self.is_guardian(guardian), errors::GUARDIAN_EXISTS);
            let count = self.guardian_count.read();
            self.guardians.write(count, guardian);
            self.guardian_count.write(count + 1);
        }

        fn remove_guardian(ref self: ContractState, guardian: Owner) {
            let count = self.guardian_count.read();
            let mut i = 0;
            let mut index = count;
            while i != count {
                if self.guardians.read(i) == guardian {
                    index = i;
                    break;
                }
                i += 1;
            }
            assert(index != count, errors::NOT_GUARDIAN);
            self.guardians.write(index, self.guardians.read(count - 1));
            self.guardian_count.write(count - 1);
            assert(self.guardian_threshold.read() <= count - 1, errors::BAD_THRESHOLD);
        }

        /// 0 disables recovery.
        fn set_guardian_threshold(ref self: ContractState, threshold: u32) {
            assert(threshold <= self.guardian_count.read(), errors::BAD_THRESHOLD);
            self.guardian_threshold.write(threshold);
        }

        fn perform(ref self: ContractState, action: Action) {
            match action {
                Action::SignForeign((wallet_secret, domain, chain, payload)) => {
                    IVaultHubDispatcher { contract_address: self.hub.read() }
                        .request_signature(wallet_secret, domain, chain, payload);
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
                Action::AddGuardian(guardian) => self.add_guardian(guardian),
                Action::RemoveGuardian(guardian) => self.remove_guardian(guardian),
                Action::SetGuardianThreshold(threshold) => self.set_guardian_threshold(threshold),
                Action::SetRecoveryDelay(delay) => self.recovery_delay.write(delay),
                Action::CancelRecovery(id) => {
                    let mut recovery = self.recoveries.read(id);
                    self.assert_recovery_open(recovery);
                    recovery.cancelled = true;
                    self.recoveries.write(id, recovery);
                    self.emit(RecoveryCancelled { id });
                },
            }
        }
    }
}
