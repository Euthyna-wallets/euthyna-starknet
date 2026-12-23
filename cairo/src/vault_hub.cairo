//! Euthyna vault hub: factory and registry of vaults and their role gates, and the single
//! source of signature requests for the NEAR signer arm.
//!
//! The NEAR arm accepts only `SignRequested { path, domain, payload_hash }` events emitted by this
//! hub (checked by the MPC network on Starknet), and signs with the key derived from (NEAR arm,
//! "euthyna/<path>"). A path is `role_tree::wallet_path(vault, wallet secret, curve, chain)`: it
//! names no vault, and no two chains share one.
//!
//! Who can request a signature on a wallet of vault V:
//! - V itself (an `Action::SignForeign` executed by its owners): the hub computes the path from V,
//!   the caller;
//! - a role gate registered by V (legacy, per vault): the hub computes the path from V;
//! - the shared gate, for a role proven in a batch: the proof computed the path from the role's
//!   leaf, and only V can insert leaves naming V;
//! - the shielded vaults, for a vault that is only a commitment: the proof checked its owners'
//!   approvals and computed the path from its hidden id.
use starknet::{ClassHash, ContractAddress};
use crate::vault::VaultConfig;

pub mod errors {
    pub const NOT_A_VAULT: felt252 = 'NOT_A_VAULT';
    pub const NOT_A_GATE: felt252 = 'NOT_A_GATE';
    pub const GATE_EXISTS: felt252 = 'GATE_EXISTS';
    pub const GATE_ADMIN_MISMATCH: felt252 = 'GATE_ADMIN_MISMATCH';
    pub const GATE_HUB_MISMATCH: felt252 = 'GATE_HUB_MISMATCH';
    pub const BAD_DOMAIN: felt252 = 'BAD_DOMAIN';
    pub const BAD_PAYLOAD: felt252 = 'BAD_PAYLOAD';
    pub const NOT_SHARED_GATE: felt252 = 'NOT_SHARED_GATE';
    pub const NOT_SHIELDED_VAULTS: felt252 = 'NOT_SHIELDED_VAULTS';
    pub const BAD_CHAIN: felt252 = 'BAD_CHAIN';
    pub const PUBLIC_VAULTS_DISABLED: felt252 = 'PUBLIC_VAULTS_DISABLED';
}

/// Max ed25519 message size forwarded to the NEAR arm (Solana packet limit).
pub const MAX_ED25519_PAYLOAD: usize = 1232;

#[starknet::interface]
pub trait IVaultHub<T> {
    fn get_vault_class_hash(self: @T) -> ClassHash;
    fn is_vault(self: @T, vault: ContractAddress) -> bool;
    fn gate_vault(self: @T, gate: ContractAddress) -> ContractAddress;
    fn is_requested(self: @T, path_id: felt252, domain: u64, payload_hash: u256) -> bool;
    fn create_vault(ref self: T, config: VaultConfig, salt: felt252) -> ContractAddress;
    /// Called by a vault (through an approved `Action::Call`): attach a role gate it administers.
    fn register_gate(ref self: T, gate: ContractAddress);
    /// Called by a vault: sign `payload` with its wallet `wallet_secret` on `chain`.
    fn request_signature(
        ref self: T, wallet_secret: felt252, domain: u64, chain: felt252, payload: ByteArray,
    );
    /// Called by a registered gate after a proven agent authorization (secp256k1, 32-byte hash).
    fn request_gate_signature(
        ref self: T, wallet_secret: felt252, chain: felt252, payload_hash: u256,
    );
    /// The shared role gate this hub deployed (batched, bundler-proven role requests).
    fn get_shared_gate(self: @T) -> ContractAddress;
    /// Called by the shared gate only: `path_id` was computed inside the proof from the role's
    /// leaf.
    /// `final_l1`: emits `SignRequestedFinal`, which the NEAR arm signs only at L1 finality.
    fn request_shared_signature(
        ref self: T,
        path_id: felt252,
        domain: u64,
        chain: felt252,
        payload_hash: u256,
        final_l1: bool,
    );
    /// The shielded vaults contract this hub deployed (vaults that are only commitments).
    fn get_shielded_vaults(self: @T) -> ContractAddress;
    /// Called by the shielded vaults only: the proof checked the owners' approvals and computed
    /// `path_id` from the vault's hidden id.
    fn request_shielded_signature(ref self: T, path_id: felt252, domain: u64, payload_hash: u256);
}

/// Hash bound in the event: the 32-byte hash itself for secp256k1, keccak256 of the message for
/// ed25519 (the NEAR arm receives the message and checks it against this hash).
pub fn payload_hash(domain: u64, payload: @ByteArray) -> u256 {
    if domain == crate::vault::DOMAIN_SECP256K1 {
        assert(payload.len() == 32, errors::BAD_PAYLOAD);
        let mut value: u256 = 0;
        let mut i = 0;
        while i != 32 {
            value = value * 256 + payload.at(i).unwrap().into();
            i += 1;
        }
        value
    } else {
        assert(domain == crate::vault::DOMAIN_ED25519, errors::BAD_DOMAIN);
        assert(payload.len() != 0 && payload.len() <= MAX_ED25519_PAYLOAD, errors::BAD_PAYLOAD);
        crate::eth_tx::keccak_be(payload)
    }
}

#[starknet::contract]
pub mod VaultHub {
    use core::num::traits::Zero;
    use starknet::storage::{
        Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess,
        StoragePointerWriteAccess,
    };
    use starknet::syscalls::deploy_syscall;
    use starknet::{
        ClassHash, ContractAddress, SyscallResultTrait, get_caller_address, get_contract_address,
    };
    use crate::role_gate::{IRoleGateDispatcher, IRoleGateDispatcherTrait};
    use crate::role_tree::wallet_path;
    use crate::vault::{DOMAIN_ED25519, DOMAIN_SECP256K1, VaultConfig};
    use super::{errors, payload_hash};

    #[storage]
    struct Storage {
        vault_class_hash: ClassHash,
        vaults: Map<ContractAddress, bool>,
        gates: Map<ContractAddress, ContractAddress>,
        requested: Map<(felt252, u64, u256), bool>,
        shared_gate: ContractAddress,
        shielded_vaults: ContractAddress,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    pub enum Event {
        VaultCreated: VaultCreated,
        GateRegistered: GateRegistered,
        SignRequested: SignRequested,
        SignRequestedFinal: SignRequestedFinal,
    }

    #[derive(Drop, starknet::Event)]
    pub struct VaultCreated {
        #[key]
        pub vault: ContractAddress,
    }

    #[derive(Drop, starknet::Event)]
    pub struct GateRegistered {
        #[key]
        pub vault: ContractAddress,
        pub gate: ContractAddress,
    }

    /// Read by the NEAR arm: keys = [selector, path], data = [domain, hash.low, hash.high].
    /// No vault: the path is a hash.
    #[derive(Drop, starknet::Event)]
    pub struct SignRequested {
        #[key]
        pub path_id: felt252,
        pub domain: u64,
        pub payload_hash: u256,
    }

    /// Same fields; the NEAR arm signs it only once its block is accepted on L1.
    #[derive(Drop, starknet::Event)]
    pub struct SignRequestedFinal {
        #[key]
        pub path_id: felt252,
        pub domain: u64,
        pub payload_hash: u256,
    }

    /// Deploys the shared role gate (address fixed by the hub address and the gate class).
    #[constructor]
    fn constructor(
        ref self: ContractState,
        vault_class_hash: ClassHash,
        shared_gate_class_hash: ClassHash,
        shielded_vaults_class_hash: ClassHash,
        proof_validity_blocks: u64,
        root_validity_blocks: u64,
        fact_registry: ContractAddress,
        price_board: ContractAddress,
    ) {
        self.vault_class_hash.write(vault_class_hash);
        let mut calldata = array![];
        get_contract_address().serialize(ref calldata);
        proof_validity_blocks.serialize(ref calldata);
        root_validity_blocks.serialize(ref calldata);
        fact_registry.serialize(ref calldata);
        price_board.serialize(ref calldata);
        let (gate, _) = deploy_syscall(shared_gate_class_hash, 0, calldata.span(), false)
            .unwrap_syscall();
        self.shared_gate.write(gate);
        // The shielded vaults (zero class: none).
        if shielded_vaults_class_hash.is_non_zero() {
            let mut calldata = array![];
            get_contract_address().serialize(ref calldata);
            gate.serialize(ref calldata);
            proof_validity_blocks.serialize(ref calldata);
            let (shielded, _) = deploy_syscall(
                shielded_vaults_class_hash, 0, calldata.span(), false,
            )
                .unwrap_syscall();
            self.shielded_vaults.write(shielded);
        }
    }

    #[abi(embed_v0)]
    impl VaultHubImpl of super::IVaultHub<ContractState> {
        fn get_vault_class_hash(self: @ContractState) -> ClassHash {
            self.vault_class_hash.read()
        }

        fn is_vault(self: @ContractState, vault: ContractAddress) -> bool {
            self.vaults.read(vault)
        }

        fn gate_vault(self: @ContractState, gate: ContractAddress) -> ContractAddress {
            self.gates.read(gate)
        }

        fn is_requested(
            self: @ContractState, path_id: felt252, domain: u64, payload_hash: u256,
        ) -> bool {
            self.requested.read((path_id, domain, payload_hash))
        }

        fn create_vault(
            ref self: ContractState, config: VaultConfig, salt: felt252,
        ) -> ContractAddress {
            // Hidden by default: a hub deployed without a public vault class (zero) creates only
            // shielded vaults (commitments); public vaults exist for tests and legacy only.
            assert(self.vault_class_hash.read().is_non_zero(), errors::PUBLIC_VAULTS_DISABLED);
            let mut calldata = array![];
            get_contract_address().serialize(ref calldata);
            config.serialize(ref calldata);
            // Caller in the salt: nobody can front-run a vault address someone else announced.
            let salt = core::poseidon::poseidon_hash_span(
                array![get_caller_address().into(), salt].span(),
            );
            let (vault, _) = deploy_syscall(
                self.vault_class_hash.read(), salt, calldata.span(), false,
            )
                .unwrap_syscall();
            self.vaults.write(vault, true);
            self.emit(VaultCreated { vault });
            vault
        }

        fn register_gate(ref self: ContractState, gate: ContractAddress) {
            let vault = get_caller_address();
            assert(self.vaults.read(vault), errors::NOT_A_VAULT);
            assert(self.gates.read(gate).is_zero(), errors::GATE_EXISTS);
            let dispatcher = IRoleGateDispatcher { contract_address: gate };
            assert(dispatcher.get_admin() == vault, errors::GATE_ADMIN_MISMATCH);
            assert(dispatcher.get_hub() == get_contract_address(), errors::GATE_HUB_MISMATCH);
            self.gates.write(gate, vault);
            self.emit(GateRegistered { vault, gate });
        }

        fn request_signature(
            ref self: ContractState,
            wallet_secret: felt252,
            domain: u64,
            chain: felt252,
            payload: ByteArray,
        ) {
            let vault = get_caller_address();
            assert(self.vaults.read(vault), errors::NOT_A_VAULT);
            let hash = payload_hash(domain, @payload);
            self.emit_request(vault, wallet_secret, domain, chain, hash);
        }

        fn get_shared_gate(self: @ContractState) -> ContractAddress {
            self.shared_gate.read()
        }

        fn request_shared_signature(
            ref self: ContractState,
            path_id: felt252,
            domain: u64,
            chain: felt252,
            payload_hash: u256,
            final_l1: bool,
        ) {
            assert(get_caller_address() == self.shared_gate.read(), errors::NOT_SHARED_GATE);
            assert(chain != 0, errors::BAD_CHAIN);
            assert(domain == DOMAIN_SECP256K1 || domain == DOMAIN_ED25519, errors::BAD_DOMAIN);
            if final_l1 {
                if self.first_time(path_id, domain, payload_hash) {
                    self.emit(SignRequestedFinal { path_id, domain, payload_hash });
                }
            } else {
                self.emit_path(path_id, domain, payload_hash);
            }
        }

        fn get_shielded_vaults(self: @ContractState) -> ContractAddress {
            self.shielded_vaults.read()
        }

        fn request_shielded_signature(
            ref self: ContractState, path_id: felt252, domain: u64, payload_hash: u256,
        ) {
            let shielded = self.shielded_vaults.read();
            assert(
                shielded.is_non_zero() && get_caller_address() == shielded,
                errors::NOT_SHIELDED_VAULTS,
            );
            assert(
                domain == DOMAIN_SECP256K1 || domain == crate::vault::DOMAIN_ED25519,
                errors::BAD_DOMAIN,
            );
            self.emit_path(path_id, domain, payload_hash);
        }

        fn request_gate_signature(
            ref self: ContractState, wallet_secret: felt252, chain: felt252, payload_hash: u256,
        ) {
            let vault = self.gates.read(get_caller_address());
            assert(vault.is_non_zero(), errors::NOT_A_GATE);
            self.emit_request(vault, wallet_secret, DOMAIN_SECP256K1, chain, payload_hash);
        }
    }

    #[generate_trait]
    impl InternalImpl of InternalTrait {
        fn emit_request(
            ref self: ContractState,
            vault: ContractAddress,
            wallet_secret: felt252,
            domain: u64,
            chain: felt252,
            payload_hash: u256,
        ) {
            assert(chain != 0, errors::BAD_CHAIN);
            self
                .emit_path(
                    wallet_path(vault.into(), wallet_secret, domain, chain), domain, payload_hash,
                );
        }

        fn emit_path(ref self: ContractState, path_id: felt252, domain: u64, payload_hash: u256) {
            if self.first_time(path_id, domain, payload_hash) {
                self.emit(SignRequested { path_id, domain, payload_hash });
            }
        }

        /// A signature is asked once. Asking again does nothing (it must not revert: requests of
        /// many vaults are published together, one repeated must not take the others down).
        fn first_time(
            ref self: ContractState, path_id: felt252, domain: u64, payload_hash: u256,
        ) -> bool {
            let key = (path_id, domain, payload_hash);
            if self.requested.read(key) {
                return false;
            }
            self.requested.write(key, true);
            true
        }
    }
}
