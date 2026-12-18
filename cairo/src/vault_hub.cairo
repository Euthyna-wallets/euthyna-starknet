//! Euthyna vault hub: factory and registry of vaults and their role gates, and the single
//! source of signature requests for the NEAR signer arm.
//!
//! The NEAR arm accepts only `SignRequested` events emitted by this hub (checked by the MPC network
//! on Starknet). The event key is the vault: the signing key is derived from (NEAR arm,
//! "euthyna/<vault>/<path_id>"), so a vault can only ever move its own wallets.
//!
//! Who can request a signature for vault V:
//! - V itself (an `Action::SignForeign` executed by its owners);
//! - a role gate registered by V (an agent authorization proven under V's hidden policy).
//!
//! One wallet, one chain: a path is bound to the curve and the chain of its first request, and any
//! later request on another curve or chain is refused. A role signs on `chain_path(role path,
//! chain)`, a distinct wallet per chain. So no key, and no path, is ever shared by two chains: an
//! address on one chain does not give the address on another.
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
    pub const ALREADY_REQUESTED: felt252 = 'ALREADY_REQUESTED';
    pub const NOT_SHARED_GATE: felt252 = 'NOT_SHARED_GATE';
    pub const BAD_CHAIN: felt252 = 'BAD_CHAIN';
    pub const PATH_BINDING_MISMATCH: felt252 = 'PATH_BINDING_MISMATCH';
}

pub const CHAIN_PATH_TAG: felt252 = 'EUTHYNA_CHAIN_PATH_V1';

/// The wallet a role uses on `chain` (an EVM chain id): one wallet per chain, from the role's path.
pub fn chain_path(path_id: felt252, chain: felt252) -> felt252 {
    core::poseidon::poseidon_hash_span(array![CHAIN_PATH_TAG, path_id, chain].span())
}

/// Curve and chain a path is bound to. `chain == 0`: not bound yet. Chains are EVM chain ids, or
/// short strings for other chains ('bitcoin', 'solana', ...), chosen by whoever first signs on the
/// path.
#[derive(Serde, Copy, Drop, PartialEq, Debug, starknet::Store)]
pub struct PathBinding {
    pub domain: u64,
    pub chain: felt252,
}

/// Max ed25519 message size forwarded to the NEAR arm (Solana packet limit).
pub const MAX_ED25519_PAYLOAD: usize = 1232;

#[starknet::interface]
pub trait IVaultHub<T> {
    fn get_vault_class_hash(self: @T) -> ClassHash;
    fn is_vault(self: @T, vault: ContractAddress) -> bool;
    fn gate_vault(self: @T, gate: ContractAddress) -> ContractAddress;
    fn is_requested(
        self: @T, vault: ContractAddress, path_id: felt252, domain: u64, payload_hash: u256,
    ) -> bool;
    fn get_path_binding(self: @T, vault: ContractAddress, path_id: felt252) -> PathBinding;
    fn create_vault(ref self: T, config: VaultConfig, salt: felt252) -> ContractAddress;
    /// Called by a vault (through an approved `Action::Call`): attach a role gate it administers.
    fn register_gate(ref self: T, gate: ContractAddress);
    /// Called by a vault: sign `payload` with its wallet `path_id`, on `chain`.
    fn request_signature(
        ref self: T, path_id: felt252, domain: u64, chain: felt252, payload: ByteArray,
    );
    /// Called by a registered gate after a proven agent authorization (secp256k1, 32-byte hash):
    /// signs with the role's wallet on that chain, `chain_path(path_id, chain)`.
    fn request_gate_signature(ref self: T, path_id: felt252, chain: felt252, payload_hash: u256);
    /// The shared role gate this hub deployed (batched, bundler-proven role requests).
    fn get_shared_gate(self: @T) -> ContractAddress;
    /// Called by the shared gate only, for a role of `vault` proven in a batch.
    fn request_shared_signature(
        ref self: T, vault: ContractAddress, path_id: felt252, chain: felt252, payload_hash: u256,
    );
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
    use crate::vault::{DOMAIN_SECP256K1, VaultConfig};
    use super::{PathBinding, chain_path, errors, payload_hash};

    #[storage]
    struct Storage {
        vault_class_hash: ClassHash,
        vaults: Map<ContractAddress, bool>,
        gates: Map<ContractAddress, ContractAddress>,
        requested: Map<(ContractAddress, felt252, u64, u256), bool>,
        shared_gate: ContractAddress,
        path_bindings: Map<(ContractAddress, felt252), PathBinding>,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    pub enum Event {
        VaultCreated: VaultCreated,
        GateRegistered: GateRegistered,
        SignRequested: SignRequested,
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

    /// Read by the NEAR arm: keys = [selector, vault], data = [path_id, domain, hash.low,
    /// hash.high].
    #[derive(Drop, starknet::Event)]
    pub struct SignRequested {
        #[key]
        pub vault: ContractAddress,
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
        proof_validity_blocks: u64,
        fact_registry: ContractAddress,
    ) {
        self.vault_class_hash.write(vault_class_hash);
        let mut calldata = array![];
        get_contract_address().serialize(ref calldata);
        proof_validity_blocks.serialize(ref calldata);
        fact_registry.serialize(ref calldata);
        let (gate, _) = deploy_syscall(shared_gate_class_hash, 0, calldata.span(), false)
            .unwrap_syscall();
        self.shared_gate.write(gate);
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
            self: @ContractState,
            vault: ContractAddress,
            path_id: felt252,
            domain: u64,
            payload_hash: u256,
        ) -> bool {
            self.requested.read((vault, path_id, domain, payload_hash))
        }

        fn get_path_binding(
            self: @ContractState, vault: ContractAddress, path_id: felt252,
        ) -> PathBinding {
            self.path_bindings.read((vault, path_id))
        }

        fn create_vault(
            ref self: ContractState, config: VaultConfig, salt: felt252,
        ) -> ContractAddress {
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
            path_id: felt252,
            domain: u64,
            chain: felt252,
            payload: ByteArray,
        ) {
            let vault = get_caller_address();
            assert(self.vaults.read(vault), errors::NOT_A_VAULT);
            self.emit_request(vault, path_id, domain, chain, payload_hash(domain, @payload));
        }

        fn get_shared_gate(self: @ContractState) -> ContractAddress {
            self.shared_gate.read()
        }

        fn request_shared_signature(
            ref self: ContractState,
            vault: ContractAddress,
            path_id: felt252,
            chain: felt252,
            payload_hash: u256,
        ) {
            assert(get_caller_address() == self.shared_gate.read(), errors::NOT_SHARED_GATE);
            assert(self.vaults.read(vault), errors::NOT_A_VAULT);
            self
                .emit_request(
                    vault, chain_path(path_id, chain), DOMAIN_SECP256K1, chain, payload_hash,
                );
        }

        fn request_gate_signature(
            ref self: ContractState, path_id: felt252, chain: felt252, payload_hash: u256,
        ) {
            let vault = self.gates.read(get_caller_address());
            assert(vault.is_non_zero(), errors::NOT_A_GATE);
            self
                .emit_request(
                    vault, chain_path(path_id, chain), DOMAIN_SECP256K1, chain, payload_hash,
                );
        }
    }

    #[generate_trait]
    impl InternalImpl of InternalTrait {
        fn emit_request(
            ref self: ContractState,
            vault: ContractAddress,
            path_id: felt252,
            domain: u64,
            chain: felt252,
            payload_hash: u256,
        ) {
            assert(chain != 0, errors::BAD_CHAIN);
            let binding = self.path_bindings.read((vault, path_id));
            if binding.chain == 0 {
                self.path_bindings.write((vault, path_id), PathBinding { domain, chain });
            } else {
                assert(binding == PathBinding { domain, chain }, errors::PATH_BINDING_MISMATCH);
            }
            let key = (vault, path_id, domain, payload_hash);
            assert(!self.requested.read(key), errors::ALREADY_REQUESTED);
            self.requested.write(key, true);
            self.emit(SignRequested { vault, path_id, domain, payload_hash });
        }
    }
}
