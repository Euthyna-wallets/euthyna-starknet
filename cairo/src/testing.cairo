//! TEST NETWORKS ONLY. Emits an `Authorized` event with the exact shape of `RoleGate`, without any
//! check, so the NEAR relay + MPC leg can be exercised live before a prover is available.
//! A relay must never be configured with this contract's address outside a test network.
#[starknet::interface]
pub trait IAuthorizedEmitter<T> {
    fn emit_authorized(ref self: T, agent_id: felt252, path_id: felt252, payload_hash: u256);
}

#[starknet::contract]
pub mod AuthorizedEmitter {
    use starknet::ContractAddress;
    use starknet::get_caller_address;
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};

    #[storage]
    struct Storage {
        owner: ContractAddress,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    pub enum Event {
        Authorized: Authorized,
    }

    #[derive(Drop, starknet::Event)]
    pub struct Authorized {
        #[key]
        pub agent_id: felt252,
        pub path_id: felt252,
        pub payload_hash: u256,
    }

    #[constructor]
    fn constructor(ref self: ContractState, owner: ContractAddress) {
        self.owner.write(owner);
    }

    #[abi(embed_v0)]
    impl EmitterImpl of super::IAuthorizedEmitter<ContractState> {
        fn emit_authorized(
            ref self: ContractState, agent_id: felt252, path_id: felt252, payload_hash: u256,
        ) {
            assert(get_caller_address() == self.owner.read(), 'ONLY_OWNER');
            self.emit(Authorized { agent_id, path_id, payload_hash });
        }
    }
}
