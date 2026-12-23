//! TEST NETWORKS ONLY. Emits an `Authorized` event with the exact shape of `RoleGate`, without any
//! check, so the NEAR relay + MPC leg can be exercised live before a prover is available.
//! A relay must never be configured with this contract's address outside a test network.
#[starknet::interface]
pub trait IAuthorizedEmitter<T> {
    fn emit_authorized(ref self: T, agent_id: felt252, path_id: felt252, payload_hash: u256);
}

#[starknet::contract]
pub mod AuthorizedEmitter {
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};
    use starknet::{ContractAddress, get_caller_address};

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

/// TEST ONLY. A one-key SNIP-6 account (like OpenZeppelin's), for Starknet wallet owners' tests.
#[starknet::contract]
pub mod TestStarkAccount {
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};

    #[storage]
    struct Storage {
        public_key: felt252,
    }

    #[constructor]
    fn constructor(ref self: ContractState, public_key: felt252) {
        self.public_key.write(public_key);
    }

    #[abi(embed_v0)]
    impl Snip6 of crate::vault::ISnip6<ContractState> {
        fn is_valid_signature(self: @ContractState, hash: felt252, signature: Array<felt252>) -> felt252 {
            if signature.len() == 2
                && core::ecdsa::check_ecdsa_signature(
                    hash, self.public_key.read(), *signature[0], *signature[1],
                ) {
                starknet::VALIDATED
            } else {
                0
            }
        }
    }
}

/// TEST ONLY. An oracle that answers what the test says.
#[starknet::interface]
pub trait IMockOracle<T> {
    fn set(ref self: T, pair: felt252, price: u128, decimals: u32, at: u64, sources: u32);
}

#[starknet::contract]
pub mod MockOracle {
    use starknet::storage::{Map, StorageMapReadAccess, StorageMapWriteAccess};
    use crate::price_board::{DataType, PragmaPricesResponse};

    #[storage]
    struct Storage {
        prices: Map<felt252, (u128, u32, u64, u32)>,
    }

    #[abi(embed_v0)]
    impl MockOracleImpl of super::IMockOracle<ContractState> {
        fn set(
            ref self: ContractState,
            pair: felt252,
            price: u128,
            decimals: u32,
            at: u64,
            sources: u32,
        ) {
            self.prices.write(pair, (price, decimals, at, sources));
        }
    }

    #[abi(embed_v0)]
    impl PragmaImpl of crate::price_board::IPragmaOracle<ContractState> {
        fn get_data_median(self: @ContractState, data_type: DataType) -> PragmaPricesResponse {
            let pair = match data_type {
                DataType::SpotEntry(pair) => pair,
                _ => 0,
            };
            let (price, decimals, at, sources) = self.prices.read(pair);
            PragmaPricesResponse {
                price,
                decimals,
                last_updated_timestamp: at,
                num_sources_aggregated: sources,
                expiration_timestamp: None,
            }
        }
    }
}
