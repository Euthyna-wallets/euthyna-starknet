//! Live prices for the roles' budgets: the median of Pragma's oracle, copied into one slot.
//!
//! A role's proof reads its prices here (one storage read each, instead of the oracle's hundreds),
//! so a budget in dollars follows the market instead of the prices of the day the role was made.
//! Anyone can `refresh` a price; what is written is only what the oracle says, never older than
//! what is there. The gate uses a price only while it is recent, and never for less than half of
//! the price the owners approved: a broken oracle cannot open a budget. Most tokens have no price
//! here: those count at the price the owners approved.
use starknet::ContractAddress;

/// The oracle's interface (Pragma, `get_data_median`).
#[derive(Serde, Copy, Drop, Debug, PartialEq)]
pub enum DataType {
    SpotEntry: felt252,
    FutureEntry: (felt252, u64),
    GenericEntry: felt252,
}

#[derive(Serde, Copy, Drop, Debug, PartialEq)]
pub struct PragmaPricesResponse {
    pub price: u128,
    pub decimals: u32,
    pub last_updated_timestamp: u64,
    pub num_sources_aggregated: u32,
    pub expiration_timestamp: Option<u64>,
}

#[starknet::interface]
pub trait IPragmaOracle<T> {
    fn get_data_median(self: @T, data_type: DataType) -> PragmaPricesResponse;
}

#[starknet::interface]
pub trait IPriceBoard<T> {
    fn get_oracle(self: @T) -> ContractAddress;
    /// `(USD with 18 decimals per whole coin, when the oracle last updated it)`; `(0, 0)`: none.
    fn get_price(self: @T, pair: felt252) -> (u128, u64);
    /// Copies the oracle's price of `pair` (e.g. `'ETH/USD'`).
    fn refresh(ref self: T, pair: felt252);
}

pub mod errors {
    pub const NO_LIVE_PRICE: felt252 = 'NO_LIVE_PRICE';
}

/// Fewer sources than this is not a price.
pub const MIN_SOURCES: u32 = 3;

/// `price` of `decimals` decimals as USD with 18, rounded up.
pub fn to_usd_18(price: u128, decimals: u32) -> u128 {
    let mut value: u256 = price.into();
    let mut i = decimals;
    while i < 18 {
        value *= 10;
        i += 1;
    }
    while i > 18 {
        value = (value + 9) / 10;
        i -= 1;
    }
    value.try_into().expect(errors::NO_LIVE_PRICE)
}

#[starknet::contract]
pub mod PriceBoard {
    use starknet::ContractAddress;
    use starknet::storage::{
        Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess,
        StoragePointerWriteAccess,
    };
    use super::{
        DataType, IPragmaOracleDispatcher, IPragmaOracleDispatcherTrait, MIN_SOURCES, errors,
        to_usd_18,
    };

    #[storage]
    struct Storage {
        oracle: ContractAddress,
        prices: Map<felt252, (u128, u64)>,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    pub enum Event {
        PriceRefreshed: PriceRefreshed,
    }

    #[derive(Drop, starknet::Event)]
    pub struct PriceRefreshed {
        #[key]
        pub pair: felt252,
        pub usd: u128,
        pub at: u64,
    }

    #[constructor]
    fn constructor(ref self: ContractState, oracle: ContractAddress) {
        self.oracle.write(oracle);
    }

    #[abi(embed_v0)]
    impl PriceBoardImpl of super::IPriceBoard<ContractState> {
        fn get_oracle(self: @ContractState) -> ContractAddress {
            self.oracle.read()
        }

        fn get_price(self: @ContractState, pair: felt252) -> (u128, u64) {
            self.prices.read(pair)
        }

        fn refresh(ref self: ContractState, pair: felt252) {
            let answer = IPragmaOracleDispatcher { contract_address: self.oracle.read() }
                .get_data_median(DataType::SpotEntry(pair));
            assert(
                answer.price != 0 && answer.num_sources_aggregated >= MIN_SOURCES,
                errors::NO_LIVE_PRICE,
            );
            let (_, known) = self.prices.read(pair);
            // Never later than now: a wrong date would block the next prices.
            let at = core::cmp::min(
                answer.last_updated_timestamp, starknet::get_block_timestamp(),
            );
            assert(at >= known, errors::NO_LIVE_PRICE);
            let usd = to_usd_18(answer.price, answer.decimals);
            self.prices.write(pair, (usd, at));
            self.emit(PriceRefreshed { pair, usd, at });
        }
    }
}
