// Prices of the budgets: live ones (the oracle's, copied on the price board) while they are recent,
// the owners' otherwise. Most tokens have no live price.
use euthyna_starknet::gate_policy::PriceRule;
use euthyna_starknet::price_board::{
    IPriceBoardDispatcher, IPriceBoardDispatcherTrait, IPriceBoardSafeDispatcher,
    IPriceBoardSafeDispatcherTrait, to_usd_18,
};
use euthyna_starknet::shared_gate::{ISharedGateDispatcher, ISharedGateDispatcherTrait};
use euthyna_starknet::testing::{IMockOracleDispatcher, IMockOracleDispatcherTrait};
use euthyna_starknet::vault_hub::{IVaultHubDispatcher, IVaultHubDispatcherTrait};
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, declare, start_cheat_block_timestamp_global,
};
use starknet::ContractAddress;

const NOW: u64 = 1_800_000_000;
const USD: u256 = 1_000_000_000_000_000_000;

#[derive(Copy, Drop)]
struct Setup {
    oracle: IMockOracleDispatcher,
    board: ContractAddress,
    gate: ISharedGateDispatcher,
}

fn setup() -> Setup {
    start_cheat_block_timestamp_global(NOW);
    let (oracle, _) = declare("MockOracle")
        .unwrap()
        .contract_class()
        .deploy(@array![])
        .unwrap();
    let (board, _) = declare("PriceBoard")
        .unwrap()
        .contract_class()
        .deploy(@array![oracle.into()])
        .unwrap();
    let (hub, _) = declare("VaultHub")
        .unwrap()
        .contract_class()
        .deploy(
            @array![
                0, (*declare("SharedGate").unwrap().contract_class().class_hash).into(),
                (*declare("ShieldedVaults").unwrap().contract_class().class_hash).into(), 450, 120,
                0, board.into(),
            ],
        )
        .unwrap();
    let gate = IVaultHubDispatcher { contract_address: hub }.get_shared_gate();
    Setup {
        oracle: IMockOracleDispatcher { contract_address: oracle },
        board,
        gate: ISharedGateDispatcher { contract_address: gate },
    }
}

fn refresh(s: Setup, pair: felt252) {
    IPriceBoardDispatcher { contract_address: s.board }.refresh(pair);
}

#[feature("safe_dispatcher")]
fn refused(s: Setup, pair: felt252) -> bool {
    IPriceBoardSafeDispatcher { contract_address: s.board }.refresh(pair).is_err()
}

/// ETH approved at 3,000 USD, with a live price; a token at 0.0000385 USD, without.
fn rules() -> Span<PriceRule> {
    array![
        PriceRule { pair: 'ETH/USD', reference: 3_000_000_000_000_000_000_000 },
        PriceRule { pair: 0, reference: 38_500_000_000_000 },
    ]
        .span()
}

fn eth_now(s: Setup) -> u256 {
    *s.gate.get_prices(rules())[0]
}

#[test]
fn test_the_owners_price_until_there_is_a_live_one() {
    let s = setup();
    assert_eq!(eth_now(s), 3_000 * USD);
    s.oracle.set('ETH/USD', 350012345678, 8, NOW - 60, 11);
    refresh(s, 'ETH/USD');
    assert_eq!(eth_now(s), 3_500_123_456_780_000_000_000);
    // The token without a live price keeps the owners'.
    assert_eq!(*s.gate.get_prices(rules())[1], 38_500_000_000_000);
}

#[test]
fn test_a_fall_counts_too() {
    let s = setup();
    s.oracle.set('ETH/USD', 200000000000, 8, NOW - 60, 11);
    refresh(s, 'ETH/USD');
    assert_eq!(eth_now(s), 2_000 * USD);
}

#[test]
fn test_a_broken_oracle_cannot_open_a_budget() {
    let s = setup();
    // One ten-millionth of a dollar: half of what the owners approved is the least it counts for.
    s.oracle.set('ETH/USD', 10, 8, NOW - 60, 11);
    refresh(s, 'ETH/USD');
    assert_eq!(eth_now(s), 1_500 * USD);
}

#[test]
fn test_an_old_live_price_is_not_used() {
    let s = setup();
    s.oracle.set('ETH/USD', 350000000000, 8, NOW, 11);
    refresh(s, 'ETH/USD');
    assert_eq!(eth_now(s), 3_500 * USD);
    start_cheat_block_timestamp_global(NOW + 86400);
    assert_eq!(eth_now(s), 3_500 * USD);
    start_cheat_block_timestamp_global(NOW + 86401);
    assert_eq!(eth_now(s), 3_000 * USD);
}

#[test]
fn test_only_real_prices_are_copied() {
    let s = setup();
    assert!(refused(s, 'NOPE/USD')); // the oracle does not know it
    s.oracle.set('ETH/USD', 350000000000, 8, NOW - 60, 2);
    assert!(refused(s, 'ETH/USD')); // too few sources
    s.oracle.set('ETH/USD', 350000000000, 8, NOW - 60, 3);
    refresh(s, 'ETH/USD');
    s.oracle.set('ETH/USD', 340000000000, 8, NOW - 120, 3);
    assert!(refused(s, 'ETH/USD')); // older than what is there
    // A date in the future does not block the next prices.
    s.oracle.set('ETH/USD', 360000000000, 8, NOW + 1_000_000, 3);
    refresh(s, 'ETH/USD');
    start_cheat_block_timestamp_global(NOW + 10);
    s.oracle.set('ETH/USD', 361000000000, 8, NOW + 10, 3);
    refresh(s, 'ETH/USD');
    assert_eq!(eth_now(s), 3_610 * USD);
}

#[test]
fn test_decimals() {
    assert_eq!(to_usd_18(150364163797, 8), 1_503_641_637_970_000_000_000);
    assert_eq!(to_usd_18(1, 18), 1);
    assert_eq!(to_usd_18(11, 20), 1); // rounded up
}
