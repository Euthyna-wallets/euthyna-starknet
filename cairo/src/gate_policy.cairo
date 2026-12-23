//! Hidden policy for an agent acting on EVM chains through the role gate.
//!
//! Three layers, all hidden behind one commitment:
//! - per-transaction rules (chains, targets, native value, gas, ERC-20 recipients and caps);
//! - a rolling budget shared by every chain (`BudgetRule`, state kept in private notes, see
//!   `role_gate`): what the permissions charge, the native coin that leaves the wallet, and the
//!   network fees at their maximum, so a role can never cost its vault more than its budget;
//! - conditions on Ethereum state proven on Starknet by Herodotus Satellite
//!   (`EthStateCondition`).
use core::poseidon::poseidon_hash_span;
use starknet::EthAddress;
use crate::eth_tx::{Eip1559Tx, decode_erc20_transfer};

pub const GATE_POLICY_TAG: felt252 = 'EUTHYNA_GATE_POLICY_V5';
/// Budget amounts are counted in USD with 6 decimals (1 USDC = 1_000_000).
pub const BUDGET_DECIMALS: u8 = 6;

pub mod errors {
    pub const ROLE_EXPIRED: felt252 = 'ROLE_EXPIRED';
    pub const CHAIN_NOT_ALLOWED: felt252 = 'CHAIN_NOT_ALLOWED';
    pub const TARGET_NOT_ALLOWED: felt252 = 'TARGET_NOT_ALLOWED';
    pub const VALUE_OVER_LIMIT: felt252 = 'VALUE_OVER_LIMIT';
    pub const GAS_OVER_LIMIT: felt252 = 'GAS_OVER_LIMIT';
    pub const CALL_NOT_ALLOWED: felt252 = 'CALL_NOT_ALLOWED';
    pub const RECIPIENT_NOT_ALLOWED: felt252 = 'RECIPIENT_NOT_ALLOWED';
    pub const AMOUNT_OVER_LIMIT: felt252 = 'AMOUNT_OVER_LIMIT';
    pub const NO_PRICE: felt252 = 'NO_PRICE';
}

/// A chain the role signs on: an EVM chain id or a name (`'solana'`, `'bitcoin'`...), and its
/// native coin: an index in the policy's `prices`.
#[derive(Serde, Copy, Drop, PartialEq, Debug)]
pub struct ChainRule {
    pub id: felt252,
    pub native: u32,
}

/// What a coin or token counts for in the budget.
#[derive(Serde, Copy, Drop, PartialEq, Debug)]
pub struct PriceRule {
    /// Its live price on Starknet (`price_board`), e.g. `'ETH/USD'`; 0: none.
    pub pair: felt252,
    /// Its price when the owners approved the role, in USD with 18 decimals per whole coin: used
    /// when there is no recent live price (most tokens have none). A live price never counts for
    /// less than half of it.
    pub reference: u128,
}

#[derive(Serde, Copy, Drop, PartialEq, Debug)]
pub struct Erc20Limit {
    pub token: EthAddress,
    /// Cap per transaction, in token units.
    pub max_amount: u256,
    /// Whether transfers of this token count in the rolling budget (stablecoins: 1 token = 1 USD).
    pub counts_in_budget: bool,
    pub decimals: u8,
}

/// Rolling budget across all chains of the policy. `period == 0` disables it.
#[derive(Serde, Copy, Drop, PartialEq, Debug)]
pub struct BudgetRule {
    pub period: u64,
    /// Max total per period, USD with 6 decimals.
    pub limit: u256,
}

/// "Only if this Ethereum storage slot is within [min, max], proven at a block at most `max_age`
/// seconds old". The slot is read from the Herodotus Satellite fact registry on Starknet.
#[derive(Serde, Copy, Drop, PartialEq, Debug)]
pub struct EthStateCondition {
    pub chain_id: u256,
    pub account: EthAddress,
    pub slot: u256,
    pub min_value: u256,
    pub max_value: u256,
    pub max_age: u64,
}

#[derive(Serde, Copy, Drop, PartialEq, Debug)]
pub struct GatePolicy {
    pub expires_at: u64,
    pub chains: Span<ChainRule>,
    /// Max native value (wei) per transaction.
    pub max_value: u256,
    /// Max `gas_limit * max_fee_per_gas` (wei) per transaction.
    pub max_gas_cost: u256,
    /// Addresses the agent may call with any data (and pay native value to).
    pub allowed_targets: Span<EthAddress>,
    /// ERC-20 tokens the agent may move with `transfer`, with a cap per transaction.
    pub erc20_limits: Span<Erc20Limit>,
    pub erc20_recipients: Span<EthAddress>,
    pub budget: BudgetRule,
    pub prices: Span<PriceRule>,
    pub conditions: Span<EthStateCondition>,
    /// Zodiac-style permissions (`conditions` module), as the root of a Merkle tree of
    /// `permissions_depth` levels; 0: none.
    pub permissions_root: felt252,
    pub permissions_depth: u8,
    /// The role's own wallet on EVM chains (for `EQ_SELF`, e.g. "the recipient is ourselves").
    pub self_address: EthAddress,
    /// Requests charging at least this much (budget units) are signed only once their Starknet
    /// block is accepted on L1 (hours, not seconds); 0: never.
    pub final_above: u256,
    pub salt: felt252,
}

pub fn gate_policy_commitment(policy: @GatePolicy) -> felt252 {
    let mut data = array![GATE_POLICY_TAG];
    policy.serialize(ref data);
    poseidon_hash_span(data.span())
}

fn contains_address(list: Span<EthAddress>, value: EthAddress) -> bool {
    for item in list {
        if *item == value {
            return true;
        }
    }
    false
}

/// The owners' prices, without any live one.
pub fn reference_prices(policy: @GatePolicy) -> Span<u256> {
    let mut out: Array<u256> = array![];
    for rule in *policy.prices {
        out.append((*rule.reference).into());
    }
    out.span()
}

/// A price of the policy (USD, 18 decimals). Unknown is refused, never free.
pub fn price_at(prices: Span<u256>, index: u32) -> u256 {
    assert(index < prices.len(), errors::NO_PRICE);
    let price = *prices[index];
    assert(price != 0, errors::NO_PRICE);
    price
}

/// The price of a chain's native coin; the chain must be one of the policy's.
pub fn native_price(policy: @GatePolicy, chain: felt252, prices: Span<u256>) -> u256 {
    for rule in *policy.chains {
        if *rule.id == chain {
            return price_at(prices, *rule.native);
        }
    }
    core::panic_with_felt252(errors::CHAIN_NOT_ALLOWED)
}

fn erc20_limit(limits: Span<Erc20Limit>, token: EthAddress) -> Option<Erc20Limit> {
    for limit in limits {
        if *limit.token == token {
            return Some(*limit);
        }
    }
    None
}

fn pow10(exp: u8) -> u256 {
    let mut result: u256 = 1;
    let mut i: u8 = 0;
    while i != exp {
        result *= 10;
        i += 1;
    }
    result
}

/// Converts a token amount to budget units (USD, 6 decimals), rounding up.
pub fn to_budget_units(amount: u256, decimals: u8) -> u256 {
    if decimals >= BUDGET_DECIMALS {
        let divisor = pow10(decimals - BUDGET_DECIMALS);
        (amount + divisor - 1) / divisor
    } else {
        amount * pow10(BUDGET_DECIMALS - decimals)
    }
}

/// Checks the per-transaction rules and returns what the transaction counts in the budget.
pub fn check_eth_tx(policy: @GatePolicy, tx: @Eip1559Tx, now: u64, prices: Span<u256>) -> u256 {
    check_eth_tx_with(policy, tx, now, array![].span(), prices)
}

/// Same, with the permission the request opens (at most one): used when the target is neither an
/// allowed target nor an ERC-20 of the simple rules. `prices`: the policy's, resolved.
pub fn check_eth_tx_with(
    policy: @GatePolicy,
    tx: @Eip1559Tx,
    now: u64,
    permission: Span<crate::conditions::PermissionWitness>,
    prices: Span<u256>,
) -> u256 {
    assert(now <= *policy.expires_at, errors::ROLE_EXPIRED);
    let coin = native_price(policy, (*tx.chain_id).into(), prices);
    assert(*tx.value <= *policy.max_value, errors::VALUE_OVER_LIMIT);
    let gas_cost: u256 = (*tx.gas_limit).into() * (*tx.max_fee_per_gas).into();
    assert(gas_cost <= *policy.max_gas_cost, errors::GAS_OVER_LIMIT);
    // The network fee counts, at its maximum: many transactions cannot burn more than the budget.
    let fee = crate::conditions::priced(gas_cost, coin, 18);

    // A request that opens a permission is checked against it alone.
    if !permission.is_empty() {
        assert(permission.len() == 1 && *policy.permissions_root != 0, errors::TARGET_NOT_ALLOWED);
        let opened = crate::conditions::open_permission(
            permission[0], *policy.permissions_root, *policy.permissions_depth,
        );
        return match opened {
            crate::conditions::AnyPermission::Evm(p) => fee
                + crate::conditions::check_permission(p, tx, *policy.self_address, prices, coin),
            _ => core::panic_with_felt252(crate::conditions::errors::WRONG_PERMISSION_KIND),
        };
    }
    if contains_address(*policy.allowed_targets, *tx.to) {
        return fee + crate::conditions::priced(*tx.value, coin, 18);
    }
    match erc20_limit(*policy.erc20_limits, *tx.to) {
        Some(limit) => {
            assert(*tx.value == 0, errors::VALUE_OVER_LIMIT);
            let (recipient, amount) = decode_erc20_transfer(tx.data)
                .expect(errors::CALL_NOT_ALLOWED);
            assert(
                contains_address(*policy.erc20_recipients, recipient),
                errors::RECIPIENT_NOT_ALLOWED,
            );
            assert(amount <= limit.max_amount, errors::AMOUNT_OVER_LIMIT);
            if limit.counts_in_budget {
                fee + to_budget_units(amount, limit.decimals)
            } else {
                fee
            }
        },
        None => core::panic_with_felt252(errors::TARGET_NOT_ALLOWED),
    }
}
