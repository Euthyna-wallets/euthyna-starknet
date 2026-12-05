//! Hidden role policy for an agent account in the STRK20 privacy pool.
//!
//! Only `policy_commitment(policy)` is stored on chain. The policy itself travels inside the
//! signature of the pool's virtual transaction and is checked during proving; it never appears in
//! the published transaction. The `salt` prevents brute-forcing the commitment (recipients and
//! limits are guessable values).
use core::dict::Felt252Dict;
use core::panic_with_felt252;
use core::poseidon::poseidon_hash_span;
use starknet::ContractAddress;
use crate::pool_types::PoolClientAction;

pub const POLICY_TAG: felt252 = 'EUTHYNA_ROLE_POLICY_V1';

pub mod errors {
    pub const ROLE_EXPIRED: felt252 = 'ROLE_EXPIRED';
    pub const RECIPIENT_NOT_ALLOWED: felt252 = 'RECIPIENT_NOT_ALLOWED';
    pub const TOKEN_NOT_ALLOWED: felt252 = 'TOKEN_NOT_ALLOWED';
    pub const AMOUNT_OVER_LIMIT: felt252 = 'AMOUNT_OVER_LIMIT';
    pub const WITHDRAW_NOT_ALLOWED: felt252 = 'WITHDRAW_NOT_ALLOWED';
    pub const CONTRACT_NOT_ALLOWED: felt252 = 'CONTRACT_NOT_ALLOWED';
}

#[derive(Serde, Copy, Drop, PartialEq, Debug)]
pub struct TokenLimit {
    pub token: ContractAddress,
    /// Maximum total amount of `token` leaving the account in one private transaction.
    pub max_amount: u128,
}

#[derive(Serde, Copy, Drop, PartialEq, Debug)]
pub struct PrivateRolePolicy {
    /// Unix timestamp after which the role is void.
    pub expires_at: u64,
    pub token_limits: Span<TokenLimit>,
    /// Who the agent may pay (private notes, channels, withdrawals).
    pub allowed_recipients: Span<ContractAddress>,
    pub allow_withdraw: bool,
    /// External contracts (anonymizers) the agent may invoke from a private transaction.
    pub allowed_contracts: Span<ContractAddress>,
    pub salt: felt252,
}

pub fn policy_commitment(policy: @PrivateRolePolicy) -> felt252 {
    let mut data = array![POLICY_TAG];
    policy.serialize(ref data);
    poseidon_hash_span(data.span())
}

fn contains(list: Span<ContractAddress>, value: ContractAddress) -> bool {
    for item in list {
        if *item == value {
            return true;
        }
    }
    false
}

fn limit_of(limits: Span<TokenLimit>, token: ContractAddress) -> u128 {
    for limit in limits {
        if *limit.token == token {
            return *limit.max_amount;
        }
    }
    panic_with_felt252(errors::TOKEN_NOT_ALLOWED)
}

fn assert_recipient(policy: @PrivateRolePolicy, self_addr: ContractAddress, to: ContractAddress) {
    assert(
        to == self_addr || contains(*policy.allowed_recipients, to), errors::RECIPIENT_NOT_ALLOWED,
    );
}

/// Adds an outgoing `amount` of `token` to the per-transaction total and checks the limit.
fn spend(
    policy: @PrivateRolePolicy, ref totals: Felt252Dict<u128>, token: ContractAddress, amount: u128,
) {
    let max = limit_of(*policy.token_limits, token);
    let key: felt252 = token.into();
    let total = totals.get(key) + amount;
    assert(total <= max, errors::AMOUNT_OVER_LIMIT);
    totals.insert(key, total);
}

/// Checks every pool client action of one private transaction against the policy.
/// Panics with the violated rule.
pub fn check_pool_actions(
    policy: @PrivateRolePolicy,
    self_addr: ContractAddress,
    actions: Span<PoolClientAction>,
    now: u64,
) {
    assert(now <= *policy.expires_at, errors::ROLE_EXPIRED);
    let mut totals: Felt252Dict<u128> = Default::default();
    for action in actions {
        match *action {
            PoolClientAction::SetViewingKey(_) => {},
            PoolClientAction::OpenChannel(input) => assert_recipient(
                policy, self_addr, input.recipient_addr,
            ),
            PoolClientAction::OpenSubchannel(input) => assert_recipient(
                policy, self_addr, input.recipient_addr,
            ),
            PoolClientAction::CreateEncNote(input) => {
                if input.recipient_addr != self_addr {
                    assert_recipient(policy, self_addr, input.recipient_addr);
                    spend(policy, ref totals, input.token, input.amount);
                }
            },
            PoolClientAction::CreateOpenNote(input) => assert_recipient(
                policy, self_addr, input.recipient_addr,
            ),
            PoolClientAction::Deposit(_) => {},
            PoolClientAction::UseNote(_) => {},
            PoolClientAction::Withdraw(input) => {
                if input.to_addr != self_addr {
                    assert(*policy.allow_withdraw, errors::WITHDRAW_NOT_ALLOWED);
                    assert_recipient(policy, self_addr, input.to_addr);
                    spend(policy, ref totals, input.token, input.amount);
                }
            },
            PoolClientAction::InvokeExternal(input) => assert(
                contains(*policy.allowed_contracts, input.contract_address),
                errors::CONTRACT_NOT_ALLOWED,
            ),
            PoolClientAction::ComputeAndInvoke(input) => assert(
                contains(*policy.allowed_contracts, input.contract_address),
                errors::CONTRACT_NOT_ALLOWED,
            ),
        }
    }
    totals.squash();
}
