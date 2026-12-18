// Zodiac-style permissions in the hidden policy: one permission opened per request, conditions on
// the call's parameters, charges to the rolling budget.
use euthyna_starknet::conditions::{
    AnyPermission, Condition, OP_ALLOWANCE, OP_AND, OP_EQ, OP_EQ_SELF, OP_GT, OP_LT, OP_NOR, OP_OR,
    OP_VALUE_LTE, Permission, PermissionWitness, permission_leaf,
};
use euthyna_starknet::eth_tx::Eip1559Tx;
use euthyna_starknet::gate_policy::{BudgetRule, GatePolicy, check_eth_tx_with};
use euthyna_starknet::role_tree::hash_pair;
use starknet::EthAddress;

const BASE: u64 = 8453;
const NOW: u64 = 1_800_000_000;
const APPROVE: u32 = 0x095ea7b3;

fn addr(value: felt252) -> EthAddress {
    value.try_into().unwrap()
}

fn usdc() -> EthAddress {
    addr(0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238)
}

fn router() -> u256 {
    0x2222222222222222222222222222222222222222
}

fn me() -> EthAddress {
    addr(0x5e1f5e1f5e1f5e1f5e1f5e1f5e1f5e1f5e1f5e1f)
}

fn cond(parent: u32, op: u8, param: u32, value: u256) -> Condition {
    Condition { parent, op, param, value }
}

/// approve(router, amount): only to the router, the amount charged to the budget (USDC, 6
/// decimals).
fn approve_router() -> Permission {
    Permission {
        chain_id: BASE,
        target: usdc(),
        selector: APPROVE,
        any_function: false,
        max_value: 0,
        conditions: array![
            cond(0, OP_AND, 0, 0), cond(0, OP_EQ, 0, router()), cond(0, OP_ALLOWANCE, 1, 6),
        ]
            .span(),
    }
}

fn any_call() -> Permission {
    Permission {
        chain_id: BASE,
        target: addr(0x3333333333333333333333333333333333333333),
        selector: 0,
        any_function: true,
        max_value: 1_000_000_000_000_000,
        conditions: array![].span(),
    }
}

/// Tree of `[approve_router, any_call, approve_router]` padded to 4 leaves (as the client builds
/// it).
fn tree() -> (felt252, Array<felt252>) {
    let leaves = array![
        permission_leaf(@AnyPermission::Evm(approve_router())),
        permission_leaf(@AnyPermission::Evm(any_call())),
        permission_leaf(@AnyPermission::Evm(approve_router())), 0,
    ];
    let l = hash_pair(*leaves[0], *leaves[1]);
    let r = hash_pair(*leaves[2], *leaves[3]);
    (hash_pair(l, r), leaves)
}

fn policy() -> GatePolicy {
    let (root, _) = tree();
    GatePolicy {
        expires_at: NOW + 86400,
        chain_ids: array![BASE].span(),
        max_value: 1_000_000_000_000_000,
        max_gas_cost: 10_000_000_000_000_000,
        allowed_targets: array![].span(),
        erc20_limits: array![].span(),
        erc20_recipients: array![].span(),
        budget: BudgetRule { period: 86400, limit: 15_000_000 },
        conditions: array![].span(),
        permissions_root: root,
        permissions_depth: 2,
        self_address: me(),
        final_above: 0,
        salt: 'salt',
    }
}

fn witness(permission: Permission, index: u64) -> PermissionWitness {
    let (_, leaves) = tree();
    let siblings = if index == 0 {
        array![*leaves[1], hash_pair(*leaves[2], *leaves[3])]
    } else if index == 1 {
        array![*leaves[0], hash_pair(*leaves[2], *leaves[3])]
    } else {
        array![*leaves[3], hash_pair(*leaves[0], *leaves[1])]
    };
    PermissionWitness {
        permission: AnyPermission::Evm(permission), index, siblings: siblings.span(),
    }
}

fn call(to: EthAddress, selector: u32, words: Array<u256>, value: u256) -> Eip1559Tx {
    let mut data: ByteArray = Default::default();
    data.append_word(selector.into(), 4);
    for word in words {
        data.append_word(word.high.into(), 16);
        data.append_word(word.low.into(), 16);
    }
    Eip1559Tx {
        chain_id: BASE,
        nonce: 0,
        max_priority_fee_per_gas: 1_000_000,
        max_fee_per_gas: 1_000_000_000,
        gas_limit: 60000,
        to,
        value,
        data,
    }
}

fn check(permission: Permission, index: u64, tx: Eip1559Tx) -> u256 {
    check_eth_tx_with(@policy(), @tx, NOW, array![witness(permission, index)].span())
}

#[test]
fn test_js_permission_tree_matches_cairo() {
    // `node client/scripts/vault_vectors.mjs` (client/gate.mjs permissionTree).
    assert_eq!(
        permission_leaf(@AnyPermission::Evm(approve_router())),
        0x7bd9b8c82daf2390700b1c181a0898a56eee50f7f71c3e044995960bf254913,
    );
    let (root, _) = tree();
    assert_eq!(root, 0x17be1159e5e3c45c24b75607cacabec8f6ed2c94087438e5358ee0e470adec2);
}

#[test]
fn test_approve_to_the_router_is_charged_to_the_budget() {
    let tx = call(usdc(), APPROVE, array![router(), 5_000_000], 0);
    assert_eq!(check(approve_router(), 0, tx.clone()), 5_000_000);
    // Same permission at another leaf of the tree.
    assert_eq!(check(approve_router(), 2, tx), 5_000_000);
}

#[test]
#[should_panic(expected: 'PARAMETER_NOT_ALLOWED')]
fn test_approve_to_another_spender_is_refused() {
    check(approve_router(), 0, call(usdc(), APPROVE, array![0x6666, 1], 0));
}

#[test]
#[should_panic(expected: 'FUNCTION_NOT_ALLOWED')]
fn test_another_function_is_refused() {
    // transfer(router, 1) under the approve permission.
    check(approve_router(), 0, call(usdc(), 0xa9059cbb, array![router(), 1], 0));
}

#[test]
#[should_panic(expected: 'PERMISSION_NOT_IN_ROLE')]
fn test_a_permission_not_in_the_role_is_refused() {
    let mut looser = approve_router();
    looser.conditions = array![cond(0, OP_ALLOWANCE, 1, 6)].span();
    check(looser, 0, call(usdc(), APPROVE, array![0x6666, 1], 0));
}

#[test]
#[should_panic(expected: 'TARGET_NOT_ALLOWED')]
fn test_no_permission_no_call() {
    check_eth_tx_with(
        @policy(), @call(usdc(), APPROVE, array![router(), 1], 0), NOW, array![].span(),
    );
}

#[test]
#[should_panic(expected: 'CALLDATA_TOO_SHORT')]
fn test_missing_parameters_are_refused() {
    check(approve_router(), 0, call(usdc(), APPROVE, array![router()], 0));
}

#[test]
fn test_any_function_of_a_target_within_its_value() {
    let target = addr(0x3333333333333333333333333333333333333333);
    assert_eq!(check(any_call(), 1, call(target, 0x12345678, array![1, 2, 3], 1000)), 0);
}

#[test]
#[should_panic(expected: 'VALUE_OVER_LIMIT')]
fn test_any_function_above_its_value_is_refused() {
    let target = addr(0x3333333333333333333333333333333333333333);
    check(any_call(), 1, call(target, 0x12345678, array![], 1_000_000_000_000_000 + 1));
}

// ---------------------------------------------------------------- operators (no tree: depth 0)

fn single(conditions: Array<Condition>) -> (GatePolicy, PermissionWitness) {
    let permission = Permission {
        chain_id: BASE,
        target: usdc(),
        selector: APPROVE,
        any_function: false,
        max_value: 1000,
        conditions: conditions.span(),
    };
    let mut policy = policy();
    policy.permissions_root = permission_leaf(@AnyPermission::Evm(permission));
    policy.permissions_depth = 0;
    (
        policy,
        PermissionWitness {
            permission: AnyPermission::Evm(permission), index: 0, siblings: array![].span(),
        },
    )
}

fn passes(conditions: Array<Condition>, words: Array<u256>, value: u256) -> bool {
    let (policy, witness) = single(conditions);
    let tx = call(usdc(), APPROVE, words, value);
    // A refusal panics: run it in a safe way by checking each operator's expected truth instead.
    check_eth_tx_with(@policy, @tx, NOW, array![witness].span());
    true
}

#[test]
fn test_operators_that_hold() {
    let me_word: felt252 = me().into();
    // One of a list (OR of EQ), within a range (AND of GT and LT), ourselves, native value.
    assert!(
        passes(
            array![
                cond(0, OP_AND, 0, 0), cond(0, OP_OR, 0, 0), cond(0, OP_GT, 1, 10),
                cond(0, OP_LT, 1, 100), cond(0, OP_VALUE_LTE, 0, 500), cond(1, OP_EQ, 0, 7),
                cond(1, OP_EQ, 0, router()),
            ],
            array![router(), 50],
            500,
        ),
    );
    assert!(passes(array![cond(0, OP_EQ_SELF, 0, 0)], array![me_word.into()], 0));
    // NOR: none of its children.
    assert!(passes(array![cond(0, OP_NOR, 0, 0), cond(0, OP_EQ, 0, 0x6666)], array![router()], 0),);
}

#[test]
#[should_panic(expected: 'PARAMETER_NOT_ALLOWED')]
fn test_range_upper_bound() {
    passes(
        array![cond(0, OP_AND, 0, 0), cond(0, OP_GT, 1, 10), cond(0, OP_LT, 1, 100)],
        array![router(), 100],
        0,
    );
}

#[test]
#[should_panic(expected: 'PARAMETER_NOT_ALLOWED')]
fn test_nor_refuses_a_listed_value() {
    passes(array![cond(0, OP_NOR, 0, 0), cond(0, OP_EQ, 0, router())], array![router()], 0);
}

#[test]
#[should_panic(expected: 'PARAMETER_NOT_ALLOWED')]
fn test_native_value_bound() {
    passes(array![cond(0, OP_VALUE_LTE, 0, 499)], array![router()], 500);
}

#[test]
#[should_panic(expected: 'BAD_CONDITIONS')]
fn test_a_child_of_a_comparison_is_refused() {
    passes(array![cond(0, OP_EQ, 0, router()), cond(0, OP_EQ, 0, router())], array![router()], 0);
}

#[test]
fn test_only_the_taken_branch_is_charged() {
    // OR(ALLOWANCE on param 1 if param 0 is the router, else ALLOWANCE on param 2): charges one.
    let (policy, witness) = single(
        array![
            cond(0, OP_OR, 0, 0), cond(0, OP_AND, 0, 0), cond(0, OP_AND, 0, 0),
            cond(1, OP_EQ, 0, router()), cond(1, OP_ALLOWANCE, 1, 6), cond(2, OP_ALLOWANCE, 2, 6),
        ],
    );
    let tx = call(usdc(), APPROVE, array![router(), 3_000_000, 9_000_000], 0);
    assert_eq!(check_eth_tx_with(@policy, @tx, NOW, array![witness.clone()].span()), 3_000_000);
    let other = call(usdc(), APPROVE, array![0x6666, 3_000_000, 9_000_000], 0);
    assert_eq!(check_eth_tx_with(@policy, @other, NOW, array![witness].span()), 9_000_000);
}
