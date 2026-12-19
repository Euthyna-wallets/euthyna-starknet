//! Zodiac-style permissions for the hidden role policy: a target, a function and conditions on its
//! parameters, committed as leaves of a small Merkle tree (`GatePolicy.permissions_root`). A
//! request opens only the permission it uses: the prover and the proof see one permission, never
//! the role's whole rule set.
//!
//! Conditions are a flattened tree (`parent` indexes, root at 0 with parent 0, Zodiac Roles'
//! layout)
//! over the calldata's static parameters (32-byte words after the selector) and the native value.
//! Operators:
//! - logic: `PASS`, `AND`, `OR`, `NOR` over the node's children;
//! - comparisons on parameter `param`: `EQ`, `GT`, `LT` (unsigned), `EQ_SELF` (equals the role's
//!   own wallet, Zodiac's EqualToAvatar), `IN_LIST` (equals one of the node's `EQ` children:
//!   written as `OR` of `EQ`s);
//! - `ALLOWANCE`: always true; charges the parameter, scaled from `value` decimals to the budget's
//!   USD 6 decimals, to the role's rolling budget (Zodiac's WithinAllowance on one budget);
//! - `VALUE_LTE`: the native value is at most `value`.
//! Dynamic parameters (bytes, arrays) are not read yet.
use core::poseidon::poseidon_hash_span;
use starknet::EthAddress;
use crate::eth_tx::{Eip1559Tx, read_word};

pub const PERMISSION_TAG: felt252 = 'EUTHYNA_PERMISSION_V1';
pub const MAX_PERMISSION_DEPTH: u32 = 16;
pub const MAX_CONDITIONS: u32 = 64;

pub const OP_PASS: u8 = 0;
pub const OP_AND: u8 = 1;
pub const OP_OR: u8 = 2;
pub const OP_NOR: u8 = 3;
pub const OP_EQ: u8 = 10;
pub const OP_GT: u8 = 11;
pub const OP_LT: u8 = 12;
pub const OP_EQ_SELF: u8 = 13;
pub const OP_ALLOWANCE: u8 = 15;
pub const OP_VALUE_LTE: u8 = 16;

pub mod errors {
    pub const PERMISSION_NOT_IN_ROLE: felt252 = 'PERMISSION_NOT_IN_ROLE';
    pub const FUNCTION_NOT_ALLOWED: felt252 = 'FUNCTION_NOT_ALLOWED';
    pub const PARAMETER_NOT_ALLOWED: felt252 = 'PARAMETER_NOT_ALLOWED';
    pub const BAD_CONDITIONS: felt252 = 'BAD_CONDITIONS';
    pub const CALLDATA_TOO_SHORT: felt252 = 'CALLDATA_TOO_SHORT';
}

#[derive(Serde, Copy, Drop, PartialEq, Debug)]
pub struct Condition {
    pub parent: u32,
    pub op: u8,
    /// Index of the static parameter (word after the selector) a comparison reads.
    pub param: u32,
    pub value: u256,
}

#[derive(Serde, Copy, Drop, PartialEq, Debug)]
pub struct Permission {
    pub chain_id: u64,
    pub target: EthAddress,
    /// The function selector; ignored when `any_function`.
    pub selector: u32,
    /// Any function of the target, any calldata (then no conditions).
    pub any_function: bool,
    /// Max native value per call.
    pub max_value: u256,
    pub conditions: Span<Condition>,
}

/// A permission and where it sits in the role's permission tree.
#[derive(Serde, Copy, Drop, PartialEq, Debug)]
pub struct PermissionWitness {
    pub permission: Permission,
    pub index: u64,
    pub siblings: Span<felt252>,
}

pub fn permission_leaf(permission: @Permission) -> felt252 {
    let mut data = array![PERMISSION_TAG];
    permission.serialize(ref data);
    poseidon_hash_span(data.span())
}

/// Root of the role's permission tree from one leaf (depth fixed by the policy).
pub fn permission_root(leaf: felt252, index: u64, siblings: Span<felt252>, depth: u8) -> felt252 {
    let depth: u32 = depth.into();
    assert(depth <= MAX_PERMISSION_DEPTH, errors::BAD_CONDITIONS);
    assert(siblings.len() == depth, errors::PERMISSION_NOT_IN_ROLE);
    let mut node = leaf;
    let mut position = index;
    for sibling in siblings {
        node =
            if position % 2 == 0 {
                crate::role_tree::hash_pair(node, *sibling)
            } else {
                crate::role_tree::hash_pair(*sibling, node)
            };
        position /= 2;
    }
    assert(position == 0, errors::PERMISSION_NOT_IN_ROLE);
    node
}

fn selector_of(data: @ByteArray) -> u32 {
    assert(data.len() >= 4, errors::FUNCTION_NOT_ALLOWED);
    let mut value: u32 = 0;
    let mut i = 0;
    while i != 4 {
        value = value * 256 + data.at(i).unwrap().into();
        i += 1;
    }
    value
}

fn param(data: @ByteArray, index: u32) -> u256 {
    let offset = 4 + 32 * index;
    assert(data.len() >= offset + 32, errors::CALLDATA_TOO_SHORT);
    read_word(data, offset)
}

fn to_budget_units(amount: u256, decimals: u256) -> u256 {
    let decimals: u8 = decimals.try_into().expect(errors::BAD_CONDITIONS);
    crate::gate_policy::to_budget_units(amount, decimals)
}

/// Evaluates node `i`; adds what `ALLOWANCE` nodes on the taken branch charge.
fn eval(
    conditions: Span<Condition>,
    i: u32,
    tx: @Eip1559Tx,
    self_address: EthAddress,
    ref charged: u256,
) -> bool {
    let node = *conditions[i];
    if node.op == OP_PASS {
        return true;
    }
    if node.op == OP_AND || node.op == OP_OR || node.op == OP_NOR {
        let mut any = false;
        let mut all = true;
        let mut j = i + 1;
        while j != conditions.len() {
            if *conditions[j].parent == i {
                // Charges of a branch count only when the branch is taken.
                let mut branch: u256 = 0;
                let ok = eval(conditions, j, tx, self_address, ref branch);
                if ok {
                    if !any || node.op == OP_AND {
                        charged += branch;
                    }
                    any = true;
                } else {
                    all = false;
                }
                if node.op == OP_OR && any {
                    break;
                }
            }
            j += 1;
        }
        return if node.op == OP_AND {
            all
        } else if node.op == OP_OR {
            any
        } else {
            !any
        };
    }
    if node.op == OP_VALUE_LTE {
        return *tx.value <= node.value;
    }
    let word = param(tx.data, node.param);
    if node.op == OP_EQ {
        word == node.value
    } else if node.op == OP_GT {
        word > node.value
    } else if node.op == OP_LT {
        word < node.value
    } else if node.op == OP_EQ_SELF {
        let own: felt252 = self_address.into();
        word == own.into()
    } else if node.op == OP_ALLOWANCE {
        charged += to_budget_units(word, node.value);
        true
    } else {
        core::panic_with_felt252(errors::BAD_CONDITIONS)
    }
}

/// Well formed: the root is node 0 (its own parent); every other node's parent is an earlier
/// logical node.
fn check_shape(conditions: Span<Condition>) {
    assert(conditions.len() <= MAX_CONDITIONS, errors::BAD_CONDITIONS);
    let mut i = 0;
    while i != conditions.len() {
        let node = *conditions[i];
        if i == 0 {
            assert(node.parent == 0, errors::BAD_CONDITIONS);
        } else {
            assert(node.parent < i, errors::BAD_CONDITIONS);
            let parent = *conditions[node.parent];
            assert(
                parent.op == OP_AND || parent.op == OP_OR || parent.op == OP_NOR,
                errors::BAD_CONDITIONS,
            );
        }
        i += 1;
    }
}

/// Checks `tx` against the opened permission (already proven in the role's tree); returns what it
/// charges to the budget.
pub fn check_permission(permission: @Permission, tx: @Eip1559Tx, self_address: EthAddress) -> u256 {
    assert(*permission.chain_id == *tx.chain_id, errors::FUNCTION_NOT_ALLOWED);
    assert(*permission.target == *tx.to, errors::FUNCTION_NOT_ALLOWED);
    assert(*tx.value <= *permission.max_value, crate::gate_policy::errors::VALUE_OVER_LIMIT);
    let conditions = *permission.conditions;
    if *permission.any_function {
        assert(conditions.is_empty(), errors::BAD_CONDITIONS);
        return 0;
    }
    assert(selector_of(tx.data) == *permission.selector, errors::FUNCTION_NOT_ALLOWED);
    if conditions.is_empty() {
        return 0;
    }
    check_shape(conditions);
    let mut charged: u256 = 0;
    assert(eval(conditions, 0, tx, self_address, ref charged), errors::PARAMETER_NOT_ALLOWED);
    charged
}
