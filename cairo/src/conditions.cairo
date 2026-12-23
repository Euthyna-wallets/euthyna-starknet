//! Zodiac-style permissions for the hidden role policy, on every chain a role can sign for:
//! EVM calls, EIP-712 typed data, personal messages, Solana instructions and Bitcoin transactions.
//! Permissions are the leaves of a small Merkle tree (`GatePolicy.permissions_root`); a request
//! opens only the permissions it uses, so the prover and the proof never see a role's whole rule
//! set.
//!
//! Conditions are a flattened tree (`parent` indexes, root at 0 with parent 0, Zodiac Roles'
//! layout). What a comparison reads (`param`) depends on the source:
//! - ABI (EVM calldata after the selector, EIP-712 `encodeData` after the type hash): static word
//!   `param`; dynamic parameters through `EQ_BYTES`, `LEN_LTE`, `ARRAY_SOME`, `ARRAY_EVERY`;
//! - Solana instruction: the little-endian u64 at byte `param` of the instruction data, or the
//!   key of the instruction's account `param - SOLANA_ACCOUNT` (as a 256-bit number).
//! Operators:
//! - logic: `PASS`, `AND`, `OR`, `NOR` over the node's children;
//! - comparisons: `EQ`, `GT`, `LT` (unsigned), `EQ_ADDRESS` (an EVM address: a word that is not
//!   one, with bits above its 20 bytes, is refused outright, so that "anyone but X" cannot be met
//!   by another way of writing X), `EQ_SELF` (the role's own wallet, Zodiac's EqualToAvatar; same
//!   rule on EVM), `BITMASK` (`(word >> 8 * shift) & mask == expected`, packed as
//!   `shift << 240 | mask << 120 | expected`);
//! - `ALLOWANCE`: charges the parameter, from `value` decimals to the budget's USD 6 decimals (a
//!   stablecoin), to the rolling budget; `ALLOWANCE_PRICED`: same at one of the policy's prices
//!   (`value = index in the policy's prices << 8 | decimals`); only the branch taken is charged;
//! - `VALUE_LTE`: the native value is at most `value` (EVM calls);
//! - dynamic ABI parameters: `EQ_BYTES` (keccak256 of a `bytes` / `string` equals `value`),
//!   `LEN_LTE` (length of a dynamic parameter), `ARRAY_SOME` / `ARRAY_EVERY` (some / every element
//!   of a static-element array satisfies the node's children, which then compare the element),
//!   `MATCHES` (the children read inside a dynamic tuple).
use core::poseidon::poseidon_hash_span;
use starknet::EthAddress;
use crate::eth_tx::{Eip1559Tx, keccak_be, read_word};

pub const PERMISSION_TAG: felt252 = 'EUTHYNA_PERMISSION_V3';
pub const MAX_PERMISSION_DEPTH: u32 = 16;
pub const MAX_CONDITIONS: u32 = 64;
pub const MAX_ARRAY: u32 = 64;
/// Solana `param` at or above this reads an account key.
pub const SOLANA_ACCOUNT: u32 = 0x10000;
/// Solana `param` with this bit reads the u64 at that many bytes from the end of the data
/// (fields after a variable-length vector, e.g. Jupiter's `in_amount`).
pub const SOLANA_FROM_END: u32 = 0x8000;

pub const OP_PASS: u8 = 0;
pub const OP_AND: u8 = 1;
pub const OP_OR: u8 = 2;
pub const OP_NOR: u8 = 3;
pub const OP_EQ: u8 = 10;
pub const OP_GT: u8 = 11;
pub const OP_LT: u8 = 12;
pub const OP_EQ_SELF: u8 = 13;
pub const OP_BITMASK: u8 = 14;
pub const OP_ALLOWANCE: u8 = 15;
pub const OP_VALUE_LTE: u8 = 16;
pub const OP_ALLOWANCE_PRICED: u8 = 17;
pub const OP_EQ_BYTES: u8 = 18;
pub const OP_LEN_LTE: u8 = 19;
pub const OP_ARRAY_SOME: u8 = 20;
pub const OP_ARRAY_EVERY: u8 = 21;
/// A dynamic tuple (a struct holding `bytes` or arrays): its children read the tuple's own words
/// (Zodiac's Matches); static tuples are flattened into consecutive parameters instead.
pub const OP_MATCHES: u8 = 22;
// 23 was VALUE_PRICED: the native value is now always charged (`Permission.keeps_value`).
/// The word is this EVM address; a word that is no address at all is refused.
pub const OP_EQ_ADDRESS: u8 = 24;
const ADDRESS_BOUND: u256 = 0x10000000000000000000000000000000000000000; // 2^160

/// What an EVM permission lets through (`Permission.call`).
pub const CALL_FUNCTION: u8 = 0;
/// Any calldata (then no conditions).
pub const CALL_ANY: u8 = 1;
/// No calldata: a plain transfer of the chain's coin.
pub const CALL_TRANSFER: u8 = 2;

pub mod errors {
    pub const PERMISSION_NOT_IN_ROLE: felt252 = 'PERMISSION_NOT_IN_ROLE';
    pub const FUNCTION_NOT_ALLOWED: felt252 = 'FUNCTION_NOT_ALLOWED';
    pub const PARAMETER_NOT_ALLOWED: felt252 = 'PARAMETER_NOT_ALLOWED';
    pub const BAD_CONDITIONS: felt252 = 'BAD_CONDITIONS';
    pub const CALLDATA_TOO_SHORT: felt252 = 'CALLDATA_TOO_SHORT';
    pub const WRONG_PERMISSION_KIND: felt252 = 'WRONG_PERMISSION_KIND';
}

#[derive(Serde, Copy, Drop, PartialEq, Debug)]
pub struct Condition {
    pub parent: u32,
    pub op: u8,
    pub param: u32,
    pub value: u256,
}

/// An EVM call: target, function, conditions on its parameters.
#[derive(Serde, Copy, Drop, PartialEq, Debug)]
pub struct Permission {
    pub chain_id: u64,
    pub target: EthAddress,
    /// `CALL_FUNCTION`, `CALL_ANY` or `CALL_TRANSFER`.
    pub call: u8,
    /// The function selector (`CALL_FUNCTION`).
    pub selector: u32,
    /// Max native value per call.
    pub max_value: u256,
    /// The native value stays the wallet's (it wraps ETH): not charged to the budget.
    pub keeps_value: bool,
    pub conditions: Span<Condition>,
}

/// EIP-712 typed data: one domain (its separator binds name, version, chain and contract) and one
/// primary type; conditions on the message's `encodeData` words (dynamic fields are hashed there).
#[derive(Serde, Copy, Drop, PartialEq, Debug)]
pub struct TypedPermission {
    /// The wallet that signs: the role's wallet on this EVM chain.
    pub chain_id: u64,
    pub domain_separator: u256,
    pub type_hash: u256,
    pub conditions: Span<Condition>,
}

/// `personal_sign` of one message (keccak256 of its bytes); 0: any message.
#[derive(Serde, Copy, Drop, PartialEq, Debug)]
pub struct PersonalPermission {
    pub chain_id: u64,
    pub message_hash: u256,
}

/// One Solana instruction: program, data prefix (Anchor discriminator, SPL tag...), conditions on
/// data fields and accounts.
#[derive(Serde, Clone, Drop, PartialEq, Debug)]
pub struct SolanaPermission {
    /// `'solana'`, `'solana-devnet'`...
    pub cluster: felt252,
    pub program: u256,
    pub data_prefix: ByteArray,
    /// The role's wallet on this cluster (for `EQ_SELF`).
    pub self_key: u256,
    pub conditions: Span<Condition>,
}

/// Bitcoin spends from the role's P2WPKH wallet: to these outputs only (sha256 of the output
/// script; empty: any), change back to the wallet, capped amount and fee.
#[derive(Serde, Clone, Drop, PartialEq, Debug)]
pub struct BitcoinPermission {
    /// `'bitcoin'`, `'bitcoin-testnet'`...
    pub network: felt252,
    /// The wallet's 20-byte public key hash (`0014 <hash>` is its script).
    pub self_pubkey_hash: u256,
    pub recipients: Span<u256>,
    /// Per transaction, satoshis: paid to others, and fee. Both count in the budget.
    pub max_amount: u64,
    pub max_fee: u64,
}

/// EIP-7702: the role's wallet delegates its code to `address` (a session-key account) on one
/// chain (never chain 0, which would be every chain).
#[derive(Serde, Copy, Drop, PartialEq, Debug)]
pub struct DelegationPermission {
    pub chain_id: u64,
    pub address: EthAddress,
}

#[derive(Serde, Clone, Drop, PartialEq, Debug)]
pub enum AnyPermission {
    Evm: Permission,
    Typed: TypedPermission,
    Personal: PersonalPermission,
    Solana: SolanaPermission,
    Bitcoin: BitcoinPermission,
    Delegation: DelegationPermission,
}

/// A permission and where it sits in the role's permission tree.
#[derive(Serde, Clone, Drop, PartialEq, Debug)]
pub struct PermissionWitness {
    pub permission: AnyPermission,
    pub index: u64,
    pub siblings: Span<felt252>,
}

pub fn permission_leaf(permission: @AnyPermission) -> felt252 {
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

/// Opens a witness against the policy's tree; returns its permission.
pub fn open_permission(witness: @PermissionWitness, root: felt252, depth: u8) -> @AnyPermission {
    assert(root != 0, errors::PERMISSION_NOT_IN_ROLE);
    let leaf = permission_leaf(witness.permission);
    assert(
        permission_root(leaf, *witness.index, *witness.siblings, depth) == root,
        errors::PERMISSION_NOT_IN_ROLE,
    );
    witness.permission
}

/// What comparisons read.
#[derive(Copy, Drop)]
pub enum Source {
    /// ABI words of `data` from byte `base`; `value`: the native value (EVM calls).
    Abi: (@ByteArray, u32, u256),
    /// Solana instruction data and the keys of its accounts.
    Solana: (@ByteArray, Span<u256>),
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

fn word_at(data: @ByteArray, offset: u32) -> u256 {
    assert(data.len() >= offset + 32, errors::CALLDATA_TOO_SHORT);
    read_word(data, offset)
}

fn le_u64(data: @ByteArray, offset: u32) -> u256 {
    assert(data.len() >= offset + 8, errors::CALLDATA_TOO_SHORT);
    let mut value: u256 = 0;
    let mut i: u32 = 8;
    while i != 0 {
        i -= 1;
        value = value * 256 + data.at(offset + i).unwrap().into();
    }
    value
}

fn read(source: Source, param: u32) -> u256 {
    match source {
        Source::Abi((data, base, _)) => word_at(data, base + 32 * param),
        Source::Solana((data, accounts)) => {
            if param >= SOLANA_ACCOUNT {
                let i = param - SOLANA_ACCOUNT;
                assert(i < accounts.len(), errors::CALLDATA_TOO_SHORT);
                *accounts[i]
            } else if param >= SOLANA_FROM_END {
                let back = param - SOLANA_FROM_END;
                assert(back >= 8 && data.len() >= back, errors::CALLDATA_TOO_SHORT);
                le_u64(data, data.len() - back)
            } else {
                le_u64(data, param)
            }
        },
    }
}

/// Dynamic ABI parameter `param`: (start of its content, length).
fn dynamic(source: Source, param: u32) -> (@ByteArray, u32, u32) {
    match source {
        Source::Abi((data, base, _)) => {
            let offset: u32 = word_at(data, base + 32 * param)
                .try_into()
                .expect(errors::CALLDATA_TOO_SHORT);
            let at = base + offset;
            let len: u32 = word_at(data, at).try_into().expect(errors::CALLDATA_TOO_SHORT);
            (data, at + 32, len)
        },
        Source::Solana(_) => core::panic_with_felt252(errors::BAD_CONDITIONS),
    }
}

fn pow(base: u256, exp: u32) -> u256 {
    let mut r: u256 = 1;
    let mut i = 0;
    while i != exp {
        r *= base;
        i += 1;
    }
    r
}

fn to_budget_units(amount: u256, decimals: u256) -> u256 {
    let decimals: u8 = decimals.try_into().expect(errors::BAD_CONDITIONS);
    crate::gate_policy::to_budget_units(amount, decimals)
}

/// `amount` base units, in budget units (USD, 6 decimals), rounded up: `price` is in USD with 18
/// decimals per whole token (a token worth a millionth of a dollar still has a price), `decimals`
/// are the token's.
pub fn priced(amount: u256, price: u256, decimals: u32) -> u256 {
    let unit = pow(10, decimals + 12);
    (amount * price + unit - 1) / unit
}

/// What comparisons use besides the word they read.
#[derive(Copy, Drop)]
pub struct Context {
    /// The role's own wallet (`EQ_SELF`).
    pub self_word: u256,
    /// The policy's prices, resolved (`ALLOWANCE_PRICED`).
    pub prices: Span<u256>,
}

fn assert_address(word: u256) {
    assert(word < ADDRESS_BOUND, errors::PARAMETER_NOT_ALLOWED);
}

fn is_logic(op: u8) -> bool {
    op == OP_AND
        || op == OP_OR
        || op == OP_NOR
        || op == OP_ARRAY_SOME
        || op == OP_ARRAY_EVERY
        || op == OP_MATCHES
}

/// Children of `i` combined: (AND: all, OR: any, NOR: none); charges of the taken branches.
fn children(
    conditions: Span<Condition>,
    i: u32,
    op: u8,
    source: Source,
    context: Context,
    element: Option<u256>,
    ref charged: u256,
) -> bool {
    let mut any = false;
    let mut all = true;
    let mut j = i + 1;
    while j != conditions.len() {
        if *conditions[j].parent == i {
            let mut branch: u256 = 0;
            let ok = eval(conditions, j, source, context, element, ref branch);
            if ok {
                if !any || op == OP_AND {
                    charged += branch;
                }
                any = true;
            } else {
                all = false;
            }
            if op == OP_OR && any {
                break;
            }
        }
        j += 1;
    }
    if op == OP_AND {
        all
    } else if op == OP_OR {
        any
    } else {
        !any
    }
}

/// Evaluates node `i`; adds what allowance nodes on the taken branch charge. `element`: inside an
/// array node, the element comparisons read.
fn eval(
    conditions: Span<Condition>,
    i: u32,
    source: Source,
    context: Context,
    element: Option<u256>,
    ref charged: u256,
) -> bool {
    let node = *conditions[i];
    if node.op == OP_PASS {
        return true;
    }
    if node.op == OP_AND || node.op == OP_OR || node.op == OP_NOR {
        return children(conditions, i, node.op, source, context, element, ref charged);
    }
    if node.op == OP_MATCHES {
        let inner = match source {
            Source::Abi((data, base, value)) => {
                let offset: u32 = word_at(data, base + 32 * node.param)
                    .try_into()
                    .expect(errors::CALLDATA_TOO_SHORT);
                Source::Abi((data, base + offset, value))
            },
            Source::Solana(_) => core::panic_with_felt252(errors::BAD_CONDITIONS),
        };
        return children(conditions, i, OP_AND, inner, context, element, ref charged);
    }
    if node.op == OP_ARRAY_SOME || node.op == OP_ARRAY_EVERY {
        let (data, start, len) = dynamic(source, node.param);
        assert(len <= MAX_ARRAY, errors::PARAMETER_NOT_ALLOWED);
        let mut k = 0;
        let mut result = node.op == OP_ARRAY_EVERY;
        while k != len {
            let item = word_at(data, start + 32 * k);
            let mut branch: u256 = 0;
            let ok = children(conditions, i, OP_AND, source, context, Some(item), ref branch);
            if node.op == OP_ARRAY_SOME && ok {
                charged += branch;
                result = true;
                break;
            }
            if node.op == OP_ARRAY_EVERY {
                if !ok {
                    result = false;
                    break;
                }
                charged += branch;
            }
            k += 1;
        }
        return result;
    }
    if node.op == OP_VALUE_LTE {
        return match source {
            Source::Abi((_, _, value)) => value <= node.value,
            Source::Solana(_) => core::panic_with_felt252(errors::BAD_CONDITIONS),
        };
    }
    if node.op == OP_EQ_BYTES || node.op == OP_LEN_LTE {
        let (data, start, len) = dynamic(source, node.param);
        if node.op == OP_LEN_LTE {
            return len.into() <= node.value;
        }
        assert(data.len() >= start + len, errors::CALLDATA_TOO_SHORT);
        let mut bytes: ByteArray = Default::default();
        let mut k = 0;
        while k != len {
            bytes.append_byte(data.at(start + k).unwrap());
            k += 1;
        }
        return keccak_be(@bytes) == node.value;
    }
    let word = match element {
        Some(item) => item,
        None => read(source, node.param),
    };
    if node.op == OP_EQ {
        word == node.value
    } else if node.op == OP_GT {
        word > node.value
    } else if node.op == OP_LT {
        word < node.value
    } else if node.op == OP_EQ_ADDRESS {
        assert_address(word);
        word == node.value
    } else if node.op == OP_EQ_SELF {
        if let Source::Abi(_) = source {
            assert_address(word);
        }
        word == context.self_word
    } else if node.op == OP_BITMASK {
        let two120: u256 = pow(2, 120);
        let shift: u32 = (node.value / pow(2, 240)).try_into().expect(errors::BAD_CONDITIONS);
        assert(shift < 32, errors::BAD_CONDITIONS);
        let mask = (node.value / two120) % two120;
        let expected = node.value % two120;
        let shifted = word / pow(256, shift);
        // Bitwise AND on u256.
        (shifted & mask) == expected
    } else if node.op == OP_ALLOWANCE {
        charged += to_budget_units(word, node.value);
        true
    } else if node.op == OP_ALLOWANCE_PRICED {
        let decimals: u32 = (node.value % 256).try_into().expect(errors::BAD_CONDITIONS);
        let index: u32 = (node.value / 256).try_into().expect(errors::BAD_CONDITIONS);
        charged += priced(word, crate::gate_policy::price_at(context.prices, index), decimals);
        true
    } else {
        core::panic_with_felt252(errors::BAD_CONDITIONS)
    }
}

/// Well formed: the root is node 0 (its own parent); every other node's parent is an earlier
/// logical (or array) node.
fn check_shape(conditions: Span<Condition>) {
    assert(conditions.len() <= MAX_CONDITIONS, errors::BAD_CONDITIONS);
    let mut i = 0;
    while i != conditions.len() {
        let node = *conditions[i];
        if i == 0 {
            assert(node.parent == 0, errors::BAD_CONDITIONS);
        } else {
            assert(node.parent < i, errors::BAD_CONDITIONS);
            assert(is_logic(*conditions[node.parent].op), errors::BAD_CONDITIONS);
        }
        i += 1;
    }
}

/// Evaluates a condition tree on a source; returns what it charges to the budget.
pub fn check_conditions(conditions: Span<Condition>, source: Source, context: Context) -> u256 {
    if conditions.is_empty() {
        return 0;
    }
    check_shape(conditions);
    let mut charged: u256 = 0;
    assert(
        eval(conditions, 0, source, context, None, ref charged), errors::PARAMETER_NOT_ALLOWED,
    );
    charged
}

/// Checks `tx` against an EVM permission (already proven in the role's tree); returns what it
/// charges to the budget: the native value it sends away (at `coin`) and its conditions' charges.
pub fn check_permission(
    permission: @Permission,
    tx: @Eip1559Tx,
    self_address: EthAddress,
    prices: Span<u256>,
    coin: u256,
) -> u256 {
    assert(*permission.chain_id == *tx.chain_id, errors::FUNCTION_NOT_ALLOWED);
    assert(*permission.target == *tx.to, errors::FUNCTION_NOT_ALLOWED);
    assert(*tx.value <= *permission.max_value, crate::gate_policy::errors::VALUE_OVER_LIMIT);
    let sent = if *permission.keeps_value {
        0
    } else {
        priced(*tx.value, coin, 18)
    };
    let conditions = *permission.conditions;
    if *permission.call == CALL_ANY || *permission.call == CALL_TRANSFER {
        assert(conditions.is_empty(), errors::BAD_CONDITIONS);
        if *permission.call == CALL_TRANSFER {
            assert(tx.data.len() == 0, errors::FUNCTION_NOT_ALLOWED);
        }
        return sent;
    }
    assert(*permission.call == CALL_FUNCTION, errors::BAD_CONDITIONS);
    assert(selector_of(tx.data) == *permission.selector, errors::FUNCTION_NOT_ALLOWED);
    let own: felt252 = self_address.into();
    sent
        + check_conditions(
            conditions,
            Source::Abi((tx.data, 4, *tx.value)),
            Context { self_word: own.into(), prices },
        )
}
