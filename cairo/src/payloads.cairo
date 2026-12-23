//! What a role can ask to sign, besides EVM transactions: EIP-712 typed data, personal messages,
//! Solana messages and Bitcoin transactions. Each is checked against one or more permissions of
//! the role's tree (`conditions`) inside the proof, and yields the signature requests it needs
//! (curve, chain, hash), all from the role's wallets. Network fees always count in the budget:
//! an EVM transaction's (`gate_policy`), a Solana message's (signatures and priority fee, at their
//! maximum) and a Bitcoin transaction's (exact: the amounts it spends are read from the
//! transactions that paid them, as hardware wallets do, never claimed).
use core::sha256::compute_sha256_byte_array;
use crate::conditions::{
    AnyPermission, Context, PermissionWitness, Source, check_conditions, errors as cerrors,
    open_permission, priced,
};
use crate::eth_tx::{Eip1559Tx, keccak_be, signing_hash};
use crate::gate_policy::{GatePolicy, check_eth_tx_with, errors as perrors, native_price};
use crate::vault::{DOMAIN_ED25519, DOMAIN_SECP256K1};

/// ComputeBudget111111111111111111111111111111
pub const SOLANA_COMPUTE_BUDGET: u256 =
    0x0306466fe5211732ffecadba72c39be7bc8ce5bbc5f7126b2c439b3a40000000;
/// Solana's own rules: the fee of one signature, and the most compute units a transaction uses.
const LAMPORTS_PER_SIGNATURE: u256 = 5_000;
const MAX_COMPUTE_UNITS: u32 = 1_400_000;

pub mod errors {
    pub const BAD_MESSAGE: felt252 = 'BAD_MESSAGE';
    pub const BAD_TX: felt252 = 'BAD_TX';
    pub const OUTPUT_NOT_ALLOWED: felt252 = 'OUTPUT_NOT_ALLOWED';
    pub const AMOUNT_OVER_LIMIT: felt252 = 'AMOUNT_OVER_LIMIT';
    pub const FEE_OVER_LIMIT: felt252 = 'FEE_OVER_LIMIT';
    pub const PERMISSION_COUNT: felt252 = 'PERMISSION_COUNT';
}

#[derive(Serde, Drop, Debug)]
pub struct TypedPayload {
    pub chain_id: u64,
    pub domain_separator: u256,
    /// `encodeData(message)`: type hash, then one word per field.
    pub encoded: ByteArray,
}

#[derive(Serde, Drop, Debug)]
pub struct PersonalPayload {
    pub chain_id: u64,
    pub message: ByteArray,
}

#[derive(Serde, Drop, Debug)]
pub struct SolanaPayload {
    pub cluster: felt252,
    /// The serialized message (legacy or v0 without address lookup tables).
    pub message: ByteArray,
}

/// An input: the output `vout` of `previous`, the whole transaction that created it (serialized
/// without its witnesses, as its id is computed). Its amount is read there: a signature commits to
/// the amount of its own input only, so two requests claiming other amounts could otherwise be
/// joined into one transaction with an enormous fee.
#[derive(Serde, Clone, Drop, Debug)]
pub struct BtcInput {
    pub previous: ByteArray,
    pub vout: u32,
    pub sequence: u32,
}

/// An input as it is signed (BIP143).
#[derive(Copy, Drop, Debug, PartialEq)]
pub struct SpentOutput {
    /// The previous transaction's id as its 32 bytes appear in a serialized transaction.
    pub txid: u256,
    pub vout: u32,
    pub amount: u64,
    pub sequence: u32,
}

#[derive(Serde, Drop, Debug)]
pub struct BtcOutput {
    pub amount: u64,
    pub script: ByteArray,
}

/// An unsigned segwit transaction spending the role's P2WPKH outputs only.
#[derive(Serde, Drop, Debug)]
pub struct BitcoinPayload {
    pub network: felt252,
    pub version: u32,
    pub inputs: Span<BtcInput>,
    pub outputs: Span<BtcOutput>,
    pub locktime: u32,
}

/// An EIP-7702 authorization of the role's wallet (a trading session: delegate to a session-key
/// account whose own limits bound the session).
#[derive(Serde, Copy, Drop, Debug)]
pub struct DelegationPayload {
    pub chain_id: u64,
    pub address: starknet::EthAddress,
    pub nonce: u64,
}

#[derive(Serde, Drop, Debug)]
pub enum RolePayload {
    Evm: Eip1559Tx,
    Typed: TypedPayload,
    Personal: PersonalPayload,
    Solana: SolanaPayload,
    Bitcoin: BitcoinPayload,
    Delegation: DelegationPayload,
}

/// keccak256(0x05 || rlp([chain_id, address, nonce])) (EIP-7702).
pub fn authorization_digest(d: @DelegationPayload) -> u256 {
    let mut list: ByteArray = Default::default();
    crate::eth_tx::rlp_uint(ref list, (*d.chain_id).into());
    crate::eth_tx::rlp_bytes(ref list, @crate::eth_tx::eth_address_bytes(*d.address));
    crate::eth_tx::rlp_uint(ref list, (*d.nonce).into());
    let mut out: ByteArray = Default::default();
    out.append_byte(0x05);
    crate::eth_tx::encode_length(ref out, list.len(), 0xc0);
    out.append(@list);
    keccak_be(@out)
}

/// One signature the payload needs, from the role's wallet on (curve, chain).
#[derive(Serde, Copy, Drop, PartialEq, Debug)]
pub struct SignTarget {
    pub domain: u64,
    pub chain: felt252,
    pub hash: u256,
}

fn append_u256(ref out: ByteArray, value: u256) {
    out.append_word(value.high.into(), 16);
    out.append_word(value.low.into(), 16);
}

fn append_le(ref out: ByteArray, value: u64, bytes: u32) {
    let mut v = value;
    let mut i = 0;
    while i != bytes {
        out.append_byte((v % 256).try_into().unwrap());
        v /= 256;
        i += 1;
    }
}

fn sha256(data: @ByteArray) -> u256 {
    let words = compute_sha256_byte_array(data);
    let mut out: u256 = 0;
    for w in words.span() {
        out = out * 0x100000000 + (*w).into();
    }
    out
}

fn sha256d(data: @ByteArray) -> u256 {
    let mut first: ByteArray = Default::default();
    append_u256(ref first, sha256(data));
    sha256(@first)
}

// ---------------------------------------------------------------- EIP-712 and personal_sign

pub fn typed_digest(domain_separator: u256, encoded: @ByteArray) -> u256 {
    let mut data: ByteArray = Default::default();
    data.append_byte(0x19);
    data.append_byte(0x01);
    append_u256(ref data, domain_separator);
    append_u256(ref data, keccak_be(encoded));
    keccak_be(@data)
}

fn decimal(ref out: ByteArray, value: u32) {
    if value >= 10 {
        decimal(ref out, value / 10);
    }
    out.append_byte((value % 10).try_into().unwrap() + 48);
}

pub fn personal_digest(message: @ByteArray) -> u256 {
    let mut data: ByteArray = "\x19Ethereum Signed Message:\n";
    decimal(ref data, message.len());
    data.append(message);
    keccak_be(@data)
}

// ---------------------------------------------------------------- Solana

fn byte(data: @ByteArray, ref at: u32) -> u8 {
    let b = data.at(at).expect(errors::BAD_MESSAGE);
    at += 1;
    b
}

fn compact_u16(data: @ByteArray, ref at: u32) -> u32 {
    let mut value: u32 = 0;
    let mut shift: u32 = 1;
    let mut i: u32 = 0;
    loop {
        let b: u32 = byte(data, ref at).into();
        value += (b % 128) * shift;
        i += 1;
        if b < 128 {
            break;
        }
        assert(i < 3, errors::BAD_MESSAGE);
        shift *= 128;
    }
    value
}

fn key(data: @ByteArray, ref at: u32) -> u256 {
    assert(data.len() >= at + 32, errors::BAD_MESSAGE);
    let k = crate::eth_tx::read_word(data, at);
    at += 32;
    k
}

/// One instruction of a message: its program key, the keys of its accounts and its data.
#[derive(Drop, Debug)]
pub struct SolanaInstruction {
    pub program: u256,
    pub accounts: Span<u256>,
    pub data: ByteArray,
}

/// Parses a legacy or v0 message (v0 without address lookup tables): the signatures it needs, and
/// its instructions.
pub fn parse_solana_message(message: @ByteArray) -> (u8, Array<SolanaInstruction>) {
    let mut at: u32 = 0;
    let first = byte(message, ref at);
    let versioned = first >= 0x80;
    if versioned {
        assert(first == 0x80, errors::BAD_MESSAGE);
        at = 1;
    } else {
        at = 0;
    }
    let signatures = byte(message, ref at);
    assert(signatures != 0, errors::BAD_MESSAGE);
    at += 2; // read-only counts
    let n = compact_u16(message, ref at);
    let mut keys: Array<u256> = array![];
    let mut i = 0;
    while i != n {
        keys.append(key(message, ref at));
        i += 1;
    }
    let keys = keys.span();
    at += 32; // recent blockhash
    let count = compact_u16(message, ref at);
    let mut out: Array<SolanaInstruction> = array![];
    let mut k = 0;
    while k != count {
        let program_index: u32 = byte(message, ref at).into();
        assert(program_index < keys.len(), errors::BAD_MESSAGE);
        let na = compact_u16(message, ref at);
        let mut accounts: Array<u256> = array![];
        let mut j = 0;
        while j != na {
            let index: u32 = byte(message, ref at).into();
            assert(index < keys.len(), errors::BAD_MESSAGE);
            accounts.append(*keys[index]);
            j += 1;
        }
        let len = compact_u16(message, ref at);
        let mut data: ByteArray = Default::default();
        let mut j = 0;
        while j != len {
            data.append_byte(byte(message, ref at));
            j += 1;
        }
        out
            .append(
                SolanaInstruction {
                    program: *keys[program_index], accounts: accounts.span(), data,
                },
            );
        k += 1;
    }
    if versioned {
        assert(compact_u16(message, ref at) == 0, errors::BAD_MESSAGE);
    }
    assert(at == message.len(), errors::BAD_MESSAGE);
    (signatures, out)
}

/// Little-endian number of `bytes` bytes at `at`.
fn le(data: @ByteArray, at: u32, bytes: u32) -> u64 {
    assert(data.len() >= at + bytes, errors::BAD_MESSAGE);
    let mut value: u64 = 0;
    let mut i = bytes;
    while i != 0 {
        i -= 1;
        value = value * 256 + data.at(at + i).unwrap().into();
    }
    value
}

/// The compute budget a message sets: units and price per unit, each at most once.
#[derive(Copy, Drop)]
struct ComputeBudget {
    units: Option<u32>,
    price: Option<u64>,
}

/// Reads a ComputeBudget instruction: `SetComputeUnitLimit(u32)` or `SetComputeUnitPrice(u64)`.
fn read_compute_budget(ref budget: ComputeBudget, data: @ByteArray) {
    assert(data.len() != 0, errors::BAD_MESSAGE);
    let kind = data.at(0).unwrap();
    if kind == 2 {
        assert(data.len() == 5 && budget.units.is_none(), errors::BAD_MESSAGE);
        budget.units = Some(le(data, 1, 4).try_into().unwrap());
    } else if kind == 3 {
        assert(data.len() == 9 && budget.price.is_none(), errors::BAD_MESSAGE);
        budget.price = Some(le(data, 1, 8));
    } else {
        core::panic_with_felt252(errors::BAD_MESSAGE);
    }
}

/// The most a message can cost in fees, in lamports: its signatures and its priority fee.
fn solana_fee(signatures: u8, budget: ComputeBudget) -> u256 {
    let units: u256 = budget.units.unwrap_or(MAX_COMPUTE_UNITS).into();
    let price: u256 = budget.price.unwrap_or(0).into();
    signatures.into() * LAMPORTS_PER_SIGNATURE + (units * price + 999_999) / 1_000_000
}

fn starts_with(data: @ByteArray, prefix: @ByteArray) -> bool {
    if data.len() < prefix.len() {
        return false;
    }
    let mut i = 0;
    while i != prefix.len() {
        if data.at(i).unwrap() != prefix.at(i).unwrap() {
            return false;
        }
        i += 1;
    }
    true
}

// ---------------------------------------------------------------- Bitcoin

fn varint(ref out: ByteArray, value: u32) {
    if value < 0xfd {
        out.append_byte(value.try_into().unwrap());
    } else {
        assert(value <= 0xffff, errors::BAD_TX);
        out.append_byte(0xfd);
        append_le(ref out, value.into(), 2);
    }
}

/// `0014 <pubkey hash>`: the role's wallet script.
pub fn p2wpkh_script(pubkey_hash: u256) -> ByteArray {
    let mut s: ByteArray = Default::default();
    s.append_byte(0x00);
    s.append_byte(0x14);
    let h: felt252 = pubkey_hash.try_into().expect(errors::BAD_TX);
    s.append_word(h, 20);
    s
}

fn compact_size(data: @ByteArray, ref at: u32) -> u32 {
    let first = byte(data, ref at);
    if first < 0xfd {
        return first.into();
    }
    let bytes: u32 = if first == 0xfd {
        2
    } else if first == 0xfe {
        4
    } else {
        core::panic_with_felt252(errors::BAD_TX)
    };
    let value = le(data, at, bytes);
    at += bytes;
    value.try_into().unwrap()
}

/// The amount of the output `vout` of a serialized transaction (no witnesses), read to its last
/// byte: the bytes are bound by the transaction's id, so nothing here can be made up.
pub fn output_amount(transaction: @ByteArray, vout: u32) -> u64 {
    let mut at: u32 = 4; // version
    let inputs = compact_size(transaction, ref at);
    assert(inputs != 0, errors::BAD_TX);
    let mut i = 0;
    while i != inputs {
        at += 36; // outpoint
        at += compact_size(transaction, ref at);
        at += 4; // sequence
        i += 1;
    }
    let outputs = compact_size(transaction, ref at);
    assert(vout < outputs, errors::BAD_TX);
    let mut amount: u64 = 0;
    let mut k = 0;
    while k != outputs {
        if k == vout {
            amount = le(transaction, at, 8);
        }
        at += 8;
        at += compact_size(transaction, ref at);
        k += 1;
    }
    assert(at + 4 == transaction.len(), errors::BAD_TX); // locktime
    amount
}

/// Each input with the id and amount its previous transaction gives.
pub fn spent_outputs(inputs: Span<BtcInput>) -> Span<SpentOutput> {
    let mut out = array![];
    for input in inputs {
        out
            .append(
                SpentOutput {
                    txid: sha256d(input.previous),
                    vout: *input.vout,
                    amount: output_amount(input.previous, *input.vout),
                    sequence: *input.sequence,
                },
            );
    }
    out.span()
}

/// BIP143 signature hashes (SIGHASH_ALL) of every input, all spending `pubkey_hash`'s P2WPKH.
pub fn bip143_sighashes(
    tx: @BitcoinPayload, spent: Span<SpentOutput>, pubkey_hash: u256,
) -> Array<u256> {
    let mut prevouts: ByteArray = Default::default();
    let mut sequences: ByteArray = Default::default();
    for input in spent {
        append_u256(ref prevouts, *input.txid);
        append_le(ref prevouts, (*input.vout).into(), 4);
        append_le(ref sequences, (*input.sequence).into(), 4);
    }
    let mut outputs: ByteArray = Default::default();
    for output in *tx.outputs {
        append_le(ref outputs, *output.amount, 8);
        varint(ref outputs, output.script.len());
        outputs.append(output.script);
    }
    let hash_prevouts = sha256d(@prevouts);
    let hash_sequence = sha256d(@sequences);
    let hash_outputs = sha256d(@outputs);
    let h: felt252 = pubkey_hash.try_into().expect(errors::BAD_TX);
    let mut out = array![];
    for input in spent {
        let mut pre: ByteArray = Default::default();
        append_le(ref pre, (*tx.version).into(), 4);
        append_u256(ref pre, hash_prevouts);
        append_u256(ref pre, hash_sequence);
        append_u256(ref pre, *input.txid);
        append_le(ref pre, (*input.vout).into(), 4);
        // scriptCode of P2WPKH: OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIG
        pre.append_byte(0x19);
        pre.append_byte(0x76);
        pre.append_byte(0xa9);
        pre.append_byte(0x14);
        pre.append_word(h, 20);
        pre.append_byte(0x88);
        pre.append_byte(0xac);
        append_le(ref pre, *input.amount, 8);
        append_le(ref pre, (*input.sequence).into(), 4);
        append_u256(ref pre, hash_outputs);
        append_le(ref pre, (*tx.locktime).into(), 4);
        append_le(ref pre, 1, 4);
        out.append(sha256d(@pre));
    }
    out
}

/// keccak256 of the concatenated hashes: what the role's key signs for a multi-signature payload.
pub fn digest_of(hashes: Span<u256>) -> u256 {
    let mut data: ByteArray = Default::default();
    for h in hashes {
        append_u256(ref data, *h);
    }
    keccak_be(@data)
}

fn bytes_eq(a: @ByteArray, b: @ByteArray) -> bool {
    a.len() == b.len() && starts_with(a, b)
}

fn contains(list: Span<u256>, value: u256) -> bool {
    for item in list {
        if *item == value {
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------- dispatch

/// Checks a payload against the role's policy and the permissions it opens. `prices`: the policy's,
/// resolved (USD with 18 decimals per whole coin). Returns the signatures it needs, the digest the role's key
/// signs, and what it charges to the budget.
pub fn check_payload(
    policy: @GatePolicy,
    payload: @RolePayload,
    permissions: Span<PermissionWitness>,
    now: u64,
    prices: Span<u256>,
) -> (Array<SignTarget>, u256, u256) {
    match payload {
        RolePayload::Evm(tx) => {
            let amount = check_eth_tx_with(policy, tx, now, permissions, prices);
            let hash = signing_hash(tx);
            (
                array![SignTarget { domain: DOMAIN_SECP256K1, chain: (*tx.chain_id).into(), hash }],
                hash,
                amount,
            )
        },
        RolePayload::Typed(t) => {
            assert(now <= *policy.expires_at, perrors::ROLE_EXPIRED);
            assert(permissions.len() == 1, errors::PERMISSION_COUNT);
            let opened = open_permission(
                permissions[0], *policy.permissions_root, *policy.permissions_depth,
            );
            let p = match opened {
                AnyPermission::Typed(p) => p,
                _ => core::panic_with_felt252(cerrors::WRONG_PERMISSION_KIND),
            };
            assert(*p.chain_id == *t.chain_id, cerrors::FUNCTION_NOT_ALLOWED);
            assert(*p.domain_separator == *t.domain_separator, cerrors::FUNCTION_NOT_ALLOWED);
            let len = t.encoded.len();
            assert(len >= 32 && len % 32 == 0, errors::BAD_MESSAGE);
            assert(
                crate::eth_tx::read_word(t.encoded, 0) == *p.type_hash,
                cerrors::FUNCTION_NOT_ALLOWED,
            );
            let own: felt252 = (*policy.self_address).into();
            let charged = check_conditions(
                *p.conditions,
                Source::Abi((t.encoded, 32, 0)),
                Context { self_word: own.into(), prices },
            );
            let hash = typed_digest(*t.domain_separator, t.encoded);
            (
                array![SignTarget { domain: DOMAIN_SECP256K1, chain: (*t.chain_id).into(), hash },],
                hash,
                charged,
            )
        },
        RolePayload::Personal(m) => {
            assert(now <= *policy.expires_at, perrors::ROLE_EXPIRED);
            assert(permissions.len() == 1, errors::PERMISSION_COUNT);
            let opened = open_permission(
                permissions[0], *policy.permissions_root, *policy.permissions_depth,
            );
            let p = match opened {
                AnyPermission::Personal(p) => p,
                _ => core::panic_with_felt252(cerrors::WRONG_PERMISSION_KIND),
            };
            assert(*p.chain_id == *m.chain_id, cerrors::FUNCTION_NOT_ALLOWED);
            assert(
                *p.message_hash == 0 || *p.message_hash == keccak_be(m.message),
                cerrors::PARAMETER_NOT_ALLOWED,
            );
            let hash = personal_digest(m.message);
            (
                array![SignTarget { domain: DOMAIN_SECP256K1, chain: (*m.chain_id).into(), hash },],
                hash,
                0,
            )
        },
        RolePayload::Solana(s) => {
            assert(now <= *policy.expires_at, perrors::ROLE_EXPIRED);
            let coin = native_price(policy, *s.cluster, prices);
            let (signatures, instructions) = parse_solana_message(s.message);
            assert(!instructions.is_empty(), errors::PERMISSION_COUNT);
            let mut charged: u256 = 0;
            let mut budget = ComputeBudget { units: None, price: None };
            let mut k = 0;
            for ix in instructions.span() {
                // Compute budget instructions only set the fee, counted below: no permission.
                if *ix.program == SOLANA_COMPUTE_BUDGET {
                    read_compute_budget(ref budget, ix.data);
                    continue;
                }
                assert(k < permissions.len(), errors::PERMISSION_COUNT);
                let opened = open_permission(
                    permissions[k], *policy.permissions_root, *policy.permissions_depth,
                );
                let p = match opened {
                    AnyPermission::Solana(p) => p,
                    _ => core::panic_with_felt252(cerrors::WRONG_PERMISSION_KIND),
                };
                assert(*p.cluster == *s.cluster, cerrors::FUNCTION_NOT_ALLOWED);
                assert(*p.program == *ix.program, cerrors::FUNCTION_NOT_ALLOWED);
                assert(starts_with(ix.data, p.data_prefix), cerrors::FUNCTION_NOT_ALLOWED);
                charged +=
                    check_conditions(
                        *p.conditions,
                        Source::Solana((ix.data, *ix.accounts)),
                        Context { self_word: *p.self_key, prices },
                    );
                k += 1;
            }
            assert(k == permissions.len(), errors::PERMISSION_COUNT);
            charged += priced(solana_fee(signatures, budget), coin, 9);
            let hash = keccak_be(s.message);
            (array![SignTarget { domain: DOMAIN_ED25519, chain: *s.cluster, hash }], hash, charged)
        },
        RolePayload::Bitcoin(b) => {
            assert(now <= *policy.expires_at, perrors::ROLE_EXPIRED);
            assert(permissions.len() == 1, errors::PERMISSION_COUNT);
            let opened = open_permission(
                permissions[0], *policy.permissions_root, *policy.permissions_depth,
            );
            let p = match opened {
                AnyPermission::Bitcoin(p) => p,
                _ => core::panic_with_felt252(cerrors::WRONG_PERMISSION_KIND),
            };
            assert(*p.network == *b.network, cerrors::FUNCTION_NOT_ALLOWED);
            assert(!(*b.inputs).is_empty() && !(*b.outputs).is_empty(), errors::BAD_TX);
            let coin = native_price(policy, *b.network, prices);
            let own = p2wpkh_script(*p.self_pubkey_hash);
            let spent = spent_outputs(*b.inputs);
            let mut total_in: u64 = 0;
            for input in spent {
                total_in += *input.amount;
            }
            let mut total_out: u64 = 0;
            let mut sent: u64 = 0;
            for output in *b.outputs {
                total_out += *output.amount;
                if bytes_eq(output.script, @own) {
                    continue;
                }
                assert(
                    (*p.recipients).is_empty() || contains(*p.recipients, sha256(output.script)),
                    errors::OUTPUT_NOT_ALLOWED,
                );
                sent += *output.amount;
            }
            // The amounts come from the previous transactions themselves: the fee is exact.
            assert(total_in >= total_out, errors::BAD_TX);
            let fee = total_in - total_out;
            assert(sent <= *p.max_amount, errors::AMOUNT_OVER_LIMIT);
            assert(fee <= *p.max_fee, errors::FEE_OVER_LIMIT);
            let charged = priced((sent + fee).into(), coin, 8);
            let hashes = bip143_sighashes(b, spent, *p.self_pubkey_hash);
            let mut targets = array![];
            for h in hashes.span() {
                targets
                    .append(SignTarget { domain: DOMAIN_SECP256K1, chain: *b.network, hash: *h });
            }
            (targets, digest_of(hashes.span()), charged)
        },
        RolePayload::Delegation(d) => {
            assert(now <= *policy.expires_at, perrors::ROLE_EXPIRED);
            assert(permissions.len() == 1, errors::PERMISSION_COUNT);
            let opened = open_permission(
                permissions[0], *policy.permissions_root, *policy.permissions_depth,
            );
            let p = match opened {
                AnyPermission::Delegation(p) => p,
                _ => core::panic_with_felt252(cerrors::WRONG_PERMISSION_KIND),
            };
            assert(*d.chain_id != 0 && *p.chain_id == *d.chain_id, cerrors::FUNCTION_NOT_ALLOWED);
            assert(*p.address == *d.address, cerrors::PARAMETER_NOT_ALLOWED);
            let hash = authorization_digest(d);
            (
                array![SignTarget { domain: DOMAIN_SECP256K1, chain: (*d.chain_id).into(), hash },],
                hash,
                0,
            )
        },
    }
}
