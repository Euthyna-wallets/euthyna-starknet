//! EIP-1559 (type 2) transaction encoding and signing hash.
//!
//! signing_hash = keccak256(0x02 || rlp([chain_id, nonce, max_priority_fee_per_gas,
//!                                       max_fee_per_gas, gas_limit, to, value, data, []]))
use core::keccak::compute_keccak_byte_array;
use starknet::EthAddress;

#[derive(Serde, Drop, Clone, PartialEq, Debug)]
pub struct Eip1559Tx {
    pub chain_id: u64,
    pub nonce: u64,
    pub max_priority_fee_per_gas: u128,
    pub max_fee_per_gas: u128,
    pub gas_limit: u64,
    pub to: EthAddress,
    pub value: u256,
    pub data: ByteArray,
}

/// Big-endian bytes of `value` without leading zeros (empty for 0).
pub fn be_bytes_minimal(value: u256) -> ByteArray {
    let mut out: ByteArray = Default::default();
    let mut started = false;
    let mut i: u32 = 32;
    while i != 0 {
        i -= 1;
        let byte: u8 = ((value / pow256(i)) % 256).try_into().unwrap();
        if byte != 0 {
            started = true;
        }
        if started {
            out.append_byte(byte);
        }
    }
    out
}

fn pow256(exp: u32) -> u256 {
    let mut result: u256 = 1;
    let mut i = 0;
    while i != exp {
        result *= 256;
        i += 1;
    }
    result
}

pub fn encode_length(ref out: ByteArray, len: u32, offset: u8) {
    if len <= 55 {
        out.append_byte(offset + len.try_into().unwrap());
    } else {
        let len_bytes = be_bytes_minimal(len.into());
        out.append_byte(offset + 55 + len_bytes.len().try_into().unwrap());
        out.append(@len_bytes);
    }
}

/// RLP encoding of a byte string.
pub fn rlp_bytes(ref out: ByteArray, bytes: @ByteArray) {
    let len = bytes.len();
    if len == 1 && bytes.at(0).unwrap() < 0x80 {
        out.append_byte(bytes.at(0).unwrap());
        return;
    }
    encode_length(ref out, len, 0x80);
    out.append(bytes);
}

pub fn rlp_uint(ref out: ByteArray, value: u256) {
    rlp_bytes(ref out, @be_bytes_minimal(value));
}

pub fn eth_address_bytes(address: EthAddress) -> ByteArray {
    let value: u256 = Into::<felt252, u256>::into(address.into());
    let mut out: ByteArray = Default::default();
    let mut i: u32 = 20;
    while i != 0 {
        i -= 1;
        out.append_byte(((value / pow256(i)) % 256).try_into().unwrap());
    }
    out
}

/// keccak256 of `bytes`, as a big-endian u256 (the usual Ethereum representation).
pub fn keccak_be(bytes: @ByteArray) -> u256 {
    let le = compute_keccak_byte_array(bytes);
    u256 {
        low: core::integer::u128_byte_reverse(le.high),
        high: core::integer::u128_byte_reverse(le.low),
    }
}

pub fn encode_unsigned(tx: @Eip1559Tx) -> ByteArray {
    let mut payload: ByteArray = Default::default();
    rlp_uint(ref payload, (*tx.chain_id).into());
    rlp_uint(ref payload, (*tx.nonce).into());
    rlp_uint(ref payload, (*tx.max_priority_fee_per_gas).into());
    rlp_uint(ref payload, (*tx.max_fee_per_gas).into());
    rlp_uint(ref payload, (*tx.gas_limit).into());
    rlp_bytes(ref payload, @eth_address_bytes(*tx.to));
    rlp_uint(ref payload, *tx.value);
    rlp_bytes(ref payload, tx.data);
    payload.append_byte(0xc0); // empty access list

    let mut out: ByteArray = Default::default();
    out.append_byte(0x02);
    encode_length(ref out, payload.len(), 0xc0);
    out.append(@payload);
    out
}

pub fn signing_hash(tx: @Eip1559Tx) -> u256 {
    keccak_be(@encode_unsigned(tx))
}

/// ERC-20 `transfer(address,uint256)` decoding: returns (recipient, amount) when `data` is exactly
/// a transfer call.
pub fn decode_erc20_transfer(data: @ByteArray) -> Option<(EthAddress, u256)> {
    if data.len() != 68 {
        return None;
    }
    if data.at(0).unwrap() != 0xa9
        || data.at(1).unwrap() != 0x05
        || data.at(2).unwrap() != 0x9c
        || data.at(3).unwrap() != 0xbb {
        return None;
    }
    let recipient = read_word(data, 4);
    if recipient.high > 0xffffffff {
        return None;
    }
    let amount = read_word(data, 36);
    let recipient_felt: felt252 = recipient.try_into().unwrap();
    Some((recipient_felt.try_into().unwrap(), amount))
}

/// The 32-byte big-endian word at `offset` (the caller checks the length).
pub fn read_word(data: @ByteArray, offset: u32) -> u256 {
    let mut value: u256 = 0;
    let mut i: u32 = 0;
    while i != 32 {
        value = value * 256 + data.at(offset + i).unwrap().into();
        i += 1;
    }
    value
}
