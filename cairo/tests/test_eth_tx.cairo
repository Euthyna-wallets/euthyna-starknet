// Vectors from scripts/vectors/eth_vectors.py (pyrlp + eth-utils keccak).
use euthyna_starknet::eth_tx::{Eip1559Tx, decode_erc20_transfer, keccak_be, signing_hash};
use starknet::EthAddress;

fn addr(value: felt252) -> EthAddress {
    value.try_into().unwrap()
}

fn transfer_data(recipient: u256, amount: u256) -> ByteArray {
    let mut data: ByteArray = Default::default();
    data.append_byte(0xa9);
    data.append_byte(0x05);
    data.append_byte(0x9c);
    data.append_byte(0xbb);
    data.append_word(recipient.high.into(), 16);
    data.append_word(recipient.low.into(), 16);
    data.append_word(amount.high.into(), 16);
    data.append_word(amount.low.into(), 16);
    data
}

pub fn usdc_transfer_tx() -> Eip1559Tx {
    Eip1559Tx {
        chain_id: 11155111,
        nonce: 7,
        max_priority_fee_per_gas: 1_500_000_000,
        max_fee_per_gas: 30_000_000_000,
        gas_limit: 60000,
        to: addr(0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238),
        value: 0,
        data: transfer_data(0x2222222222222222222222222222222222222222, 5_000_000),
    }
}

#[test]
fn test_keccak_empty() {
    let empty: ByteArray = Default::default();
    assert_eq!(
        keccak_be(@empty), 0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470_u256,
    );
}

#[test]
fn test_eip1559_erc20_transfer_hash() {
    assert_eq!(
        signing_hash(@usdc_transfer_tx()),
        0x7e621e2084d8ba6d19adda0aefc5c135bf7e5e69d386dd2d24dc2de9322588b7_u256,
    );
}

#[test]
fn test_eip1559_native_transfer_hash() {
    let tx = Eip1559Tx {
        chain_id: 11155111,
        nonce: 0,
        max_priority_fee_per_gas: 1_500_000_000,
        max_fee_per_gas: 30_000_000_000,
        gas_limit: 21000,
        to: addr(0x3333333333333333333333333333333333333333),
        value: 1_000_000_000_000_000,
        data: Default::default(),
    };
    assert_eq!(
        signing_hash(@tx), 0x419b0ecdf5e9a92f57a896a41bfe7ff11098445b506b814f474e73d5ed59a784_u256,
    );
}

#[test]
fn test_decode_erc20_transfer() {
    let (recipient, amount) = decode_erc20_transfer(@usdc_transfer_tx().data).unwrap();
    assert_eq!(recipient, addr(0x2222222222222222222222222222222222222222));
    assert_eq!(amount, 5_000_000);
    let empty: ByteArray = Default::default();
    assert!(decode_erc20_transfer(@empty).is_none());
}
