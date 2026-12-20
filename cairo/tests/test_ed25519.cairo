// ed25519 (RFC 8032) against Python's cryptography: key = bytes 0..31, message "0x" + "ab" * 32.
use euthyna_starknet::ed25519::verify;

fn msg() -> Array<u8> {
    let text: ByteArray = "0xabababababababababababababababababababababababababababababababab";
    let mut m = array![];
    for i in 0..text.len() {
        m.append(text.at(i).unwrap());
    }
    m
}

#[test]
fn a_signature_verifies() {
    assert!(verify(msg().span(), 0xb83155126486dc1d5f0da59b30d6e46799c04be718dd701dbe10cef3bf07a103_u256, 0x22f0627bcb72c7ea8aa709cdce7618d3c95fb5a1cbb999c4629a4836155d1d73_u256, 0x19122a9903a5a941df3bb8ac80b69b752db50ae7c0eb89ecb417aae041194b5d_u256, 0x07e759417f66327d748ee1e8700956d66aaa9fee532c92a69d9b903f035136a8_u256));
}

#[test]
fn another_message_key_or_x_fails() {
    let mut other = msg();
    other.append(0x30);
    assert!(!verify(other.span(), 0xb83155126486dc1d5f0da59b30d6e46799c04be718dd701dbe10cef3bf07a103_u256, 0x22f0627bcb72c7ea8aa709cdce7618d3c95fb5a1cbb999c4629a4836155d1d73_u256, 0x19122a9903a5a941df3bb8ac80b69b752db50ae7c0eb89ecb417aae041194b5d_u256, 0x07e759417f66327d748ee1e8700956d66aaa9fee532c92a69d9b903f035136a8_u256));
    assert!(!verify(msg().span(), 0xb83155126486dc1d5f0da59b30d6e46799c04be718dd701dbe10cef3bf07a103_u256, 0x5d0f9d84348d38157558f6323189e72c36a04a5e3446663b9d65b7c9eaa2e27a_u256, 0x19122a9903a5a941df3bb8ac80b69b752db50ae7c0eb89ecb417aae041194b5d_u256, 0x07e759417f66327d748ee1e8700956d66aaa9fee532c92a69d9b903f035136a8_u256));
    assert!(!verify(msg().span(), 0xb83155126486dc1d5f0da59b30d6e46799c04be718dd701dbe10cef3bf07a103_u256, 0x22f0627bcb72c7ea8aa709cdce7618d3c95fb5a1cbb999c4629a4836155d1d73_u256, 0x19122a9903a5a941df3bb8ac80b69b752db50ae7c0eb89ecb417aae041194b5d_u256, 0x07e759417f66327d748ee1e8700956d66aaa9fee532c92a69d9b903f035136a9_u256));
}

#[test]
fn cost_of_sha512() {
    let _ = alexandria_math::sha512::sha512(msg());
}

#[test]
fn cost_of_1000_muls() {
    let _ = euthyna_starknet::ed25519::probe_muls(1000);
}

#[test]
fn muls_are_right() {
    assert_eq!(euthyna_starknet::ed25519::probe_muls(1000), 0x6443e85920c696c177a45be81e900e8009859f78c7b7c7e2624fb4fb1be23daf_u256);
    assert_eq!(euthyna_starknet::ed25519::probe_muls(1), 0x67875f0fd78b766566ea4e8e64abe37d20f09f80775152f56dde8ab3a5b7dda3_u256);
}
