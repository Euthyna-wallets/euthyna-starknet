use super::*;
use near_mpc_contract_interface::types::StarknetLog;
use near_mpc_sdk::foreign_chain::starknet::{StarknetRpcRequest, StarknetTxId};
use near_mpc_sdk::foreign_chain::ForeignTxSignPayloadV1;
use near_sdk::test_utils::VMContextBuilder;
use near_sdk::testing_env;

const HUB: &str = "0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd";
// starknet.js: hash.getSelectorFromName("SignRequested")
const SIGN_REQUESTED: &str = "0x385f889dc5b6607b24034841348de44cfe69e38401ac84106a0cef70cdb1c5b";
const PATH: &str = "0x70617468";
const HASH_HEX: &str = "7e621e2084d8ba6d19adda0aefc5c135bf7e5e69d386dd2d24dc2de9322588b7";
// viem: keccak256(toHex("solana transfer message bytes"))
const SOL_MESSAGE: &str = "736f6c616e61207472616e73666572206d657373616765206279746573";
const SOL_HASH: &str = "e51ad11fe690063380fd35e16866388dbe8b6331439273489dd1cb8f25653bb3";

fn signer() -> EuthynaSigner {
    testing_env!(VMContextBuilder::new().build());
    EuthynaSigner::new(
        "v1.signer-prod.testnet".parse().unwrap(),
        HUB.to_string(),
        StarknetFinality::AcceptedOnL2,
        3,
        0,
        1,
    )
}

fn felt(hex_str: &str) -> StarknetFelt {
    StarknetFelt(parse_felt(hex_str))
}

fn payload_with(
    from: &str,
    selector: &str,
    finality: StarknetFinality,
    data: Vec<StarknetFelt>,
) -> ForeignTxSignPayload {
    ForeignTxSignPayload::V1(ForeignTxSignPayloadV1 {
        request: ForeignChainRpcRequest::Starknet(StarknetRpcRequest {
            tx_id: StarknetTxId(felt("0xabc")),
            finality,
            extractors: vec![StarknetExtractor::Log { log_index: 0 }].try_into().unwrap(),
        }),
        values: vec![ExtractedValue::StarknetExtractedValue(StarknetExtractedValue::Log(
            StarknetLog {
                block_hash: felt("0x1"),
                block_number: 42,
                data,
                from_address: felt(from),
                keys: vec![felt(selector), felt(PATH)],
            },
        ))],
    })
}

/// [curve, hash.low, hash.high] (the path is the event key)
fn request_data(curve: &str, hash_hex: &str) -> Vec<StarknetFelt> {
    vec![
        felt(curve),
        felt(&hash_hex[32..]),
        felt(&hash_hex[..32]),
    ]
}

fn evm_payload() -> ForeignTxSignPayload {
    payload_with(HUB, SIGN_REQUESTED, StarknetFinality::AcceptedOnL2, request_data("0x0", HASH_HEX))
}

#[test]
fn selector_matches_cairo() {
    assert_eq!(starknet_selector("SignRequested"), parse_felt(SIGN_REQUESTED));
}

#[test]
fn parses_wallet_request_of_the_hub() {
    let request = signer().parse_request(&evm_payload());
    assert_eq!(hex::encode(request.payload_hash), HASH_HEX);
    assert_eq!(request.path_id, parse_felt(PATH));
    assert_eq!(request.curve, CURVE_SECP256K1);
    // The derivation path is the wallet path alone: no vault in it.
    assert_eq!(derivation_path(&request.path_id), format!("euthyna/{}", "0".repeat(56) + "70617468"));
    assert_eq!(
        EuthynaSigner::mpc_payload(&request, None),
        Payload::from_legacy_ecdsa(parse_felt(HASH_HEX))
    );
}

#[test]
fn ed25519_message_must_match_the_vault_hash() {
    let s = signer();
    let request = s.parse_request(&payload_with(
        HUB,
        SIGN_REQUESTED,
        StarknetFinality::AcceptedOnL2,
        request_data("0x1", SOL_HASH),
    ));
    assert_eq!(request.curve, CURVE_ED25519);
    let payload = EuthynaSigner::mpc_payload(&request, Some(SOL_MESSAGE));
    assert_eq!(payload.as_eddsa().unwrap(), hex::decode(SOL_MESSAGE).unwrap().as_slice());
    let other = std::panic::catch_unwind(|| EuthynaSigner::mpc_payload(&request, Some("00")));
    assert!(other.is_err());
    let missing = std::panic::catch_unwind(|| EuthynaSigner::mpc_payload(&request, None));
    assert!(missing.is_err());
}

#[test]
#[should_panic(expected = "no message for secp256k1")]
fn secp256k1_takes_no_message() {
    let request = signer().parse_request(&evm_payload());
    EuthynaSigner::mpc_payload(&request, Some(SOL_MESSAGE));
}

#[test]
#[should_panic(expected = "log not emitted by the vault hub")]
fn rejects_logs_from_other_contracts() {
    signer().parse_request(&payload_with(
        "0x999",
        SIGN_REQUESTED,
        StarknetFinality::AcceptedOnL2,
        request_data("0x0", HASH_HEX),
    ));
}

#[test]
#[should_panic(expected = "not a SignRequested event")]
fn rejects_other_events() {
    signer().parse_request(&payload_with(
        HUB,
        "0x1234",
        StarknetFinality::AcceptedOnL2,
        request_data("0x0", HASH_HEX),
    ));
}

#[test]
#[should_panic(expected = "unknown curve")]
fn rejects_unknown_curve() {
    signer().parse_request(&payload_with(
        HUB,
        SIGN_REQUESTED,
        StarknetFinality::AcceptedOnL2,
        request_data("0x2", HASH_HEX),
    ));
}

#[test]
#[should_panic(expected = "unexpected finality")]
fn rejects_other_finality() {
    signer().parse_request(&payload_with(
        HUB,
        SIGN_REQUESTED,
        StarknetFinality::AcceptedOnL1,
        request_data("0x0", HASH_HEX),
    ));
}

#[test]
#[should_panic(expected = "invalid u256 low")]
fn rejects_malformed_hash() {
    let mut data = request_data("0x0", HASH_HEX);
    data[1] = felt("0x01000000000000000000000000000000000000000000000000000000000000");
    signer().parse_request(&payload_with(HUB, SIGN_REQUESTED, StarknetFinality::AcceptedOnL2, data));
}

#[test]
fn sign_builds_mpc_promise() {
    let s = signer();
    let _ = s.sign(evm_payload(), None);
    let receipts = near_sdk::test_utils::get_created_receipts();
    assert!(!receipts.is_empty());
}

/// The account is locked for ever: what it stores must not grow with its use.
#[test]
fn signing_stores_nothing() {
    let s = signer();
    let before = env::storage_usage();
    for _ in 0..3 {
        let _ = s.sign(evm_payload(), None);
    }
    assert_eq!(env::storage_usage(), before);
}

/// Payload built by `client/payload.mjs` from a live Starknet Sepolia transaction (STRK transfer,
/// block 19150000): the JSON shape the signer receives must deserialize into the MPC types.
#[test]
fn deserializes_live_client_payload() {
    let payload: ForeignTxSignPayload =
        serde_json::from_str(include_str!("fixtures/sepolia_strk_transfer.json")).unwrap();
    let ForeignTxSignPayload::V1(v1) = &payload;
    assert!(matches!(v1.request, ForeignChainRpcRequest::Starknet(_)));
    assert!(payload.compute_msg_hash().is_ok());
    // Configured on that contract, the signer still refuses: it is not a `SignRequested` event.
    testing_env!(VMContextBuilder::new().build());
    let s = EuthynaSigner::new(
        "v1.signer-prod.testnet".parse().unwrap(),
        "0x04718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d".to_string(),
        StarknetFinality::AcceptedOnL2,
        3,
        0,
        1,
    );
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| s.parse_request(&payload)));
    assert!(result.is_err());
}

#[test]
#[should_panic(expected = "unexpected data")]
fn rejects_the_previous_event_layout() {
    // [path, curve, low, high] with the vault as key: the hub before wallet paths named no vault.
    let mut data = request_data("0x0", HASH_HEX);
    data.insert(0, felt("0x70617468"));
    signer().parse_request(&payload_with(HUB, SIGN_REQUESTED, StarknetFinality::AcceptedOnL2, data));
}

#[test]
fn final_requests_need_l1_finality() {
    let s = signer();
    let final_selector = format!("0x{}", hex::encode(starknet_selector("SignRequestedFinal")));
    let request = s.parse_request(&payload_with(
        HUB,
        &final_selector,
        StarknetFinality::AcceptedOnL1,
        request_data("0x0", HASH_HEX),
    ));
    assert_eq!(hex::encode(request.payload_hash), HASH_HEX);
    let early = std::panic::catch_unwind(|| {
        signer().parse_request(&payload_with(
            HUB,
            &final_selector,
            StarknetFinality::AcceptedOnL2,
            request_data("0x0", HASH_HEX),
        ))
    });
    assert!(early.is_err());
}
