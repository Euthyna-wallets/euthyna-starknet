use super::*;
use near_mpc_contract_interface::types::StarknetLog;
use near_mpc_sdk::foreign_chain::starknet::{StarknetRpcRequest, StarknetTxId};
use near_mpc_sdk::foreign_chain::ForeignTxSignPayloadV1;
use near_sdk::test_utils::VMContextBuilder;
use near_sdk::testing_env;

const GATE: &str = "0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd";
// starknet.js: hash.getSelectorFromName("Authorized")
const AUTHORIZED: &str = "0x199b0a7255d0ce2cca7ccc78f659961d9106c20db9faf9ded7e5de80a8689b3";
const HASH_HEX: &str = "7e621e2084d8ba6d19adda0aefc5c135bf7e5e69d386dd2d24dc2de9322588b7";

fn relay() -> StarknetGateRelay {
    testing_env!(VMContextBuilder::new().build());
    StarknetGateRelay::new(
        "owner.testnet".parse().unwrap(),
        "v1.signer-prod.testnet".parse().unwrap(),
        GATE.to_string(),
        StarknetFinality::AcceptedOnL2,
        3,
        0,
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
                keys: vec![felt(selector), felt("0x6167656e74")],
            },
        ))],
    })
}

fn authorized_data() -> Vec<StarknetFelt> {
    // Cairo u256 = (low, high)
    vec![
        felt("0x70617468"),
        felt("0xbf7e5e69d386dd2d24dc2de9322588b7"),
        felt("0x7e621e2084d8ba6d19adda0aefc5c135"),
    ]
}

#[test]
fn selector_matches_cairo() {
    assert_eq!(starknet_selector("Authorized"), parse_felt(AUTHORIZED));
}

#[test]
fn parses_authorized_event_of_the_gate() {
    let relay = relay();
    let auth = relay.parse_authorization(&payload_with(
        GATE,
        AUTHORIZED,
        StarknetFinality::AcceptedOnL2,
        authorized_data(),
    ));
    assert_eq!(hex::encode(auth.payload_hash), HASH_HEX);
    assert_eq!(auth.agent_id, parse_felt("0x6167656e74"));
    assert_eq!(auth.path_id, parse_felt("0x70617468"));
    assert_eq!(
        derivation_path(&auth.agent_id, &auth.path_id),
        format!(
            "euthyna-sn-gate/{}/{}",
            "0".repeat(54) + "6167656e74",
            "0".repeat(56) + "70617468"
        )
    );
}

#[test]
#[should_panic(expected = "log not emitted by the gate")]
fn rejects_logs_from_other_contracts() {
    relay().parse_authorization(&payload_with(
        "0x999",
        AUTHORIZED,
        StarknetFinality::AcceptedOnL2,
        authorized_data(),
    ));
}

#[test]
#[should_panic(expected = "not an Authorized event")]
fn rejects_other_events() {
    relay().parse_authorization(&payload_with(
        GATE,
        "0x1234",
        StarknetFinality::AcceptedOnL2,
        authorized_data(),
    ));
}

#[test]
#[should_panic(expected = "unexpected finality")]
fn rejects_other_finality() {
    relay().parse_authorization(&payload_with(
        GATE,
        AUTHORIZED,
        StarknetFinality::AcceptedOnL1,
        authorized_data(),
    ));
}

#[test]
#[should_panic(expected = "invalid u256 low")]
fn rejects_malformed_hash() {
    let mut data = authorized_data();
    data[1] = felt("0x01000000000000000000000000000000000000000000000000000000000000");
    relay().parse_authorization(&payload_with(
        GATE,
        AUTHORIZED,
        StarknetFinality::AcceptedOnL2,
        data,
    ));
}

#[test]
fn relay_builds_mpc_promise() {
    let mut relay = relay();
    let _ = relay.relay(payload_with(
        GATE,
        AUTHORIZED,
        StarknetFinality::AcceptedOnL2,
        authorized_data(),
    ));
    let receipts = near_sdk::test_utils::get_created_receipts();
    assert!(!receipts.is_empty());
}

/// Payload built by `client/payload.mjs` from a live Starknet Sepolia transaction (STRK transfer,
/// block 19150000): the JSON shape the relay receives must deserialize into the MPC types.
#[test]
fn deserializes_live_client_payload() {
    let payload: ForeignTxSignPayload =
        serde_json::from_str(include_str!("fixtures/sepolia_strk_transfer.json")).unwrap();
    let ForeignTxSignPayload::V1(v1) = &payload;
    assert!(matches!(v1.request, ForeignChainRpcRequest::Starknet(_)));
    assert!(payload.compute_msg_hash().is_ok());
    // Configured on that contract, the relay still refuses: it is not an `Authorized` event.
    testing_env!(VMContextBuilder::new().build());
    let relay = StarknetGateRelay::new(
        "owner.testnet".parse().unwrap(),
        "v1.signer-prod.testnet".parse().unwrap(),
        "0x04718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d".to_string(),
        StarknetFinality::AcceptedOnL2,
        3,
        0,
    );
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| relay.parse_authorization(&payload)));
    assert!(result.is_err());
}
