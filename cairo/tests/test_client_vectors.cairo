// Cross-check of the JS encoders (client/gate.mjs) with Cairo. Values from
// `node client/scripts/vectors.mjs`.
use core::num::traits::Bounded;
use core::poseidon::poseidon_hash_span;
use euthyna_starknet::eth_tx::{Eip1559Tx, signing_hash};
use euthyna_starknet::gate_policy::{
    BudgetRule, Erc20Limit, EthStateCondition, GatePolicy, gate_policy_commitment,
};
use euthyna_starknet::role_gate::{
    BudgetNote, agent_request_hash, budget_note_commitment, budget_nullifier,
};
use starknet::EthAddress;

const USDC: u256 = 1_000_000;

fn addr(value: felt252) -> EthAddress {
    value.try_into().unwrap()
}

fn transfer_data() -> ByteArray {
    let mut data: ByteArray = Default::default();
    data.append_byte(0xa9);
    data.append_byte(0x05);
    data.append_byte(0x9c);
    data.append_byte(0xbb);
    let recipient: u256 = 0x2222222222222222222222222222222222222222;
    let amount: u256 = 5_000_000;
    data.append_word(recipient.high.into(), 16);
    data.append_word(recipient.low.into(), 16);
    data.append_word(amount.high.into(), 16);
    data.append_word(amount.low.into(), 16);
    data
}

#[test]
fn test_js_encoders_match_cairo() {
    let policy = GatePolicy {
        expires_at: 1_800_003_600,
        chain_ids: array![11155111, 84532].span(),
        max_value: 0,
        max_gas_cost: 10_000_000_000_000_000,
        allowed_targets: array![].span(),
        erc20_limits: array![
            Erc20Limit {
                token: addr(0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238),
                max_amount: 10 * USDC,
                counts_in_budget: true,
                decimals: 6,
            },
        ]
            .span(),
        erc20_recipients: array![addr(0x2222222222222222222222222222222222222222)].span(),
        budget: BudgetRule { period: 86400, limit: 15 * USDC },
        conditions: array![
            EthStateCondition {
                chain_id: 1,
                account: addr(0x4444444444444444444444444444444444444444),
                slot: 0x1234,
                min_value: 50_000 * USDC,
                max_value: Bounded::MAX,
                max_age: 3600,
            },
        ]
            .span(),
        salt: 'secret-salt-123',
    };
    assert_eq!(
        gate_policy_commitment(@policy),
        0x33bad2b3b92eb68b627ab20366b44e75fdd69fd1cbf84d8af7f336fdb92084b,
    );

    let tx = Eip1559Tx {
        chain_id: 11155111,
        nonce: 7,
        max_priority_fee_per_gas: 1_500_000_000,
        max_fee_per_gas: 30_000_000_000,
        gas_limit: 60000,
        to: addr(0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238),
        value: 0,
        data: transfer_data(),
    };
    let mut serialized = array![];
    tx.serialize(ref serialized);
    assert_eq!(serialized.len(), 13);
    assert_eq!(
        poseidon_hash_span(serialized.span()),
        0x20a81025e40f645e8a1a654396bc14d21f96dbe750336e19b0d49466a49ade6,
    );
    let gate = 0x1234.try_into().unwrap();
    let payload_hash = signing_hash(@tx);
    assert_eq!(
        agent_request_hash('TEST', gate, 'agent-treasury-1', payload_hash),
        0x6509ce384867dba9d290b7b12a1f7699df32c407024bebd4f180e5c9f51996d,
    );
    let note = BudgetNote { window_start: 1_800_000_000, spent: 6 * USDC, salt: 's1' };
    assert_eq!(
        budget_note_commitment(gate, 'agent-treasury-1', 0, @note),
        0x6f35856cf5cbad694c8a700405ec52e42dfc01f83abf779acc8f29f75de6f51,
    );
    assert_eq!(
        budget_nullifier(gate, 'agent-treasury-1', 's1'),
        0x37474a84960648adb6d0ab95aac1f00f900ebd514bce968bf362c3e8281aef1,
    );
}
