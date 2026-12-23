use core::num::traits::Zero;
use euthyna_starknet::eth_tx::{Eip1559Tx, signing_hash};
use euthyna_starknet::fact_registry::{
    IMockEvmFactRegistryDispatcher, IMockEvmFactRegistryDispatcherTrait,
};
use euthyna_starknet::gate_policy::{
    BudgetRule, ChainRule, Erc20Limit, EthStateCondition, GatePolicy, PriceRule,
    gate_policy_commitment,
};
use euthyna_starknet::role_gate::{
    BudgetNote, BudgetWitness, IRoleGateDispatcher, IRoleGateDispatcherTrait,
    IRoleGateSafeDispatcher, IRoleGateSafeDispatcherTrait, IVirtualAccountDispatcher,
    IVirtualAccountDispatcherTrait, IVirtualAccountSafeDispatcher,
    IVirtualAccountSafeDispatcherTrait, RoleGate, agent_request_hash, budget_note_commitment,
    budget_nullifier,
};
use euthyna_starknet::testing::{IAuthorizedEmitterDispatcher, IAuthorizedEmitterDispatcherTrait};
use euthyna_starknet::virtual_os::{ProofFacts, VIRTUAL_SNOS, VIRTUAL_SNOS0, message_hash};
use snforge_std::signature::stark_curve::{
    StarkCurveKeyPair, StarkCurveKeyPairImpl, StarkCurveSignerImpl,
};
use snforge_std::signature::{KeyPairTrait, SignerTrait};
use snforge_std::{
    CheatSpan, ContractClassTrait, DeclareResultTrait, EventSpyAssertionsTrait, EventSpyTrait,
    MessageToL1SpyTrait, cheat_caller_address, cheat_proof_facts, cheat_resource_bounds, declare,
    spy_events, spy_messages_to_l1, start_cheat_block_number_global,
    start_cheat_block_timestamp_global,
};
use starknet::account::Call;
use starknet::{ContractAddress, EthAddress, ResourcesBounds};

const ADMIN: felt252 = 'ADMIN';
const AGENT_ID: felt252 = 'agent-treasury-1';
const PATH_ID: felt252 = 'euthyna/agent-treasury-1';
const PROOF_VALIDITY_BLOCKS: u64 = 450;
const NOW: u64 = 1_800_000_000;
const BLOCK: u64 = 1000;
const DAY: u64 = 86400;
const USDC: u256 = 1_000_000;
const INITIAL_SALT: felt252 = 'budget-salt-0';
/// A transaction's network fee in these tests (ETH worth next to nothing, rounded up).
const FEE: u256 = 1;
// Ethereum state condition: e.g. "the company's reserve on Ethereum still holds >= 50k USDC".
const ETH_CHAIN: u256 = 1;
const RESERVE_SLOT: u256 = 0x1234;
const ETH_BLOCK: u256 = 21_000_000;

fn addr(value: felt252) -> EthAddress {
    value.try_into().unwrap()
}

fn usdc() -> EthAddress {
    addr(0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238)
}

fn supplier() -> EthAddress {
    addr(0x2222222222222222222222222222222222222222)
}

fn reserve() -> EthAddress {
    addr(0x4444444444444444444444444444444444444444)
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

fn usdc_transfer_on(chain_id: u64, nonce: u64, recipient: EthAddress, amount: u256) -> Eip1559Tx {
    let recipient_felt: felt252 = recipient.into();
    Eip1559Tx {
        chain_id,
        nonce,
        max_priority_fee_per_gas: 1_500_000_000,
        max_fee_per_gas: 30_000_000_000,
        gas_limit: 60000,
        to: usdc(),
        value: 0,
        data: transfer_data(recipient_felt.into(), amount),
    }
}

fn usdc_transfer(recipient: EthAddress, amount: u256) -> Eip1559Tx {
    usdc_transfer_on(11155111, 7, recipient, amount)
}

/// Hidden policy: USDC to one supplier, max 10 USDC per tx, no budget, no condition.
fn policy() -> GatePolicy {
    GatePolicy {
        expires_at: NOW + 30 * DAY,
        chains: array![ChainRule { id: 11155111, native: 0 }].span(),
        max_value: 0,
        max_gas_cost: 10_000_000_000_000_000,
        allowed_targets: array![].span(),
        erc20_limits: array![
            Erc20Limit {
                token: usdc(), max_amount: 10 * USDC, counts_in_budget: true, decimals: 6
            },
        ]
            .span(),
        erc20_recipients: array![supplier()].span(),
        budget: BudgetRule { period: 0, limit: 0 },
        prices: array![PriceRule { pair: 0, reference: 1 }].span(),
        conditions: array![].span(),
        permissions_root: 0,
        permissions_depth: 0,
        self_address: 0.try_into().unwrap(),
        final_above: 0,
        salt: 'secret-salt-123',
    }
}

/// Same, on two chains (Sepolia, Base Sepolia), with a shared 15 USDC/day budget.
fn budget_policy() -> GatePolicy {
    let mut p = policy();
    p
        .chains =
            array![ChainRule { id: 11155111, native: 0 }, ChainRule { id: 84532, native: 0 }]
        .span();
    p.budget = BudgetRule { period: DAY, limit: 15 * USDC };
    p
}

fn condition_policy() -> GatePolicy {
    let mut p = policy();
    p
        .conditions =
            array![
                EthStateCondition {
                    chain_id: ETH_CHAIN,
                    account: reserve(),
                    slot: RESERVE_SLOT,
                    min_value: 50_000 * USDC,
                    max_value: core::num::traits::Bounded::MAX,
                    max_age: 3600,
                },
            ]
        .span();
    p
}

#[derive(Drop, Copy)]
struct Setup {
    gate: ContractAddress,
    registry: ContractAddress,
    key: StarkCurveKeyPair,
}

fn initial_note() -> BudgetNote {
    BudgetNote { window_start: 0, spent: 0, salt: INITIAL_SALT }
}

fn setup_with(policy: GatePolicy) -> Setup {
    start_cheat_block_timestamp_global(NOW);
    start_cheat_block_number_global(BLOCK);
    let (registry, _) = declare("MockEvmFactRegistry")
        .unwrap()
        .contract_class()
        .deploy(@array![])
        .unwrap();
    let class = declare("RoleGate").unwrap().contract_class();
    let (gate, _) = class
        .deploy(@array![ADMIN, PROOF_VALIDITY_BLOCKS.into(), registry.into(), 0])
        .unwrap();
    let key: StarkCurveKeyPair = KeyPairTrait::from_secret_key('AGENT_SECRET');
    cheat_caller_address(gate, ADMIN.try_into().unwrap(), CheatSpan::TargetCalls(1));
    IRoleGateDispatcher { contract_address: gate }
        .register_agent(
            AGENT_ID,
            key.public_key,
            gate_policy_commitment(@policy),
            PATH_ID,
            budget_note_commitment(gate, AGENT_ID, 0, @initial_note()),
        );
    Setup { gate, registry, key }
}

fn setup() -> Setup {
    setup_with(policy())
}

fn witness(note: BudgetNote, new_salt: felt252) -> BudgetWitness {
    BudgetWitness { note, new_salt }
}

fn request_calls_full(
    s: Setup,
    key: StarkCurveKeyPair,
    tx: @Eip1559Tx,
    policy: @GatePolicy,
    witness: BudgetWitness,
    blocks: Span<u256>,
) -> Array<Call> {
    let request_hash = agent_request_hash(
        starknet::get_tx_info().chain_id, s.gate, AGENT_ID, signing_hash(tx),
    );
    let (r, sig_s) = key.sign(request_hash).unwrap();
    let mut calldata = array![];
    AGENT_ID.serialize(ref calldata);
    tx.serialize(ref calldata);
    policy.serialize(ref calldata);
    witness.serialize(ref calldata);
    blocks.serialize(ref calldata);
    r.serialize(ref calldata);
    sig_s.serialize(ref calldata);
    array![Call { to: s.gate, selector: selector!("authorize"), calldata: calldata.span() }]
}

fn request_calls(
    s: Setup, key: StarkCurveKeyPair, tx: @Eip1559Tx, policy: @GatePolicy,
) -> Array<Call> {
    request_calls_full(s, key, tx, policy, witness(initial_note(), 'unused'), array![].span())
}

/// Virtual transactions are zero-fee (the SDK proves them with null resource prices).
fn cheat_zero_fees(gate: ContractAddress) {
    let bounds = ResourcesBounds { resource: 0, max_amount: 0, max_price_per_unit: 0 };
    cheat_resource_bounds(gate, array![bounds].span(), CheatSpan::TargetCalls(1));
}

/// Runs the virtual execution; returns (message hash, budget nullifier, new budget note).
fn run_virtual(gate: ContractAddress, calls: Array<Call>) -> (felt252, felt252, felt252) {
    let mut spy = spy_messages_to_l1();
    cheat_zero_fees(gate);
    cheat_caller_address(gate, Zero::zero(), CheatSpan::TargetCalls(1));
    IVirtualAccountDispatcher { contract_address: gate }.__execute__(calls);
    let messages = spy.get_messages().messages;
    assert_eq!(messages.len(), 1);
    let (from, message) = messages.at(0);
    assert_eq!(*from, gate);
    assert_eq!(*message.to_address, Zero::zero());
    let payload = message.payload.span();
    let len = payload.len();
    (message_hash(gate, payload), *payload[len - 2], *payload[len - 1])
}

fn proof_facts_for(message_hash: felt252, base_block_number: u64) -> Span<felt252> {
    let facts = ProofFacts {
        proof_version: 0,
        program_variant: VIRTUAL_SNOS,
        virtual_program_hash: 0,
        starknet_os_output_version: VIRTUAL_SNOS0,
        base_block_number,
        base_block_hash: 0,
        starknet_os_config_hash: 0,
        message_to_l1_hashes: array![message_hash].span(),
    };
    let mut out = array![];
    facts.serialize(ref out);
    out.span()
}

/// Proves and publishes one request. Returns the next budget note commitment.
fn prove_and_publish(s: Setup, calls: Array<Call>, tx: @Eip1559Tx) -> felt252 {
    let (msg, nullifier, new_note) = run_virtual(s.gate, calls);
    cheat_proof_facts(s.gate, proof_facts_for(msg, BLOCK - 5), CheatSpan::TargetCalls(1));
    IRoleGateDispatcher { contract_address: s.gate }
        .publish(AGENT_ID, *tx.chain_id, signing_hash(tx), nullifier, new_note);
    new_note
}

#[feature("safe_dispatcher")]
fn virtual_error(gate: ContractAddress, calls: Array<Call>) -> felt252 {
    cheat_zero_fees(gate);
    cheat_caller_address(gate, Zero::zero(), CheatSpan::TargetCalls(1));
    let dispatcher = IVirtualAccountSafeDispatcher { contract_address: gate };
    let result = dispatcher.__execute__(calls);
    match result {
        Ok(_) => panic!("expected the virtual execution to fail"),
        Err(data) => *data.at(0),
    }
}

// ---------------------------------------------------------------- per-transaction rules

#[test]
fn test_authorized_flow_publishes_only_the_hash() {
    let s = setup();
    let tx = usdc_transfer(supplier(), 5 * USDC);
    let (msg, nullifier, new_note) = run_virtual(s.gate, request_calls(s, s.key, @tx, @policy()));
    assert_eq!(nullifier, 0); // no budget in this policy
    assert_eq!(new_note, 0);

    let mut events = spy_events();
    cheat_proof_facts(s.gate, proof_facts_for(msg, BLOCK - 5), CheatSpan::TargetCalls(1));
    let payload_hash = signing_hash(@tx);
    IRoleGateDispatcher { contract_address: s.gate }
        .publish(AGENT_ID, tx.chain_id, payload_hash, 0, 0);

    assert_eq!(payload_hash, 0x7e621e2084d8ba6d19adda0aefc5c135bf7e5e69d386dd2d24dc2de9322588b7);
    events
        .assert_emitted(
            @array![
                (
                    s.gate,
                    RoleGate::Event::Authorized(
                        RoleGate::Authorized { agent_id: AGENT_ID, path_id: PATH_ID, payload_hash },
                    ),
                ),
            ],
        );
    assert!(IRoleGateDispatcher { contract_address: s.gate }.is_published(payload_hash));
}

#[test]
fn test_recipient_not_in_hidden_policy_is_refused() {
    let s = setup();
    let tx = usdc_transfer(addr(0x6666666666666666666666666666666666666666), 5 * USDC);
    assert_eq!(
        virtual_error(s.gate, request_calls(s, s.key, @tx, @policy())), 'RECIPIENT_NOT_ALLOWED'
    );
}

#[test]
fn test_amount_over_hidden_limit_is_refused() {
    let s = setup();
    let tx = usdc_transfer(supplier(), 10 * USDC + 1);
    assert_eq!(virtual_error(s.gate, request_calls(s, s.key, @tx, @policy())), 'AMOUNT_OVER_LIMIT');
}

#[test]
fn test_wrong_chain_is_refused() {
    let s = setup();
    let tx = usdc_transfer_on(1, 7, supplier(), 1);
    assert_eq!(virtual_error(s.gate, request_calls(s, s.key, @tx, @policy())), 'CHAIN_NOT_ALLOWED');
}

#[test]
fn test_unknown_target_is_refused() {
    let s = setup();
    let mut tx = usdc_transfer(supplier(), 1);
    tx.to = addr(0x7777777777777777777777777777777777777777);
    assert_eq!(
        virtual_error(s.gate, request_calls(s, s.key, @tx, @policy())), 'TARGET_NOT_ALLOWED'
    );
}

#[test]
fn test_forged_policy_is_refused() {
    let s = setup();
    let mut forged = policy();
    forged
        .erc20_limits =
            array![
                Erc20Limit {
                    token: usdc(),
                    max_amount: 1_000_000 * USDC,
                    counts_in_budget: true,
                    decimals: 6,
                },
            ]
        .span();
    let tx = usdc_transfer(supplier(), 500 * USDC);
    assert_eq!(virtual_error(s.gate, request_calls(s, s.key, @tx, @forged)), 'COMMITMENT_MISMATCH');
}

#[test]
fn test_wrong_agent_key_is_refused() {
    let s = setup();
    let other: StarkCurveKeyPair = KeyPairTrait::from_secret_key('ATTACKER');
    let tx = usdc_transfer(supplier(), 1);
    assert_eq!(virtual_error(s.gate, request_calls(s, other, @tx, @policy())), 'INVALID_SIGNATURE');
}

#[test]
fn test_expired_role_is_refused() {
    let s = setup();
    start_cheat_block_timestamp_global(NOW + 30 * DAY + 1);
    let tx = usdc_transfer(supplier(), 1);
    assert_eq!(virtual_error(s.gate, request_calls(s, s.key, @tx, @policy())), 'ROLE_EXPIRED');
}

#[test]
#[feature("safe_dispatcher")]
fn test_virtual_entry_refuses_real_caller() {
    let s = setup();
    let tx = usdc_transfer(supplier(), 1);
    let result = IVirtualAccountSafeDispatcher { contract_address: s.gate }
        .__execute__(request_calls(s, s.key, @tx, @policy()));
    assert_eq!(*result.unwrap_err().at(0), 'NON_ZERO_CALLER');
}

/// A real (fee-paying) transaction can never use the gate as its account.
#[test]
#[feature("safe_dispatcher")]
fn test_virtual_entry_refuses_fee_paying_transaction() {
    let s = setup();
    let tx = usdc_transfer(supplier(), 1);
    cheat_caller_address(s.gate, Zero::zero(), CheatSpan::TargetCalls(1));
    let dispatcher = IVirtualAccountSafeDispatcher { contract_address: s.gate };
    let result = dispatcher.__execute__(request_calls(s, s.key, @tx, @policy()));
    assert_eq!(*result.unwrap_err().at(0), 'NON_ZERO_RESOURCE_PRICE');
}

// ---------------------------------------------------------------- proof and publication

#[test]
#[feature("safe_dispatcher")]
fn test_publish_without_proof_is_refused() {
    let s = setup();
    let result = IRoleGateSafeDispatcher { contract_address: s.gate }
        .publish(AGENT_ID, 11155111, 0x1234, 0, 0);
    assert_eq!(*result.unwrap_err().at(0), 'EMPTY_PROOF_FACTS');
}

#[test]
#[feature("safe_dispatcher")]
fn test_publish_other_hash_than_proven_is_refused() {
    let s = setup();
    let tx = usdc_transfer(supplier(), 5 * USDC);
    let (msg, _, _) = run_virtual(s.gate, request_calls(s, s.key, @tx, @policy()));
    cheat_proof_facts(s.gate, proof_facts_for(msg, BLOCK - 5), CheatSpan::TargetCalls(1));
    let other = usdc_transfer(supplier(), 9 * USDC);
    let result = IRoleGateSafeDispatcher { contract_address: s.gate }
        .publish(AGENT_ID, other.chain_id, signing_hash(@other), 0, 0);
    assert_eq!(*result.unwrap_err().at(0), 'INVALID_PROOF_MSG');
}

#[test]
#[feature("safe_dispatcher")]
fn test_expired_proof_is_refused() {
    let s = setup();
    let tx = usdc_transfer(supplier(), 5 * USDC);
    let (msg, _, _) = run_virtual(s.gate, request_calls(s, s.key, @tx, @policy()));
    cheat_proof_facts(
        s.gate, proof_facts_for(msg, BLOCK - PROOF_VALIDITY_BLOCKS - 1), CheatSpan::TargetCalls(1),
    );
    let result = IRoleGateSafeDispatcher { contract_address: s.gate }
        .publish(AGENT_ID, tx.chain_id, signing_hash(@tx), 0, 0);
    assert_eq!(*result.unwrap_err().at(0), 'PROOF_EXPIRED');
}

#[test]
#[feature("safe_dispatcher")]
fn test_policy_rotation_invalidates_pending_proofs() {
    let s = setup();
    let tx = usdc_transfer(supplier(), 5 * USDC);
    let (msg, _, _) = run_virtual(s.gate, request_calls(s, s.key, @tx, @policy()));
    cheat_caller_address(s.gate, ADMIN.try_into().unwrap(), CheatSpan::TargetCalls(1));
    IRoleGateDispatcher { contract_address: s.gate }.set_agent_policy(AGENT_ID, 'new-commitment');
    cheat_proof_facts(s.gate, proof_facts_for(msg, BLOCK - 5), CheatSpan::TargetCalls(1));
    let result = IRoleGateSafeDispatcher { contract_address: s.gate }
        .publish(AGENT_ID, tx.chain_id, signing_hash(@tx), 0, 0);
    assert_eq!(*result.unwrap_err().at(0), 'INVALID_PROOF_MSG');
}

#[test]
#[feature("safe_dispatcher")]
fn test_revoked_agent_cannot_publish() {
    let s = setup();
    let tx = usdc_transfer(supplier(), 5 * USDC);
    let (msg, _, _) = run_virtual(s.gate, request_calls(s, s.key, @tx, @policy()));
    cheat_caller_address(s.gate, ADMIN.try_into().unwrap(), CheatSpan::TargetCalls(1));
    IRoleGateDispatcher { contract_address: s.gate }.revoke_agent(AGENT_ID);
    cheat_proof_facts(s.gate, proof_facts_for(msg, BLOCK - 5), CheatSpan::TargetCalls(1));
    let result = IRoleGateSafeDispatcher { contract_address: s.gate }
        .publish(AGENT_ID, tx.chain_id, signing_hash(@tx), 0, 0);
    assert_eq!(*result.unwrap_err().at(0), 'UNKNOWN_AGENT');
}

#[test]
#[feature("safe_dispatcher")]
fn test_replay_is_refused() {
    let s = setup();
    let tx = usdc_transfer(supplier(), 5 * USDC);
    let (msg, _, _) = run_virtual(s.gate, request_calls(s, s.key, @tx, @policy()));
    cheat_proof_facts(s.gate, proof_facts_for(msg, BLOCK - 5), CheatSpan::TargetCalls(2));
    IRoleGateDispatcher { contract_address: s.gate }
        .publish(AGENT_ID, tx.chain_id, signing_hash(@tx), 0, 0);
    let result = IRoleGateSafeDispatcher { contract_address: s.gate }
        .publish(AGENT_ID, tx.chain_id, signing_hash(@tx), 0, 0);
    assert_eq!(*result.unwrap_err().at(0), 'ALREADY_PUBLISHED');
}

#[test]
#[feature("safe_dispatcher")]
fn test_only_admin_manages_agents() {
    let s = setup();
    let gate = IRoleGateSafeDispatcher { contract_address: s.gate };
    assert_eq!(*gate.register_agent('evil', 1, 2, 3, 4).unwrap_err().at(0), 'ONLY_ADMIN');
    assert_eq!(*gate.reset_budget(AGENT_ID, 5).unwrap_err().at(0), 'ONLY_ADMIN');
    assert_eq!(*gate.set_agent_policy(AGENT_ID, 5).unwrap_err().at(0), 'ONLY_ADMIN');
    assert_eq!(*gate.revoke_agent(AGENT_ID).unwrap_err().at(0), 'ONLY_ADMIN');
}

// ---------------------------------------------------------------- hidden rolling budget

/// 15 USDC/day shared by Sepolia and Base Sepolia: 6 + 6 pass, 6 more is refused, the next day
/// passes again. On chain: only random-looking commitments and nullifiers.
#[test]
fn test_budget_is_shared_across_chains_and_rolls() {
    let s = setup_with(budget_policy());
    let p = budget_policy();

    // Day 1, Sepolia: 6 USDC.
    let tx1 = usdc_transfer_on(11155111, 1, supplier(), 6 * USDC);
    let calls = request_calls_full(
        s, s.key, @tx1, @p, witness(initial_note(), 's1'), array![].span(),
    );
    let note1 = prove_and_publish(s, calls, @tx1);
    let after1 = BudgetNote { window_start: NOW, spent: 6 * USDC + FEE, salt: 's1' };
    assert_eq!(note1, budget_note_commitment(s.gate, AGENT_ID, 0, @after1));
    let gate = IRoleGateDispatcher { contract_address: s.gate };
    assert!(gate.is_budget_note(note1));
    assert!(gate.is_budget_nullifier(budget_nullifier(s.gate, AGENT_ID, INITIAL_SALT)));

    // Day 1, Base Sepolia: 6 USDC (12 total).
    let tx2 = usdc_transfer_on(84532, 1, supplier(), 6 * USDC);
    let calls = request_calls_full(s, s.key, @tx2, @p, witness(after1, 's2'), array![].span());
    prove_and_publish(s, calls, @tx2);
    let after2 = BudgetNote { window_start: NOW, spent: 12 * USDC + 2 * FEE, salt: 's2' };

    // Day 1, Sepolia: 6 more would make 18 > 15.
    let tx3 = usdc_transfer_on(11155111, 2, supplier(), 6 * USDC);
    let calls = request_calls_full(s, s.key, @tx3, @p, witness(after2, 's3'), array![].span());
    assert_eq!(virtual_error(s.gate, calls), 'BUDGET_EXCEEDED');

    // Next day: the window rolls over.
    start_cheat_block_timestamp_global(NOW + DAY);
    let calls = request_calls_full(s, s.key, @tx3, @p, witness(after2, 's3'), array![].span());
    let note3 = prove_and_publish(s, calls, @tx3);
    let after3 = BudgetNote { window_start: NOW + DAY, spent: 6 * USDC + FEE, salt: 's3' };
    assert_eq!(note3, budget_note_commitment(s.gate, AGENT_ID, 0, @after3));
}

#[test]
fn test_budget_lie_about_spent_amount_is_refused() {
    let s = setup_with(budget_policy());
    let p = budget_policy();
    let tx1 = usdc_transfer_on(11155111, 1, supplier(), 9 * USDC);
    let calls = request_calls_full(
        s, s.key, @tx1, @p, witness(initial_note(), 's1'), array![].span(),
    );
    prove_and_publish(s, calls, @tx1);
    // The agent pretends it spent nothing today: no such note exists.
    let lie = BudgetNote { window_start: NOW, spent: 0, salt: 's1' };
    let tx2 = usdc_transfer_on(11155111, 2, supplier(), 9 * USDC);
    let calls = request_calls_full(s, s.key, @tx2, @p, witness(lie, 's2'), array![].span());
    assert_eq!(virtual_error(s.gate, calls), 'UNKNOWN_BUDGET_NOTE');
}

#[test]
fn test_budget_note_cannot_be_reused() {
    let s = setup_with(budget_policy());
    let p = budget_policy();
    let tx1 = usdc_transfer_on(11155111, 1, supplier(), 9 * USDC);
    let calls = request_calls_full(
        s, s.key, @tx1, @p, witness(initial_note(), 's1'), array![].span(),
    );
    prove_and_publish(s, calls, @tx1);
    // Spending the initial note again (as if nothing happened) is refused.
    let tx2 = usdc_transfer_on(11155111, 2, supplier(), 9 * USDC);
    let calls = request_calls_full(
        s, s.key, @tx2, @p, witness(initial_note(), 'x'), array![].span(),
    );
    assert_eq!(virtual_error(s.gate, calls), 'BUDGET_NOTE_SPENT');
}

/// Two requests proven in parallel from the same note: only the first can be published.
#[test]
#[feature("safe_dispatcher")]
fn test_parallel_requests_cannot_double_spend_the_budget() {
    let s = setup_with(budget_policy());
    let p = budget_policy();
    let tx1 = usdc_transfer_on(11155111, 1, supplier(), 9 * USDC);
    let tx2 = usdc_transfer_on(84532, 1, supplier(), 9 * USDC);
    let (msg1, nf1, n1) = run_virtual(
        s.gate,
        request_calls_full(s, s.key, @tx1, @p, witness(initial_note(), 'a'), array![].span()),
    );
    let (msg2, nf2, n2) = run_virtual(
        s.gate,
        request_calls_full(s, s.key, @tx2, @p, witness(initial_note(), 'b'), array![].span()),
    );
    let gate = IRoleGateSafeDispatcher { contract_address: s.gate };
    cheat_proof_facts(s.gate, proof_facts_for(msg1, BLOCK - 5), CheatSpan::TargetCalls(1));
    gate.publish(AGENT_ID, tx1.chain_id, signing_hash(@tx1), nf1, n1).unwrap();
    cheat_proof_facts(s.gate, proof_facts_for(msg2, BLOCK - 5), CheatSpan::TargetCalls(1));
    let result = gate.publish(AGENT_ID, tx2.chain_id, signing_hash(@tx2), nf2, n2);
    assert_eq!(*result.unwrap_err().at(0), 'BUDGET_NOTE_SPENT');
}

#[test]
fn test_reset_budget_invalidates_old_notes() {
    let s = setup_with(budget_policy());
    let p = budget_policy();
    let fresh = BudgetNote { window_start: 0, spent: 0, salt: 'fresh' };
    cheat_caller_address(s.gate, ADMIN.try_into().unwrap(), CheatSpan::TargetCalls(1));
    IRoleGateDispatcher { contract_address: s.gate }
        .reset_budget(AGENT_ID, budget_note_commitment(s.gate, AGENT_ID, 1, @fresh));
    let tx = usdc_transfer_on(11155111, 1, supplier(), 1 * USDC);
    // The epoch-0 note no longer opens.
    let calls = request_calls_full(
        s, s.key, @tx, @p, witness(initial_note(), 'x'), array![].span(),
    );
    assert_eq!(virtual_error(s.gate, calls), 'UNKNOWN_BUDGET_NOTE');
    // The new one does.
    let calls = request_calls_full(s, s.key, @tx, @p, witness(fresh, 'y'), array![].span());
    prove_and_publish(s, calls, @tx);
}

#[test]
fn test_budget_rounds_up_tokens_with_more_decimals() {
    assert_eq!(
        euthyna_starknet::gate_policy::to_budget_units(1_000_000_000_000_000_001, 18), 1_000_001
    );
    assert_eq!(euthyna_starknet::gate_policy::to_budget_units(5, 2), 50_000);
}

// ---------------------------------------------------------------- Ethereum state conditions

fn prove_reserve(s: Setup, value: u256, timestamp: u256) {
    let registry = IMockEvmFactRegistryDispatcher { contract_address: s.registry };
    registry.set_slot(ETH_CHAIN, ETH_BLOCK, reserve(), RESERVE_SLOT, value);
    registry.set_timestamp(ETH_CHAIN, ETH_BLOCK, timestamp);
}

fn condition_calls(s: Setup, tx: @Eip1559Tx) -> Array<Call> {
    request_calls_full(
        s, s.key, tx, @condition_policy(), witness(initial_note(), 'x'), array![ETH_BLOCK].span(),
    )
}

#[test]
fn test_condition_on_proven_ethereum_state_passes() {
    let s = setup_with(condition_policy());
    prove_reserve(s, 60_000 * USDC, (NOW - 600).into());
    let tx = usdc_transfer(supplier(), 5 * USDC);
    prove_and_publish(s, condition_calls(s, @tx), @tx);
}

#[test]
fn test_condition_fails_when_reserve_too_low() {
    let s = setup_with(condition_policy());
    prove_reserve(s, 49_999 * USDC, (NOW - 600).into());
    let tx = usdc_transfer(supplier(), 5 * USDC);
    assert_eq!(virtual_error(s.gate, condition_calls(s, @tx)), 'ETH_STATE_CONDITION');
}

#[test]
fn test_condition_fails_on_stale_ethereum_state() {
    let s = setup_with(condition_policy());
    prove_reserve(s, 60_000 * USDC, (NOW - 3601).into());
    let tx = usdc_transfer(supplier(), 5 * USDC);
    assert_eq!(virtual_error(s.gate, condition_calls(s, @tx)), 'ETH_STATE_TOO_OLD');
}

#[test]
fn test_condition_fails_when_state_not_proven() {
    let s = setup_with(condition_policy());
    let tx = usdc_transfer(supplier(), 5 * USDC);
    assert_eq!(virtual_error(s.gate, condition_calls(s, @tx)), 'ETH_STATE_NOT_PROVEN');
}

#[test]
fn test_condition_requires_one_block_per_condition() {
    let s = setup_with(condition_policy());
    prove_reserve(s, 60_000 * USDC, (NOW - 600).into());
    let tx = usdc_transfer(supplier(), 5 * USDC);
    let calls = request_calls_full(
        s, s.key, @tx, @condition_policy(), witness(initial_note(), 'x'), array![].span(),
    );
    assert_eq!(virtual_error(s.gate, calls), 'BAD_REQUEST');
}

/// The test-network emitter produces exactly the event layout of the gate (what the relay reads).
#[test]
fn test_testnet_emitter_matches_gate_event_layout() {
    let s = setup();
    let tx = usdc_transfer(supplier(), 5 * USDC);
    let payload_hash = signing_hash(@tx);
    let (emitter, _) = declare("AuthorizedEmitter")
        .unwrap()
        .contract_class()
        .deploy(@array![ADMIN])
        .unwrap();
    let mut events = spy_events();
    cheat_caller_address(emitter, ADMIN.try_into().unwrap(), CheatSpan::TargetCalls(1));
    IAuthorizedEmitterDispatcher { contract_address: emitter }
        .emit_authorized(AGENT_ID, PATH_ID, payload_hash);
    let (msg, _, _) = run_virtual(s.gate, request_calls(s, s.key, @tx, @policy()));
    cheat_proof_facts(s.gate, proof_facts_for(msg, BLOCK - 5), CheatSpan::TargetCalls(1));
    IRoleGateDispatcher { contract_address: s.gate }
        .publish(AGENT_ID, tx.chain_id, payload_hash, 0, 0);
    let emitted = events.get_events().events.span();
    let (_, from_emitter) = emitted[0];
    let mut from_gate = from_emitter;
    for item in emitted {
        let (address, event) = item;
        if *address == s.gate {
            from_gate = event;
        }
    }
    assert_eq!(from_emitter.keys, from_gate.keys);
    assert_eq!(from_emitter.data, from_gate.data);
}

#[test]
#[feature("safe_dispatcher")]
fn test_publish_on_another_chain_than_proven_is_refused() {
    let s = setup();
    let tx = usdc_transfer(supplier(), 5 * USDC);
    let (msg, _, _) = run_virtual(s.gate, request_calls(s, s.key, @tx, @policy()));
    cheat_proof_facts(s.gate, proof_facts_for(msg, BLOCK - 5), CheatSpan::TargetCalls(1));
    let err = IRoleGateSafeDispatcher { contract_address: s.gate }
        .publish(AGENT_ID, 84532, signing_hash(@tx), 0, 0)
        .unwrap_err();
    assert_eq!(*err.at(0), 'INVALID_PROOF_MSG');
}
