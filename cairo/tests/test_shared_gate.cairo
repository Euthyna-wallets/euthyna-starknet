// Shared role gate: roles of several vaults proven together in one batch, published once.
use core::num::traits::Zero;
use euthyna_starknet::eth_tx::{Eip1559Tx, signing_hash};
use euthyna_starknet::gate_policy::{BudgetRule, Erc20Limit, GatePolicy, gate_policy_commitment};
use euthyna_starknet::role_gate::{
    BudgetNote, BudgetWitness, agent_request_hash, budget_note_commitment, budget_nullifier,
};
use euthyna_starknet::shared_gate::{
    BatchEntry, ISharedGateDispatcher, ISharedGateDispatcherTrait, ISharedGateSafeDispatcher,
    ISharedGateSafeDispatcherTrait, IVirtualBatchAccountDispatcher,
    IVirtualBatchAccountDispatcherTrait, IVirtualBatchAccountSafeDispatcher,
    IVirtualBatchAccountSafeDispatcherTrait, RoleRequest,
};
use euthyna_starknet::vault::{
    Action, IEuthynaVaultDispatcher, IEuthynaVaultDispatcherTrait, OWNER_STARKNET, Owner,
    VaultConfig, action_hash,
};
use euthyna_starknet::vault_hub::{
    IVaultHubDispatcher, IVaultHubDispatcherTrait, IVaultHubSafeDispatcher,
    IVaultHubSafeDispatcherTrait, VaultHub, chain_path,
};
use euthyna_starknet::virtual_os::{ProofFacts, VIRTUAL_SNOS, VIRTUAL_SNOS0, message_hash};
use snforge_std::signature::stark_curve::{
    StarkCurveKeyPair, StarkCurveKeyPairImpl, StarkCurveSignerImpl,
};
use snforge_std::signature::{KeyPairTrait, SignerTrait};
use snforge_std::{
    CheatSpan, ContractClassTrait, DeclareResultTrait, EventSpyAssertionsTrait, MessageToL1SpyTrait,
    cheat_caller_address, cheat_proof_facts, cheat_resource_bounds, declare, spy_events,
    spy_messages_to_l1, start_cheat_block_number_global, start_cheat_block_timestamp_global,
};
use starknet::account::Call;
use starknet::{ContractAddress, EthAddress, ResourcesBounds};

const NOW: u64 = 1_800_000_000;
const BLOCK: u64 = 1000;
const DAY: u64 = 86400;
const USDC: u256 = 1_000_000;
const OPS: felt252 = 'evm/ops';

#[derive(Drop, Copy)]
struct Setup {
    hub: ContractAddress,
    gate: ContractAddress,
    vault_a: ContractAddress,
    vault_b: ContractAddress,
}

#[derive(Drop, Copy)]
struct Role {
    id: felt252,
    key: StarkCurveKeyPair,
    salt: felt252,
}

fn usdc() -> EthAddress {
    0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238.try_into().unwrap()
}

fn supplier() -> EthAddress {
    0x2222222222222222222222222222222222222222.try_into().unwrap()
}

fn policy(salt: felt252) -> GatePolicy {
    GatePolicy {
        expires_at: NOW + 30 * DAY,
        chain_ids: array![8453, 42161].span(),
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
        budget: BudgetRule { period: DAY, limit: 15 * USDC },
        conditions: array![].span(),
        salt,
    }
}

fn transfer(nonce: u64, recipient: EthAddress, amount: u256) -> Eip1559Tx {
    transfer_on(8453, nonce, recipient, amount)
}

fn transfer_on(chain_id: u64, nonce: u64, recipient: EthAddress, amount: u256) -> Eip1559Tx {
    let to: felt252 = recipient.into();
    let to: u256 = to.into();
    let mut data: ByteArray = Default::default();
    data.append_word(0xa9059cbb, 4);
    data.append_word(to.high.into(), 16);
    data.append_word(to.low.into(), 16);
    data.append_word(amount.high.into(), 16);
    data.append_word(amount.low.into(), 16);
    Eip1559Tx {
        chain_id,
        nonce,
        max_priority_fee_per_gas: 1_000_000,
        max_fee_per_gas: 1_000_000_000,
        gas_limit: 60000,
        to: usdc(),
        value: 0,
        data,
    }
}

fn first_note(role: Role) -> BudgetNote {
    BudgetNote { window_start: 0, spent: 0, salt: role.salt }
}

fn vault_of(hub: ContractAddress, owner: felt252, salt: felt252) -> ContractAddress {
    cheat_caller_address(hub, owner.try_into().unwrap(), CheatSpan::TargetCalls(1));
    IVaultHubDispatcher { contract_address: hub }
        .create_vault(
            VaultConfig {
                owners: array![Owner { kind: OWNER_STARKNET, id: owner }].span(),
                threshold: 1,
                admin_delay: 0,
                guardians: array![].span(),
                guardian_threshold: 0,
                recovery_delay: 0,
            },
            salt,
        )
}

/// The vault's owner proposes and executes `calls` (threshold 1).
fn vault_calls(vault: ContractAddress, owner: felt252, calls: Array<Call>) {
    let action = Action::Call(calls.span());
    cheat_caller_address(vault, owner.try_into().unwrap(), CheatSpan::TargetCalls(1));
    let id = IEuthynaVaultDispatcher { contract_address: vault }.propose(action_hash(@action));
    IEuthynaVaultDispatcher { contract_address: vault }.execute(id, action);
}

fn register(s: Setup, vault: ContractAddress, owner: felt252, role: Role) {
    let mut calldata = array![];
    (
        role.id,
        role.key.public_key,
        gate_policy_commitment(@policy(role.salt)),
        OPS,
        budget_note_commitment(s.gate, role.id, 0, @first_note(role)),
    )
        .serialize(ref calldata);
    vault_calls(
        vault,
        owner,
        array![
            Call { to: s.gate, selector: selector!("register_role"), calldata: calldata.span() }
        ],
    );
}

fn role(id: felt252) -> Role {
    Role { id, key: KeyPairTrait::from_secret_key(id), salt: id + 1 }
}

fn setup() -> Setup {
    start_cheat_block_timestamp_global(NOW);
    start_cheat_block_number_global(BLOCK);
    let vault_class = declare("EuthynaVault").unwrap().contract_class();
    let gate_class = declare("SharedGate").unwrap().contract_class();
    let (hub, _) = declare("VaultHub")
        .unwrap()
        .contract_class()
        .deploy(@array![(*vault_class.class_hash).into(), (*gate_class.class_hash).into(), 450, 0])
        .unwrap();
    let gate = IVaultHubDispatcher { contract_address: hub }.get_shared_gate();
    let vault_a = vault_of(hub, 'ALICE', 'a');
    let vault_b = vault_of(hub, 'BOB', 'b');
    let s = Setup { hub, gate, vault_a, vault_b };
    register(s, vault_a, 'ALICE', role('r1'));
    register(s, vault_a, 'ALICE', role('r2'));
    register(s, vault_b, 'BOB', role('r3'));
    s
}

fn request(
    s: Setup, role: Role, tx: Eip1559Tx, note: BudgetNote, new_salt: felt252,
) -> RoleRequest {
    let hash = agent_request_hash(
        starknet::get_tx_info().chain_id, s.gate, role.id, signing_hash(@tx),
    );
    let (r, sig_s) = role.key.sign(hash).unwrap();
    RoleRequest {
        role_id: role.id,
        tx,
        policy: policy(role.salt),
        witness: BudgetWitness { note, new_salt },
        state_blocks: array![].span(),
        r,
        s: sig_s,
    }
}

fn batch_calls(s: Setup, requests: Array<RoleRequest>) -> Array<Call> {
    let mut calldata = array![];
    requests.span().serialize(ref calldata);
    array![Call { to: s.gate, selector: selector!("authorize_batch"), calldata: calldata.span() }]
}

fn zero_fees(gate: ContractAddress) {
    cheat_resource_bounds(
        gate,
        array![ResourcesBounds { resource: 0, max_amount: 0, max_price_per_unit: 0 }].span(),
        CheatSpan::TargetCalls(1),
    );
    cheat_caller_address(gate, Zero::zero(), CheatSpan::TargetCalls(1));
}

/// Proves the batch (virtual execution); returns the message hash and the published entries.
fn prove(s: Setup, requests: Array<RoleRequest>) -> (felt252, Span<BatchEntry>) {
    let mut spy = spy_messages_to_l1();
    zero_fees(s.gate);
    IVirtualBatchAccountDispatcher { contract_address: s.gate }
        .__execute__(batch_calls(s, requests));
    let messages = spy.get_messages().messages;
    assert_eq!(messages.len(), 1);
    let (_, message) = messages.at(0);
    let payload = message.payload.span();
    // [class_hash, BATCH_TAG, n, entries...]
    let mut body = payload.slice(3, payload.len() - 3);
    let mut entries = array![];
    while !body.is_empty() {
        let role_id = *body.pop_front().unwrap();
        let vault: ContractAddress = (*body.pop_front().unwrap()).try_into().unwrap();
        let path_id = *body.pop_front().unwrap();
        let chain_id: u64 = (*body.pop_front().unwrap()).try_into().unwrap();
        let policy_commitment = *body.pop_front().unwrap();
        let budget_epoch = *body.pop_front().unwrap();
        let low: u128 = (*body.pop_front().unwrap()).try_into().unwrap();
        let high: u128 = (*body.pop_front().unwrap()).try_into().unwrap();
        let budget_nullifier = *body.pop_front().unwrap();
        let new_budget_note = *body.pop_front().unwrap();
        entries
            .append(
                BatchEntry {
                    role_id,
                    vault,
                    path_id,
                    chain_id,
                    policy_commitment,
                    budget_epoch,
                    payload_hash: u256 { low, high },
                    budget_nullifier,
                    new_budget_note,
                },
            );
    }
    (message_hash(s.gate, payload), entries.span())
}

fn attach_proof(s: Setup, msg: felt252) {
    let facts = ProofFacts {
        proof_version: 0,
        program_variant: VIRTUAL_SNOS,
        virtual_program_hash: 0,
        starknet_os_output_version: VIRTUAL_SNOS0,
        base_block_number: BLOCK - 5,
        base_block_hash: 0,
        starknet_os_config_hash: 0,
        message_to_l1_hashes: array![msg].span(),
    };
    let mut out = array![];
    facts.serialize(ref out);
    cheat_proof_facts(s.gate, out.span(), CheatSpan::TargetCalls(1));
}

fn three_requests(s: Setup) -> (Array<RoleRequest>, Array<u256>) {
    let (r1, r2, r3) = (role('r1'), role('r2'), role('r3'));
    let txs = array![
        transfer(1, supplier(), 5 * USDC), transfer(2, supplier(), 7 * USDC),
        transfer(3, supplier(), 9 * USDC)
    ];
    let hashes = array![signing_hash(txs[0]), signing_hash(txs[1]), signing_hash(txs[2])];
    let requests = array![
        request(s, r1, txs[0].clone(), first_note(r1), 'n1'),
        request(s, r2, txs[1].clone(), first_note(r2), 'n2'),
        request(s, r3, txs[2].clone(), first_note(r3), 'n3'),
    ];
    (requests, hashes)
}

#[test]
fn test_one_proof_one_publish_for_roles_of_two_vaults() {
    let s = setup();
    let (requests, hashes) = three_requests(s);
    let (msg, entries) = prove(s, requests);
    assert_eq!(entries.len(), 3);
    // What is public: role, vault, wallet, commitment, epoch, hash, nullifier, new note.
    assert_eq!(*entries[0].vault, s.vault_a);
    assert_eq!(*entries[2].vault, s.vault_b);
    assert_eq!(*entries[0].budget_nullifier, budget_nullifier(s.gate, 'r1', role('r1').salt));
    let mut events = spy_events();
    attach_proof(s, msg);
    ISharedGateDispatcher { contract_address: s.gate }.publish_batch(entries);
    let expected = array![
        (s.vault_a, *hashes[0]), (s.vault_a, *hashes[1]), (s.vault_b, *hashes[2])
    ];
    for (vault, payload_hash) in expected {
        events
            .assert_emitted(
                @array![
                    (
                        s.hub,
                        VaultHub::Event::SignRequested(
                            VaultHub::SignRequested {
                                vault, path_id: chain_path(OPS, 8453), domain: 0, payload_hash,
                            },
                        ),
                    ),
                ],
            );
    }
    assert!(
        ISharedGateDispatcher { contract_address: s.gate }
            .is_budget_nullifier(*entries[1].budget_nullifier)
    );
    assert!(
        ISharedGateDispatcher { contract_address: s.gate }
            .is_budget_note(*entries[2].new_budget_note)
    );
}

#[test]
fn test_same_role_pays_twice_in_one_batch_with_chained_budget_notes() {
    let s = setup();
    let r1 = role('r1');
    let first = BudgetNote { window_start: NOW, spent: 6 * USDC, salt: 'n1' };
    let requests = array![
        request(s, r1, transfer(1, supplier(), 6 * USDC), first_note(r1), 'n1'),
        // Spends the note created just before, in the same batch.
        request(s, r1, transfer(2, supplier(), 8 * USDC), first, 'n2'),
    ];
    let (msg, entries) = prove(s, requests);
    assert_eq!(*entries[1].budget_nullifier, budget_nullifier(s.gate, 'r1', 'n1'));
    attach_proof(s, msg);
    ISharedGateDispatcher { contract_address: s.gate }.publish_batch(entries);
}

#[test]
#[feature("safe_dispatcher")]
fn test_budget_is_cumulative_inside_a_batch() {
    let s = setup();
    let r1 = role('r1');
    let first = BudgetNote { window_start: NOW, spent: 9 * USDC, salt: 'n1' };
    let requests = array![
        request(s, r1, transfer(1, supplier(), 9 * USDC), first_note(r1), 'n1'),
        request(s, r1, transfer(2, supplier(), 9 * USDC), first, 'n2'), // 18 > 15 USDC/day
    ];
    zero_fees(s.gate);
    let err = IVirtualBatchAccountSafeDispatcher { contract_address: s.gate }
        .__execute__(batch_calls(s, requests))
        .unwrap_err();
    assert_eq!(*err.at(0), 'BUDGET_EXCEEDED');
}

#[test]
#[feature("safe_dispatcher")]
fn test_a_note_cannot_be_spent_twice_in_a_batch() {
    let s = setup();
    let r1 = role('r1');
    let requests = array![
        request(s, r1, transfer(1, supplier(), 1 * USDC), first_note(r1), 'n1'),
        request(s, r1, transfer(2, supplier(), 1 * USDC), first_note(r1), 'n2'),
    ];
    zero_fees(s.gate);
    let err = IVirtualBatchAccountSafeDispatcher { contract_address: s.gate }
        .__execute__(batch_calls(s, requests))
        .unwrap_err();
    assert_eq!(*err.at(0), 'BUDGET_NOTE_SPENT');
}

#[test]
#[feature("safe_dispatcher")]
fn test_one_request_outside_its_rules_fails_the_whole_batch() {
    // The bundler simulates each request alone first and leaves out the failing ones.
    let s = setup();
    let (r1, r3) = (role('r1'), role('r3'));
    let stranger: EthAddress = 0x6666666666666666666666666666666666666666.try_into().unwrap();
    let requests = array![
        request(s, r1, transfer(1, supplier(), 5 * USDC), first_note(r1), 'n1'),
        request(s, r3, transfer(3, stranger, 5 * USDC), first_note(r3), 'n3'),
    ];
    zero_fees(s.gate);
    let err = IVirtualBatchAccountSafeDispatcher { contract_address: s.gate }
        .__execute__(batch_calls(s, requests))
        .unwrap_err();
    assert_eq!(*err.at(0), 'RECIPIENT_NOT_ALLOWED');
}

#[test]
#[feature("safe_dispatcher")]
fn test_forged_signature_or_policy_fails() {
    let s = setup();
    let r1 = role('r1');
    let mut forged = request(s, r1, transfer(1, supplier(), 5 * USDC), first_note(r1), 'n1');
    forged.s = forged.s + 1;
    zero_fees(s.gate);
    let err = IVirtualBatchAccountSafeDispatcher { contract_address: s.gate }
        .__execute__(batch_calls(s, array![forged]))
        .unwrap_err();
    assert_eq!(*err.at(0), 'BAD_REQUEST');
    let mut looser = request(s, r1, transfer(1, supplier(), 5 * USDC), first_note(r1), 'n1');
    looser.policy.budget = BudgetRule { period: DAY, limit: 1_000_000 * USDC };
    zero_fees(s.gate);
    let err = IVirtualBatchAccountSafeDispatcher { contract_address: s.gate }
        .__execute__(batch_calls(s, array![looser]))
        .unwrap_err();
    assert_eq!(*err.at(0), 'BAD_REQUEST');
}

#[test]
#[feature("safe_dispatcher")]
fn test_published_batch_cannot_be_replayed_or_altered() {
    let s = setup();
    let (requests, _) = three_requests(s);
    let (msg, entries) = prove(s, requests);
    // Altered entry: the proof does not carry this message.
    let mut altered = array![];
    for entry in entries {
        altered.append(*entry);
    }
    let mut first = *altered[0];
    first.payload_hash = 0x1234;
    let altered = array![first, *altered[1], *altered[2]];
    attach_proof(s, msg);
    let err = ISharedGateSafeDispatcher { contract_address: s.gate }
        .publish_batch(altered.span())
        .unwrap_err();
    assert_eq!(*err.at(0), 'INVALID_PROOF_MSG');
    attach_proof(s, msg);
    ISharedGateDispatcher { contract_address: s.gate }.publish_batch(entries);
    attach_proof(s, msg);
    let err = ISharedGateSafeDispatcher { contract_address: s.gate }
        .publish_batch(entries)
        .unwrap_err();
    assert_eq!(*err.at(0), 'BUDGET_NOTE_SPENT');
}

#[test]
#[feature("safe_dispatcher")]
fn test_revocation_between_proof_and_publish_voids_the_batch() {
    let s = setup();
    let (requests, _) = three_requests(s);
    let (msg, entries) = prove(s, requests);
    let mut calldata = array![];
    'r3'.serialize(ref calldata);
    vault_calls(
        s.vault_b,
        'BOB',
        array![Call { to: s.gate, selector: selector!("revoke_role"), calldata: calldata.span() }],
    );
    attach_proof(s, msg);
    let err = ISharedGateSafeDispatcher { contract_address: s.gate }
        .publish_batch(entries)
        .unwrap_err();
    assert_eq!(*err.at(0), 'STALE_ROLE');
}

#[test]
#[feature("safe_dispatcher")]
fn test_only_the_role_vault_manages_it() {
    let s = setup();
    // Vault B tries to change vault A's role.
    cheat_caller_address(s.gate, s.vault_b, CheatSpan::TargetCalls(1));
    let err = ISharedGateSafeDispatcher { contract_address: s.gate }
        .set_role_policy('r1', 1)
        .unwrap_err();
    assert_eq!(*err.at(0), 'NOT_ROLE_VAULT');
    // A non-vault cannot register roles.
    cheat_caller_address(s.gate, 'STRANGER'.try_into().unwrap(), CheatSpan::TargetCalls(1));
    let err = ISharedGateSafeDispatcher { contract_address: s.gate }
        .register_role('r9', 1, 1, OPS, 1)
        .unwrap_err();
    assert_eq!(*err.at(0), 'NOT_A_VAULT');
    // Role ids are unique across vaults.
    cheat_caller_address(s.gate, s.vault_b, CheatSpan::TargetCalls(1));
    let err = ISharedGateSafeDispatcher { contract_address: s.gate }
        .register_role('r1', 1, 1, OPS, 1)
        .unwrap_err();
    assert_eq!(*err.at(0), 'ROLE_EXISTS');
    // Only the shared gate can ask the hub for shared signatures.
    cheat_caller_address(s.hub, 'STRANGER'.try_into().unwrap(), CheatSpan::TargetCalls(1));
    let err = IVaultHubSafeDispatcher { contract_address: s.hub }
        .request_shared_signature(s.vault_a, OPS, 8453, 1)
        .unwrap_err();
    assert_eq!(*err.at(0), 'NOT_SHARED_GATE');
}

#[test]
fn test_a_role_has_one_wallet_per_chain() {
    let s = setup();
    let r1 = role('r1');
    let base = transfer_on(8453, 1, supplier(), 5 * USDC);
    let arbitrum = transfer_on(42161, 1, supplier(), 5 * USDC);
    let after = BudgetNote { window_start: NOW, spent: 5 * USDC, salt: 'n1' };
    let requests = array![
        request(s, r1, base.clone(), first_note(r1), 'n1'),
        // One budget across chains: the second payment spends the note of the first.
        request(s, r1, arbitrum.clone(), after, 'n2'),
    ];
    let (msg, entries) = prove(s, requests);
    assert_eq!(*entries[0].chain_id, 8453);
    assert_eq!(*entries[1].chain_id, 42161);
    attach_proof(s, msg);
    ISharedGateDispatcher { contract_address: s.gate }.publish_batch(entries);
    let hub = IVaultHubDispatcher { contract_address: s.hub };
    let on_base = chain_path(OPS, 8453);
    let on_arbitrum = chain_path(OPS, 42161);
    assert_ne!(on_base, on_arbitrum);
    assert!(hub.is_requested(s.vault_a, on_base, 0, signing_hash(@base)));
    assert!(hub.is_requested(s.vault_a, on_arbitrum, 0, signing_hash(@arbitrum)));
    // The role path itself is never a wallet.
    assert!(!hub.is_requested(s.vault_a, OPS, 0, signing_hash(@base)));
    assert_eq!(hub.get_path_binding(s.vault_a, on_arbitrum).chain, 42161);
}

#[test]
#[feature("safe_dispatcher")]
fn test_the_chain_of_an_entry_is_proven() {
    let s = setup();
    let r1 = role('r1');
    let requests = array![request(s, r1, transfer(1, supplier(), 5 * USDC), first_note(r1), 'n1')];
    let (msg, entries) = prove(s, requests);
    // Same hash, other chain: another wallet would sign it. The proof does not carry it.
    let mut moved = *entries[0];
    moved.chain_id = 42161;
    attach_proof(s, msg);
    let err = ISharedGateSafeDispatcher { contract_address: s.gate }
        .publish_batch(array![moved].span())
        .unwrap_err();
    assert_eq!(*err.at(0), 'INVALID_PROOF_MSG');
}
