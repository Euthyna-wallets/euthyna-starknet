// Shared role gate: roles of several vaults proven together in one batch, published once, and
// nothing published names a vault or a role.
use core::num::traits::Zero;
use euthyna_starknet::eth_tx::{Eip1559Tx, signing_hash};
use euthyna_starknet::gate_policy::{
    BudgetRule, ChainRule, Erc20Limit, GatePolicy, PriceRule, gate_policy_commitment,
};
use euthyna_starknet::payloads::RolePayload;
use euthyna_starknet::role_gate::{BudgetNote, BudgetWitness};
use euthyna_starknet::role_tree::{ROLE_TREE_DEPTH, hash_pair, role_inner, role_leaf, wallet_path};
use euthyna_starknet::shared_gate::{
    BatchEntry, DummyRequest, ISharedGateDispatcher, ISharedGateDispatcherTrait,
    ISharedGateSafeDispatcher, ISharedGateSafeDispatcherTrait, IVirtualBatchAccountDispatcher,
    IVirtualBatchAccountDispatcherTrait, IVirtualBatchAccountSafeDispatcher,
    IVirtualBatchAccountSafeDispatcherTrait, RoleOpening, RoleRequest, dummy_entry,
    role_note_commitment, role_note_nullifier, role_request_hash,
};
use euthyna_starknet::vault::{
    Action, IEuthynaVaultDispatcher, IEuthynaVaultDispatcherTrait, OWNER_STARKNET, Owner,
    VaultConfig, action_hash,
};
use euthyna_starknet::vault_hub::{
    IVaultHubDispatcher, IVaultHubDispatcherTrait, IVaultHubSafeDispatcher,
    IVaultHubSafeDispatcherTrait, VaultHub,
};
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

const NOW: u64 = 1_800_000_000;
const BLOCK: u64 = 1000;
const VALIDITY: u64 = 450;
/// Blocks a root stays usable once replaced (how long a revoked role can still be proven).
const ROOTS: u64 = 120;
/// What a transaction's network fee counts in these tests: ETH worth next to nothing, rounded up.
const FEE: u256 = 1;
const DAY: u64 = 86400;
const USDC: u256 = 1_000_000;
const BASE: u64 = 8453;
const ARBITRUM: u64 = 42161;

#[derive(Drop, Copy)]
struct Setup {
    hub: ContractAddress,
    gate: ContractAddress,
    vault_a: ContractAddress,
    vault_b: ContractAddress,
    r1: Role,
    r2: Role,
    r3: Role,
}

/// A role as its vault's owners know it.
#[derive(Drop, Copy)]
struct Role {
    vault: ContractAddress,
    owner: felt252,
    key: StarkCurveKeyPair,
    wallet_secret: felt252,
    role_secret: felt252,
    epoch: felt252,
    policy_salt: felt252,
    index: u64,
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
        chains: array![
            ChainRule { id: BASE.into(), native: 0 }, ChainRule { id: ARBITRUM.into(), native: 0 },
        ]
            .span(),
        max_value: 0,
        max_gas_cost: 10_000_000_000_000_000,
        allowed_targets: array![].span(),
        erc20_limits: array![
            Erc20Limit {
                token: usdc(), max_amount: 10 * USDC, counts_in_budget: true, decimals: 6,
            },
        ]
            .span(),
        erc20_recipients: array![supplier()].span(),
        budget: BudgetRule { period: DAY, limit: 15 * USDC },
        prices: array![PriceRule { pair: 0, reference: 1 }].span(),
        conditions: array![].span(),
        permissions_root: 0,
        permissions_depth: 0,
        self_address: 0.try_into().unwrap(),
        final_above: 0,
        salt,
    }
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

fn transfer(nonce: u64, recipient: EthAddress, amount: u256) -> Eip1559Tx {
    transfer_on(BASE, nonce, recipient, amount)
}

fn first_note(role: Role) -> BudgetNote {
    BudgetNote { window_start: 0, spent: 0, salt: role.role_secret + 7 }
}

fn inner_of(role: Role) -> felt252 {
    role_inner(
        role.key.public_key,
        gate_policy_commitment(@policy(role.policy_salt)),
        role.wallet_secret,
        role.role_secret,
        role.epoch,
    )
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

fn gate_call(s: Setup, role: Role, selector: felt252, calldata: Array<felt252>) {
    vault_calls(
        role.vault, role.owner, array![Call { to: s.gate, selector, calldata: calldata.span() }],
    );
}

fn new_role(
    gate: ContractAddress, vault: ContractAddress, owner: felt252, seed: felt252, index: u64,
) -> Role {
    Role {
        vault,
        owner,
        key: KeyPairTrait::from_secret_key(seed),
        wallet_secret: seed + 1,
        role_secret: seed + 2,
        epoch: 0,
        policy_salt: seed + 3,
        index,
    }
}

fn register(s: Setup, role: Role) {
    let mut calldata = array![];
    inner_of(role).serialize(ref calldata);
    role_note_commitment(s.gate, role.role_secret, role.epoch, @first_note(role))
        .serialize(ref calldata);
    gate_call(s, role, selector!("register_role"), calldata);
}

fn setup() -> Setup {
    start_cheat_block_timestamp_global(NOW);
    start_cheat_block_number_global(BLOCK);
    let vault_class = declare("EuthynaVault").unwrap().contract_class();
    let gate_class = declare("SharedGate").unwrap().contract_class();
    let (hub, _) = declare("VaultHub")
        .unwrap()
        .contract_class()
        .deploy(
            @array![
                (*vault_class.class_hash).into(), (*gate_class.class_hash).into(), 0,
                VALIDITY.into(), ROOTS.into(), 0, 0,
            ],
        )
        .unwrap();
    let gate = IVaultHubDispatcher { contract_address: hub }.get_shared_gate();
    let vault_a = vault_of(hub, 'ALICE', 'a');
    let vault_b = vault_of(hub, 'BOB', 'b');
    let r1 = new_role(gate, vault_a, 'ALICE', 'r1', 0);
    let r2 = new_role(gate, vault_a, 'ALICE', 'r2', 1);
    let r3 = new_role(gate, vault_b, 'BOB', 'r3', 2);
    let s = Setup { hub, gate, vault_a, vault_b, r1, r2, r3 };
    register(s, r1);
    register(s, r2);
    register(s, r3);
    s
}

fn gate_d(s: Setup) -> ISharedGateDispatcher {
    ISharedGateDispatcher { contract_address: s.gate }
}

fn gate_safe(s: Setup) -> ISharedGateSafeDispatcher {
    ISharedGateSafeDispatcher { contract_address: s.gate }
}

/// Merkle opening of the role's leaf in the current tree.
fn opening(s: Setup, role: Role) -> RoleOpening {
    let mut siblings = array![];
    let mut position = role.index;
    let mut level = 0;
    while level != ROLE_TREE_DEPTH {
        siblings.append(gate_d(s).get_node(level, position ^ 1));
        position /= 2;
        level += 1;
    }
    RoleOpening {
        vault: role.vault.into(),
        public_key: role.key.public_key,
        wallet_secret: role.wallet_secret,
        role_secret: role.role_secret,
        epoch: role.epoch,
        index: role.index,
        siblings: siblings.span(),
    }
}

fn request(
    s: Setup, role: Role, tx: Eip1559Tx, note: BudgetNote, new_salt: felt252,
) -> RoleRequest {
    let leaf = role_leaf(role.vault.into(), inner_of(role));
    let hash = role_request_hash(starknet::get_tx_info().chain_id, s.gate, leaf, signing_hash(@tx));
    let (r, sig_s) = role.key.sign(hash).unwrap();
    RoleRequest {
        role: opening(s, role),
        payload: RolePayload::Evm(tx),
        policy: policy(role.policy_salt),
        permission: array![].span(),
        witness: BudgetWitness { note, new_salt },
        state_blocks: array![].span(),
        r,
        s: sig_s,
    }
}

fn batch_calls(s: Setup, requests: Array<RoleRequest>) -> Array<Call> {
    let mut layout = array![];
    for _ in 0..requests.len() {
        layout.append(false);
    }
    batch_calls_with(s, requests, array![], layout)
}

fn batch_calls_with(
    s: Setup, requests: Array<RoleRequest>, dummies: Array<DummyRequest>, layout: Array<bool>,
) -> Array<Call> {
    let mut calldata = array![];
    requests.span().serialize(ref calldata);
    dummies.span().serialize(ref calldata);
    layout.span().serialize(ref calldata);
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

/// Proves the batch (virtual execution); returns the message hash, the message body and the
/// published entries.
fn prove_full(
    s: Setup, requests: Array<RoleRequest>,
) -> (felt252, Span<felt252>, Span<BatchEntry>) {
    prove_calls(s, batch_calls(s, requests))
}

fn prove_calls(s: Setup, calls: Array<Call>) -> (felt252, Span<felt252>, Span<BatchEntry>) {
    let mut spy = spy_messages_to_l1();
    zero_fees(s.gate);
    IVirtualBatchAccountDispatcher { contract_address: s.gate }.__execute__(calls);
    let messages = spy.get_messages().messages;
    assert_eq!(messages.len(), 1);
    let (_, message) = messages.at(0);
    let payload = message.payload.span();
    // [class_hash, BATCH_TAG, n, entries...]
    let mut body = payload.slice(3, payload.len() - 3);
    let mut entries = array![];
    while !body.is_empty() {
        let root = *body.pop_front().unwrap();
        let path_id = *body.pop_front().unwrap();
        let domain: u64 = (*body.pop_front().unwrap()).try_into().unwrap();
        let chain = *body.pop_front().unwrap();
        let low: u128 = (*body.pop_front().unwrap()).try_into().unwrap();
        let high: u128 = (*body.pop_front().unwrap()).try_into().unwrap();
        let budget_nullifier = *body.pop_front().unwrap();
        let new_budget_note = *body.pop_front().unwrap();
        let final_l1 = *body.pop_front().unwrap() == 1;
        entries
            .append(
                BatchEntry {
                    root,
                    path_id,
                    domain,
                    chain,
                    payload_hash: u256 { low, high },
                    budget_nullifier,
                    new_budget_note,
                    final_l1,
                },
            );
    }
    (message_hash(s.gate, payload), payload, entries.span())
}

fn prove(s: Setup, requests: Array<RoleRequest>) -> (felt252, Span<BatchEntry>) {
    let (msg, _, entries) = prove_full(s, requests);
    (msg, entries)
}

fn virtual_error(s: Setup, requests: Array<RoleRequest>) -> felt252 {
    virtual_calls_error(s, batch_calls(s, requests))
}

#[feature("safe_dispatcher")]
fn virtual_calls_error(s: Setup, calls: Array<Call>) -> felt252 {
    zero_fees(s.gate);
    let err = IVirtualBatchAccountSafeDispatcher { contract_address: s.gate }
        .__execute__(calls)
        .unwrap_err();
    *err.at(0)
}

fn attach_proof(s: Setup, msg: felt252) {
    let facts = ProofFacts {
        proof_version: 0,
        program_variant: VIRTUAL_SNOS,
        virtual_program_hash: 0,
        starknet_os_config_hash: 0,
        starknet_os_output_version: VIRTUAL_SNOS0,
        base_block_number: BLOCK - 5,
        base_block_hash: 0,
        message_to_l1_hashes: array![msg].span(),
    };
    let mut out = array![];
    facts.serialize(ref out);
    cheat_proof_facts(s.gate, out.span(), CheatSpan::TargetCalls(1));
}

fn wallet_of(role: Role, chain: u64) -> felt252 {
    wallet_path(role.vault.into(), role.wallet_secret, 0, chain.into())
}

fn three_requests(s: Setup) -> (Array<RoleRequest>, Array<u256>) {
    let txs = array![
        transfer(1, supplier(), 5 * USDC), transfer(2, supplier(), 7 * USDC),
        transfer(3, supplier(), 9 * USDC),
    ];
    let hashes = array![signing_hash(txs[0]), signing_hash(txs[1]), signing_hash(txs[2])];
    let requests = array![
        request(s, s.r1, txs[0].clone(), first_note(s.r1), 'n1'),
        request(s, s.r2, txs[1].clone(), first_note(s.r2), 'n2'),
        request(s, s.r3, txs[2].clone(), first_note(s.r3), 'n3'),
    ];
    (requests, hashes)
}

fn contains(haystack: Span<felt252>, needle: felt252) -> bool {
    for item in haystack {
        if *item == needle {
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------- batches

#[test]
fn test_one_proof_one_publish_for_roles_of_two_vaults() {
    let s = setup();
    let (requests, hashes) = three_requests(s);
    let (msg, entries) = prove(s, requests);
    assert_eq!(entries.len(), 3);
    assert_eq!(*entries[0].root, gate_d(s).get_root());
    assert_eq!(*entries[0].budget_nullifier, role_note_nullifier(s.gate, 'r1' + 2, 'r1' + 9));
    let mut events = spy_events();
    attach_proof(s, msg);
    gate_d(s).publish_batch(entries);
    let expected = array![
        (wallet_of(s.r1, BASE), *hashes[0]), (wallet_of(s.r2, BASE), *hashes[1]),
        (wallet_of(s.r3, BASE), *hashes[2]),
    ];
    for (path_id, payload_hash) in expected {
        events
            .assert_emitted(
                @array![
                    (
                        s.hub,
                        VaultHub::Event::SignRequested(
                            VaultHub::SignRequested { path_id, domain: 0, payload_hash },
                        ),
                    ),
                ],
            );
    }
    assert!(gate_d(s).is_budget_nullifier(*entries[1].budget_nullifier));
    assert!(gate_d(s).is_budget_note(*entries[2].new_budget_note));
}

#[test]
fn test_nothing_published_names_a_vault_or_a_role() {
    // The attacker's view: the message the proof carries, the publication's calldata and every
    // event it emits. None of them holds a vault, a role key, a leaf or a role's secrets.
    let s = setup();
    let (requests, _) = three_requests(s);
    let (msg, body, entries) = prove_full(s, requests);
    let mut events = spy_events();
    attach_proof(s, msg);
    gate_d(s).publish_batch(entries);
    let mut public: Array<felt252> = array![];
    public.append_span(body);
    entries.serialize(ref public);
    for (_, event) in events.get_events().events {
        public.append_span(event.keys.span());
        public.append_span(event.data.span());
    }
    let public = public.span();
    for role in array![s.r1, s.r2, s.r3] {
        assert!(!contains(public, role.vault.into()));
        assert!(!contains(public, role.key.public_key));
        assert!(!contains(public, role.wallet_secret));
        assert!(!contains(public, role.role_secret));
        assert!(!contains(public, inner_of(role)));
        assert!(!contains(public, role_leaf(role.vault.into(), inner_of(role))));
        assert!(!contains(public, gate_policy_commitment(@policy(role.policy_salt))));
    }
}

#[test]
fn test_a_role_has_one_address_on_every_evm_chain_and_one_budget() {
    let s = setup();
    let base = transfer_on(BASE, 1, supplier(), 5 * USDC);
    let arbitrum = transfer_on(ARBITRUM, 1, supplier(), 5 * USDC);
    let after = BudgetNote { window_start: NOW, spent: 5 * USDC + FEE, salt: 'n1' };
    let requests = array![
        request(s, s.r1, base.clone(), first_note(s.r1), 'n1'),
        // One budget across chains: the second payment spends the note of the first.
        request(s, s.r1, arbitrum.clone(), after, 'n2'),
    ];
    let (msg, entries) = prove(s, requests);
    assert_eq!(*entries[0].chain, BASE.into());
    assert_eq!(*entries[1].chain, ARBITRUM.into());
    // Same wallet on Base and Arbitrum: one address on every EVM chain.
    assert_eq!(*entries[0].path_id, *entries[1].path_id);
    attach_proof(s, msg);
    gate_d(s).publish_batch(entries);
    let hub = IVaultHubDispatcher { contract_address: s.hub };
    assert!(hub.is_requested(wallet_of(s.r1, BASE), 0, signing_hash(@base)));
    assert!(hub.is_requested(wallet_of(s.r1, ARBITRUM), 0, signing_hash(@arbitrum)));
}

#[test]
fn test_same_role_pays_twice_in_one_batch_with_chained_budget_notes() {
    let s = setup();
    let first = BudgetNote { window_start: NOW, spent: 6 * USDC + FEE, salt: 'n1' };
    let requests = array![
        request(s, s.r1, transfer(1, supplier(), 6 * USDC), first_note(s.r1), 'n1'),
        // Spends the note created just before, in the same batch.
        request(s, s.r1, transfer(2, supplier(), 8 * USDC), first, 'n2'),
    ];
    let (msg, entries) = prove(s, requests);
    assert_eq!(*entries[1].budget_nullifier, role_note_nullifier(s.gate, s.r1.role_secret, 'n1'));
    attach_proof(s, msg);
    gate_d(s).publish_batch(entries);
}

#[test]
fn test_budget_is_cumulative_inside_a_batch() {
    let s = setup();
    let first = BudgetNote { window_start: NOW, spent: 9 * USDC + FEE, salt: 'n1' };
    let requests = array![
        request(s, s.r1, transfer(1, supplier(), 9 * USDC), first_note(s.r1), 'n1'),
        request(s, s.r1, transfer(2, supplier(), 9 * USDC), first, 'n2'), // 18 > 15 USDC/day
    ];
    assert_eq!(virtual_error(s, requests), 'BUDGET_EXCEEDED');
}

#[test]
fn test_a_note_cannot_be_spent_twice_in_a_batch() {
    let s = setup();
    let requests = array![
        request(s, s.r1, transfer(1, supplier(), 1 * USDC), first_note(s.r1), 'n1'),
        request(s, s.r1, transfer(2, supplier(), 1 * USDC), first_note(s.r1), 'n2'),
    ];
    assert_eq!(virtual_error(s, requests), 'BUDGET_NOTE_SPENT');
}

#[test]
fn test_one_request_outside_its_rules_fails_the_whole_batch() {
    // The bundler simulates each request alone first and leaves out the failing ones.
    let s = setup();
    let stranger: EthAddress = 0x6666666666666666666666666666666666666666.try_into().unwrap();
    let requests = array![
        request(s, s.r1, transfer(1, supplier(), 5 * USDC), first_note(s.r1), 'n1'),
        request(s, s.r3, transfer(3, stranger, 5 * USDC), first_note(s.r3), 'n3'),
    ];
    assert_eq!(virtual_error(s, requests), 'RECIPIENT_NOT_ALLOWED');
}

#[test]
fn test_forged_signature_policy_or_wallet_fails() {
    let s = setup();
    let mut forged = request(s, s.r1, transfer(1, supplier(), 5 * USDC), first_note(s.r1), 'n1');
    forged.s = forged.s + 1;
    assert_eq!(virtual_error(s, array![forged]), 'BAD_SIGNATURE');
    // Another policy, another wallet or another vault: the leaf is not in the tree.
    let mut looser = request(s, s.r1, transfer(1, supplier(), 5 * USDC), first_note(s.r1), 'n1');
    looser.policy.budget = BudgetRule { period: DAY, limit: 1_000_000 * USDC };
    assert_eq!(virtual_error(s, array![looser]), 'STALE_ROOT');
    let mut other_wallet = request(
        s, s.r1, transfer(1, supplier(), 5 * USDC), first_note(s.r1), 'n1',
    );
    other_wallet.role.wallet_secret = s.r3.wallet_secret;
    assert_eq!(virtual_error(s, array![other_wallet]), 'STALE_ROOT');
    let mut other_vault = request(
        s, s.r3, transfer(1, supplier(), 5 * USDC), first_note(s.r3), 'n3',
    );
    other_vault.role.vault = s.vault_a.into();
    assert_eq!(virtual_error(s, array![other_vault]), 'STALE_ROOT');
}

#[test]
#[feature("safe_dispatcher")]
fn test_published_batch_cannot_be_replayed_or_altered() {
    let s = setup();
    let (requests, _) = three_requests(s);
    let (msg, entries) = prove(s, requests);
    let mut altered = array![];
    for entry in entries {
        altered.append(*entry);
    }
    // Another wallet for the same hash: the proof does not carry it.
    let mut first = *altered[0];
    first.path_id = wallet_of(s.r3, BASE);
    let altered = array![first, *altered[1], *altered[2]];
    attach_proof(s, msg);
    let err = gate_safe(s).publish_batch(altered.span()).unwrap_err();
    assert_eq!(*err.at(0), 'INVALID_PROOF_MSG');
    attach_proof(s, msg);
    gate_d(s).publish_batch(entries);
    attach_proof(s, msg);
    let err = gate_safe(s).publish_batch(entries).unwrap_err();
    assert_eq!(*err.at(0), 'BUDGET_NOTE_SPENT');
}

// ---------------------------------------------------------------- the role tree

#[test]
#[feature("safe_dispatcher")]
fn test_a_revoked_role_stops_once_older_roots_expire() {
    let s = setup();
    let requests = array![
        request(s, s.r1, transfer(1, supplier(), 5 * USDC), first_note(s.r1), 'n1')
    ];
    let (msg, entries) = prove(s, requests);
    let mut calldata = array![];
    s.r1.index.serialize(ref calldata);
    gate_call(s, s.r1, selector!("revoke_role"), calldata);
    assert_eq!(gate_d(s).get_node(0, s.r1.index), 0);
    // Until the root before the revocation is too old, the leaf still opens against it: a
    // revocation takes effect within `root_validity_blocks`.
    assert!(gate_d(s).is_known_root(*entries[0].root));
    start_cheat_block_number_global(BLOCK + ROOTS + 1);
    assert!(!gate_d(s).is_known_root(*entries[0].root));
    // Then a fresh proof cannot open the revoked leaf...
    let again = array![request(s, s.r1, transfer(2, supplier(), 5 * USDC), first_note(s.r1), 'n2')];
    assert_eq!(virtual_error(s, again), 'STALE_ROOT');
    // ...and a proof made before the revocation is refused.
    attach_proof_at(s, msg, BLOCK + ROOTS);
    let err = gate_safe(s).publish_batch(entries).unwrap_err();
    assert_eq!(*err.at(0), 'STALE_ROOT');
}

fn attach_proof_at(s: Setup, msg: felt252, base_block_number: u64) {
    let facts = ProofFacts {
        proof_version: 0,
        program_variant: VIRTUAL_SNOS,
        virtual_program_hash: 0,
        starknet_os_config_hash: 0,
        starknet_os_output_version: VIRTUAL_SNOS0,
        base_block_number,
        base_block_hash: 0,
        message_to_l1_hashes: array![msg].span(),
    };
    let mut out = array![];
    facts.serialize(ref out);
    cheat_proof_facts(s.gate, out.span(), CheatSpan::TargetCalls(1));
}

#[test]
fn test_a_proof_on_a_recent_root_still_publishes() {
    // Other vaults keep inserting roles: a proof made a few blocks ago stays valid.
    let s = setup();
    let requests = array![
        request(s, s.r1, transfer(1, supplier(), 5 * USDC), first_note(s.r1), 'n1')
    ];
    let (msg, entries) = prove(s, requests);
    start_cheat_block_number_global(BLOCK + 10);
    register(s, new_role(s.gate, s.vault_b, 'BOB', 'r4', 3));
    assert_ne!(gate_d(s).get_root(), *entries[0].root);
    attach_proof(s, msg);
    gate_d(s).publish_batch(entries);
}

#[test]
fn test_new_epoch_voids_old_budget_notes() {
    let s = setup();
    let mut r1 = s.r1;
    r1.epoch = 1;
    let fresh = BudgetNote { window_start: 0, spent: 0, salt: 'fresh' };
    let mut calldata = array![];
    r1.index.serialize(ref calldata);
    inner_of(r1).serialize(ref calldata);
    role_note_commitment(s.gate, r1.role_secret, 1, @fresh).serialize(ref calldata);
    gate_call(s, r1, selector!("update_role"), calldata);
    // The epoch-0 note does not open under the new leaf.
    let old = array![request(s, r1, transfer(1, supplier(), 5 * USDC), first_note(r1), 'n1')];
    assert_eq!(virtual_error(s, old), 'UNKNOWN_BUDGET_NOTE');
    let (msg, entries) = prove(
        s, array![request(s, r1, transfer(1, supplier(), 5 * USDC), fresh, 'n1')],
    );
    attach_proof(s, msg);
    gate_d(s).publish_batch(entries);
}

#[test]
#[feature("safe_dispatcher")]
fn test_only_the_role_vault_manages_its_leaf() {
    let s = setup();
    // Vault B tries to replace vault A's role.
    cheat_caller_address(s.gate, s.vault_b, CheatSpan::TargetCalls(1));
    let err = gate_safe(s).update_role(s.r1.index, 1, 0).unwrap_err();
    assert_eq!(*err.at(0), 'NOT_ROLE_VAULT');
    cheat_caller_address(s.gate, s.vault_b, CheatSpan::TargetCalls(1));
    let err = gate_safe(s).revoke_role(s.r1.index).unwrap_err();
    assert_eq!(*err.at(0), 'NOT_ROLE_VAULT');
    // A non-vault cannot insert roles.
    cheat_caller_address(s.gate, 'STRANGER'.try_into().unwrap(), CheatSpan::TargetCalls(1));
    let err = gate_safe(s).register_role(1, 0).unwrap_err();
    assert_eq!(*err.at(0), 'NOT_A_VAULT');
    // Only the shared gate can ask the hub for shared signatures.
    cheat_caller_address(s.hub, 'STRANGER'.try_into().unwrap(), CheatSpan::TargetCalls(1));
    let err = IVaultHubSafeDispatcher { contract_address: s.hub }
        .request_shared_signature(wallet_of(s.r1, BASE), 0, 8453, 1, false)
        .unwrap_err();
    assert_eq!(*err.at(0), 'NOT_SHARED_GATE');
}

#[test]
fn test_a_vault_cannot_reach_another_vaults_wallet() {
    // Vault B learns vault A's wallet secret and gives it to one of its own roles: the leaf names
    // vault B, so the wallet is B's, never A's.
    let s = setup();
    let mut thief = new_role(s.gate, s.vault_b, 'BOB', 'thief', 3);
    thief.wallet_secret = s.r1.wallet_secret;
    register(s, thief);
    let tx = transfer(1, supplier(), 5 * USDC);
    let (msg, entries) = prove(s, array![request(s, thief, tx.clone(), first_note(thief), 'n1')]);
    assert_eq!(
        *entries[0].path_id, wallet_path(s.vault_b.into(), s.r1.wallet_secret, 0, BASE.into())
    );
    assert_ne!(*entries[0].path_id, wallet_of(s.r1, BASE));
    attach_proof(s, msg);
    gate_d(s).publish_batch(entries);
    let hub = IVaultHubDispatcher { contract_address: s.hub };
    assert!(!hub.is_requested(wallet_of(s.r1, BASE), 0, signing_hash(@tx)));
}

#[test]
fn test_the_tree_matches_its_leaves() {
    let s = setup();
    let gate = gate_d(s);
    assert_eq!(gate.get_next_index(), 3);
    assert_eq!(gate.get_leaf_vault(2), s.vault_b);
    assert_eq!(gate.get_node(0, 0), role_leaf(s.vault_a.into(), inner_of(s.r1)));
    let opening = opening(s, s.r3);
    let root = euthyna_starknet::role_tree::merkle_root(
        role_leaf(s.vault_b.into(), inner_of(s.r3)), 2, opening.siblings,
    );
    assert_eq!(root, gate.get_root());
    assert!(gate.is_known_root(root));
}

// ---------------------------------------------------------------- Zodiac-style permissions

fn approve_permission() -> euthyna_starknet::conditions::Permission {
    euthyna_starknet::conditions::Permission {
        chain_id: BASE,
        target: usdc(),
        call: euthyna_starknet::conditions::CALL_FUNCTION,
        selector: 0x095ea7b3,
        max_value: 0,
        keeps_value: false,
        conditions: array![
            euthyna_starknet::conditions::Condition {
                parent: 0, op: euthyna_starknet::conditions::OP_AND, param: 0, value: 0,
            },
            euthyna_starknet::conditions::Condition {
                parent: 0, op: euthyna_starknet::conditions::OP_EQ, param: 0, value: 0x7777,
            },
            euthyna_starknet::conditions::Condition {
                parent: 0, op: euthyna_starknet::conditions::OP_ALLOWANCE, param: 1, value: 6,
            },
        ]
            .span(),
    }
}

fn permission_policy() -> GatePolicy {
    let mut p = policy('perm-salt');
    p
        .permissions_root =
            euthyna_starknet::conditions::permission_leaf(
                @euthyna_starknet::conditions::AnyPermission::Evm(approve_permission()),
            );
    p.permissions_depth = 0;
    p
}

fn approve_tx(nonce: u64, amount: u256) -> Eip1559Tx {
    let mut data: ByteArray = Default::default();
    data.append_word(0x095ea7b3, 4);
    data.append_word(0, 16);
    data.append_word(0x7777, 16);
    data.append_word(amount.high.into(), 16);
    data.append_word(amount.low.into(), 16);
    Eip1559Tx {
        chain_id: BASE,
        nonce,
        max_priority_fee_per_gas: 1_000_000,
        max_fee_per_gas: 1_000_000_000,
        gas_limit: 60000,
        to: usdc(),
        value: 0,
        data,
    }
}

fn permission_request(
    s: Setup, role: Role, tx: Eip1559Tx, note: BudgetNote, new_salt: felt252,
) -> RoleRequest {
    let policy = permission_policy();
    let inner = role_inner(
        role.key.public_key,
        gate_policy_commitment(@policy),
        role.wallet_secret,
        role.role_secret,
        role.epoch,
    );
    let leaf = role_leaf(role.vault.into(), inner);
    let (r, sig_s) = role
        .key
        .sign(role_request_hash(starknet::get_tx_info().chain_id, s.gate, leaf, signing_hash(@tx)))
        .unwrap();
    RoleRequest {
        role: opening(s, role),
        payload: RolePayload::Evm(tx),
        policy,
        permission: array![
            euthyna_starknet::conditions::PermissionWitness {
                permission: euthyna_starknet::conditions::AnyPermission::Evm(approve_permission()),
                index: 0,
                siblings: array![].span(),
            },
        ]
            .span(),
        witness: BudgetWitness { note, new_salt },
        state_blocks: array![].span(),
        r,
        s: sig_s,
    }
}

#[test]
fn test_a_role_calls_a_function_under_conditions_within_its_budget() {
    let s = setup();
    // Vault A hires a role whose only right: approve(0x7777, amount), amount charged to 15
    // USDC/day.
    let role = new_role(s.gate, s.vault_a, 'ALICE', 'zodiac', 3);
    let inner = role_inner(
        role.key.public_key,
        gate_policy_commitment(@permission_policy()),
        role.wallet_secret,
        role.role_secret,
        role.epoch,
    );
    let mut calldata = array![];
    inner.serialize(ref calldata);
    role_note_commitment(s.gate, role.role_secret, 0, @first_note(role)).serialize(ref calldata);
    gate_call(s, role, selector!("register_role"), calldata);
    let after = BudgetNote { window_start: NOW, spent: 10 * USDC + FEE, salt: 'n1' };
    let (msg, entries) = prove(
        s, array![permission_request(s, role, approve_tx(1, 10 * USDC), first_note(role), 'n1')],
    );
    attach_proof(s, msg);
    gate_d(s).publish_batch(entries);
    // 10 + 6 > 15: the second approval is over the budget.
    let over = array![permission_request(s, role, approve_tx(2, 6 * USDC), after, 'n2')];
    assert_eq!(virtual_error(s, over), 'BUDGET_EXCEEDED');
    // Another spender: refused by the hidden condition.
    let mut other = approve_tx(2, 1 * USDC);
    other.data = transfer(2, supplier(), 1).data;
    let refused = array![permission_request(s, role, other, after, 'n2')];
    assert_eq!(virtual_error(s, refused), 'FUNCTION_NOT_ALLOWED');
}

// ---------------------------------------------------------------- padding (phase 3)

#[test]
fn test_dummies_pad_a_batch_and_look_like_payments() {
    let s = setup();
    let (requests, hashes) = three_requests(s);
    let mut two = array![];
    let mut it = requests.into_iter();
    two.append(it.next().unwrap());
    two.append(it.next().unwrap());
    let root = gate_d(s).get_root();
    let dummies = array![
        DummyRequest { seed: 'pad-1', root, domain: 0, chain: BASE.into() },
        DummyRequest { seed: 'pad-2', root, domain: 0, chain: BASE.into() },
    ];
    // dummy, real, dummy, real
    let (msg, _, entries) = prove_calls(
        s, batch_calls_with(s, two, dummies.clone(), array![true, false, true, false]),
    );
    assert_eq!(entries.len(), 4);
    assert_eq!(*entries[0], dummy_entry(dummies[0]));
    assert_eq!(*entries[2], dummy_entry(dummies[1]));
    assert_eq!(*entries[1].payload_hash, *hashes[0]);
    assert_eq!(*entries[3].payload_hash, *hashes[1]);
    for entry in entries {
        // Same shape as a payment: a nullifier, a note, a full 256-bit hash.
        assert!(*entry.budget_nullifier != 0 && *entry.new_budget_note != 0);
        assert!((*entry.payload_hash).high > 0x1000000000000000000000000);
    }
    attach_proof(s, msg);
    gate_d(s).publish_batch(entries);
    let hub = IVaultHubDispatcher { contract_address: s.hub };
    assert!(hub.is_requested(*entries[0].path_id, 0, *entries[0].payload_hash));
}

#[test]
fn test_a_bad_layout_stale_dummy_or_reused_seed_fails() {
    let s = setup();
    let root = gate_d(s).get_root();
    let d = DummyRequest { seed: 'pad', root, domain: 0, chain: BASE.into() };
    assert_eq!(
        virtual_calls_error(s, batch_calls_with(s, array![], array![d], array![true, true])),
        'BAD_LAYOUT',
    );
    let stale = DummyRequest { seed: 'pad', root: 'not-a-root', domain: 0, chain: BASE.into() };
    assert_eq!(
        virtual_calls_error(s, batch_calls_with(s, array![], array![stale], array![true])),
        'STALE_ROOT',
    );
    assert_eq!(
        virtual_calls_error(s, batch_calls_with(s, array![], array![d, d], array![true, true])),
        'BUDGET_NOTE_SPENT',
    );
    // A batch of dummies only is valid (an idle period still publishes).
    let (msg, _, entries) = prove_calls(s, batch_calls_with(s, array![], array![d], array![true]));
    attach_proof(s, msg);
    gate_d(s).publish_batch(entries);
}

// ---------------------------------------------------------------- Solana and Bitcoin roles (phase
// 5)

fn sol_transfer_msg() -> ByteArray {
    let mut b: ByteArray = Default::default();
    b.append_word(0x01000103aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa, 31);
    b.append_word(0xaaaaaaaaaabbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb, 31);
    b.append_word(0xbbbbbbbbbbbb00000000000000000000000000000000000000000000000000, 31);
    b.append_word(0x00000000000000111111111111111111111111111111111111111111111111, 31);
    b.append_word(0x111111111111111101020200010c020000000065cd1d00000000, 26);
    b
}

fn btc_script(word: felt252) -> ByteArray {
    let mut b: ByteArray = Default::default();
    b.append_word(word, 25);
    b
}

fn multi_permissions() -> Array<euthyna_starknet::conditions::AnyPermission> {
    let mut prefix: ByteArray = Default::default();
    prefix.append_word(0x02000000, 4);
    array![
        euthyna_starknet::conditions::AnyPermission::Solana(
            euthyna_starknet::conditions::SolanaPermission {
                cluster: 'solana',
                program: 0,
                data_prefix: prefix,
                self_key: 0,
                conditions: array![
                    euthyna_starknet::conditions::Condition {
                        parent: 0,
                        op: euthyna_starknet::conditions::OP_ALLOWANCE_PRICED,
                        param: 4,
                        value: 256 + 9 // the policy's price 1 (SOL), 9 decimals
                    },
                ]
                    .span(),
            },
        ),
        euthyna_starknet::conditions::AnyPermission::Bitcoin(
            euthyna_starknet::conditions::BitcoinPermission {
                network: 'bitcoin',
                self_pubkey_hash: 0x1d0f172a0ecb48aee1be1f2687d2963ae33f71a1,
                recipients: array![].span(),
                max_amount: 400_000_000,
                max_fee: 900_000_000,
            },
        ),
    ]
}

fn multi_policy() -> GatePolicy {
    let leaves = multi_permissions();
    let mut p = policy('multi-salt');
    p
        .permissions_root =
            hash_pair(
                euthyna_starknet::conditions::permission_leaf(leaves[0]),
                euthyna_starknet::conditions::permission_leaf(leaves[1]),
            );
    p.permissions_depth = 1;
    p.budget = BudgetRule { period: 86400, limit: 100 * USDC };
    // SOL at 150 USD; a bitcoin at 1 USD keeps the numbers small.
    p
        .prices =
            array![
                PriceRule { pair: 0, reference: 1 }, PriceRule { pair: 0, reference: 150_000_000_000_000_000_000 },
                PriceRule { pair: 0, reference: 1_000_000_000_000_000_000 },
            ]
        .span();
    p
        .chains =
            array![ChainRule { id: 'solana', native: 1 }, ChainRule { id: 'bitcoin', native: 2 }]
        .span();
    p
}

/// A transaction that paid `amount` satoshis to the role's Bitcoin wallet.
fn btc_paying(amount: felt252, salt: felt252) -> ByteArray {
    let mut b: ByteArray = Default::default();
    b.append_word(0x0200000001, 5);
    b.append_word(salt, 31);
    b.append_word(0x000000000000ffffffff01, 11); // end of outpoint, empty script, sequence, 1 output
    b.append_word(amount, 8);
    b.append_word(0x1600141d0f172a0ecb48aee1be1f2687d2963ae33f71a1, 23);
    b.append_word(0, 4);
    b
}

fn multi_request(
    s: Setup,
    role: Role,
    payload: RolePayload,
    which: u32,
    digest: u256,
    note: BudgetNote,
    new_salt: felt252,
) -> RoleRequest {
    let policy = multi_policy();
    let leaves = multi_permissions();
    let inner = role_inner(
        role.key.public_key,
        gate_policy_commitment(@policy),
        role.wallet_secret,
        role.role_secret,
        role.epoch,
    );
    let leaf = role_leaf(role.vault.into(), inner);
    let (r, sig_s) = role
        .key
        .sign(role_request_hash(starknet::get_tx_info().chain_id, s.gate, leaf, digest))
        .unwrap();
    let other = if which == 0 {
        1
    } else {
        0
    };
    RoleRequest {
        role: opening(s, role),
        payload,
        policy,
        permission: array![
            euthyna_starknet::conditions::PermissionWitness {
                permission: leaves[which].clone(),
                index: which.into(),
                siblings: array![euthyna_starknet::conditions::permission_leaf(leaves[other])]
                    .span(),
            },
        ]
            .span(),
        witness: BudgetWitness { note, new_salt },
        state_blocks: array![].span(),
        r,
        s: sig_s,
    }
}

#[test]
fn test_one_role_signs_on_solana_and_bitcoin_in_one_batch() {
    let s = setup();
    let role = new_role(s.gate, s.vault_a, 'ALICE', 'multichain', 3);
    let inner = role_inner(
        role.key.public_key,
        gate_policy_commitment(@multi_policy()),
        role.wallet_secret,
        role.role_secret,
        role.epoch,
    );
    let mut calldata = array![];
    inner.serialize(ref calldata);
    role_note_commitment(s.gate, role.role_secret, 0, @first_note(role)).serialize(ref calldata);
    gate_call(s, role, selector!("register_role"), calldata);

    let sol = RolePayload::Solana(
        euthyna_starknet::payloads::SolanaPayload {
            cluster: 'solana', message: sol_transfer_msg(),
        },
    );
    let btc_tx = euthyna_starknet::payloads::BitcoinPayload {
        network: 'bitcoin',
        version: 1,
        inputs: array![
            // 6.25 and 6 bitcoins, little-endian.
            euthyna_starknet::payloads::BtcInput {
                previous: btc_paying(0x40be402500000000, 'one'), vout: 0, sequence: 0xffffffee,
            },
            euthyna_starknet::payloads::BtcInput {
                previous: btc_paying(0x0046c32300000000, 'two'), vout: 0, sequence: 0xffffffff,
            },
        ]
            .span(),
        outputs: array![
            euthyna_starknet::payloads::BtcOutput {
                amount: 112340000,
                script: btc_script(0x76a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac),
            },
            euthyna_starknet::payloads::BtcOutput {
                amount: 223450000,
                script: btc_script(0x76a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac),
            },
        ]
            .span(),
        locktime: 17,
    };
    let btc_hashes = euthyna_starknet::payloads::bip143_sighashes(
        @btc_tx,
        euthyna_starknet::payloads::spent_outputs(btc_tx.inputs),
        0x1d0f172a0ecb48aee1be1f2687d2963ae33f71a1,
    )
        .span();
    let btc_digest = euthyna_starknet::payloads::digest_of(btc_hashes);
    let btc = RolePayload::Bitcoin(btc_tx);
    // 0.5 SOL at 150 USD = 75 USD; then 12.25 BTC at 1 USD = 12.25 USD. Budget 100 USD a day.
    let after_sol = BudgetNote { window_start: NOW, spent: 75_000_000 + 750, salt: 's1' };
    let requests = array![
        multi_request(
            s,
            role,
            sol,
            0,
            0x2bd2a2e7348824f71baf53f7046ae8635725bcd795b1263f7119fef203455d85,
            first_note(role),
            's1'
        ),
        multi_request(
            s,
            role,
            btc,
            1,
            btc_digest,
            after_sol,
            's2'
        ),
    ];
    let root = gate_d(s).get_root();
    let dummy = DummyRequest { seed: 'pad', root, domain: 1, chain: 'solana' };
    let (msg, _, entries) = prove_calls(
        s, batch_calls_with(s, requests, array![dummy], array![false, true, false]),
    );
    assert_eq!(entries.len(), 4);
    let sol_wallet = wallet_path(s.vault_a.into(), role.wallet_secret, 1, 'solana');
    let btc_wallet = wallet_path(s.vault_a.into(), role.wallet_secret, 0, 'bitcoin');
    assert_eq!(*entries[0].path_id, sol_wallet);
    assert_eq!((*entries[0].domain, *entries[0].chain), (1, 'solana'));
    assert_eq!(*entries[1], dummy_entry(@dummy));
    assert_eq!(*entries[2].path_id, btc_wallet);
    assert_eq!(*entries[3].path_id, btc_wallet);
    assert_eq!(*entries[2].payload_hash, *btc_hashes[0]);
    assert_eq!(*entries[3].payload_hash, *btc_hashes[1]);
    // Every entry has its own nullifier.
    assert!(*entries[2].budget_nullifier != *entries[3].budget_nullifier);
    attach_proof(s, msg);
    gate_d(s).publish_batch(entries);
    let hub = IVaultHubDispatcher { contract_address: s.hub };
    assert!(
        hub
            .is_requested(
                sol_wallet, 1, 0x2bd2a2e7348824f71baf53f7046ae8635725bcd795b1263f7119fef203455d85
            )
    );
    assert!(hub.is_requested(btc_wallet, 0, *entries[2].payload_hash));
}

// ---------------------------------------------------------------- L1 finality (phase 7)

fn custom_request(
    s: Setup, role: Role, policy: GatePolicy, tx: Eip1559Tx, note: BudgetNote, new_salt: felt252,
) -> RoleRequest {
    let inner = role_inner(
        role.key.public_key,
        gate_policy_commitment(@policy),
        role.wallet_secret,
        role.role_secret,
        role.epoch,
    );
    let leaf = role_leaf(role.vault.into(), inner);
    let (r, sig_s) = role
        .key
        .sign(role_request_hash(starknet::get_tx_info().chain_id, s.gate, leaf, signing_hash(@tx)))
        .unwrap();
    RoleRequest {
        role: opening(s, role),
        payload: RolePayload::Evm(tx),
        policy,
        permission: array![].span(),
        witness: BudgetWitness { note, new_salt },
        state_blocks: array![].span(),
        r,
        s: sig_s,
    }
}

#[test]
fn test_large_payments_wait_for_l1_finality() {
    let s = setup();
    let mut final_policy = policy('final-salt');
    final_policy.final_above = 6 * USDC;
    let role = new_role(s.gate, s.vault_a, 'ALICE', 'final', 3);
    let inner = role_inner(
        role.key.public_key,
        gate_policy_commitment(@final_policy),
        role.wallet_secret,
        role.role_secret,
        role.epoch,
    );
    let mut calldata = array![];
    inner.serialize(ref calldata);
    role_note_commitment(s.gate, role.role_secret, 0, @first_note(role)).serialize(ref calldata);
    gate_call(s, role, selector!("register_role"), calldata);
    let small = transfer(1, supplier(), 5 * USDC);
    let large = transfer(2, supplier(), 7 * USDC);
    let after = BudgetNote { window_start: NOW, spent: 5 * USDC + FEE, salt: 'f1' };
    let (msg, entries) = prove(
        s,
        array![
            custom_request(s, role, final_policy, small, first_note(role), 'f1'),
            custom_request(s, role, final_policy, large.clone(), after, 'f2'),
        ],
    );
    assert!(!*entries[0].final_l1);
    assert!(*entries[1].final_l1);
    let mut spy = spy_events();
    attach_proof(s, msg);
    gate_d(s).publish_batch(entries);
    let wallet = wallet_of(role, BASE);
    spy
        .assert_emitted(
            @array![
                (
                    s.hub,
                    VaultHub::Event::SignRequestedFinal(
                        VaultHub::SignRequestedFinal {
                            path_id: wallet, domain: 0, payload_hash: signing_hash(@large),
                        },
                    ),
                ),
            ],
        );
    assert!(
        IVaultHubDispatcher { contract_address: s.hub }
            .is_requested(wallet, 0, signing_hash(@large))
    );
}

// ---------------------------------------------------------------- role property proofs (phase 7)

fn role_property_calls(
    s: Setup, role: Role, policy: GatePolicy, challenge: felt252, properties: Span<(u8, felt252)>,
) -> Array<Call> {
    let mut calldata = array![];
    opening(s, role).serialize(ref calldata);
    policy.serialize(ref calldata);
    challenge.serialize(ref calldata);
    properties.serialize(ref calldata);
    array![
        Call {
            to: s.gate, selector: selector!("prove_role_properties"), calldata: calldata.span()
        },
    ]
}

#[test]
fn test_an_auditor_gets_an_agents_caps_proven() {
    let s = setup();
    let role = s.r1;
    let properties = array![
        (euthyna_starknet::shared_gate::RPROP_BUDGET_LTE, (15 * USDC).try_into().unwrap()),
        (euthyna_starknet::shared_gate::RPROP_EXPIRES_BEFORE, (NOW + 30 * DAY).into()),
    ]
        .span();
    let calls = role_property_calls(s, role, policy(role.policy_salt), 'audit', properties);
    let mut spy = spy_messages_to_l1();
    zero_fees(s.gate);
    IVirtualBatchAccountDispatcher { contract_address: s.gate }.__execute__(calls);
    let messages = spy.get_messages().messages;
    let (_, message) = messages.at(0);
    let payload = message.payload.span();
    let tag = euthyna_starknet::shared_gate::role_disclosure_tag(
        role.vault.into(), role.key.public_key, 'audit',
    );
    assert_eq!(*payload[2], tag);
    assert!(!contains(payload, role.vault.into()) && !contains(payload, role.key.public_key));
    attach_proof(s, message_hash(s.gate, payload));
    gate_d(s).attest_role_properties(tag, NOW, properties);
    let statement = core::poseidon::poseidon_hash_span(
        euthyna_starknet::shared_gate::role_properties_body(tag, NOW, properties).span(),
    );
    assert_eq!(gate_d(s).role_attested_at(statement), BLOCK);
    // A tighter cap than the real one cannot be proven.
    let lie = array![
        (euthyna_starknet::shared_gate::RPROP_BUDGET_LTE, (14 * USDC).try_into().unwrap())
    ]
        .span();
    let calls = role_property_calls(s, role, policy(role.policy_salt), 'a', lie);
    assert_eq!(virtual_calls_error(s, calls), 'PROPERTY_FALSE');
    // Two chains: "only Base" is false.
    let only = array![(euthyna_starknet::shared_gate::RPROP_ONLY_CHAIN, BASE.into())].span();
    let calls = role_property_calls(s, role, policy(role.policy_salt), 'a', only);
    assert_eq!(virtual_calls_error(s, calls), 'PROPERTY_FALSE');
}
