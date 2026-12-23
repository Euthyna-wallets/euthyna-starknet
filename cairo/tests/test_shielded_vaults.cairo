// Shielded vaults: a multisig that is only a commitment. Owners' approvals, thresholds, admin
// delays and recovery are checked inside the proof; publications name no vault and no owner.
use core::num::traits::Zero;
use euthyna_starknet::eth_tx::{Eip1559Tx, signing_hash};
use euthyna_starknet::gate_policy::{
    BudgetRule, ChainRule, GatePolicy, PriceRule, gate_policy_commitment,
};
use euthyna_starknet::role_gate::{BudgetNote, BudgetWitness};
use euthyna_starknet::role_tree::{ROLE_TREE_DEPTH, role_inner, role_leaf, wallet_path};
use euthyna_starknet::shared_gate::{
    BatchEntry, ISharedGateDispatcher, ISharedGateDispatcherTrait, ISharedGateSafeDispatcher,
    ISharedGateSafeDispatcherTrait, IVirtualBatchAccountDispatcher,
    IVirtualBatchAccountDispatcherTrait, RoleOpening, RoleRequest, role_request_hash,
};
use euthyna_starknet::shielded_vaults::{
    Approval, IShieldedVaultsDispatcher, IShieldedVaultsDispatcherTrait,
    IShieldedVaultsSafeDispatcher, IShieldedVaultsSafeDispatcherTrait,
    IVirtualShieldedAccountDispatcher, IVirtualShieldedAccountDispatcherTrait,
    IVirtualShieldedAccountSafeDispatcher, IVirtualShieldedAccountSafeDispatcherTrait,
    PROPERTY_TAG, PROP_ADMIN_DELAY_GTE, PROP_IS_GUARDIAN, PROP_IS_OWNER, PROP_NO_PENDING,
    PROP_OWNERS_LTE, PROP_RECOVERY_DELAY_GTE, PROP_THRESHOLD_GTE, ShieldedAction, ShieldedEntry,
    ShieldedRequest, VaultConfig, VaultState, action_hash, approval_digest, config_hash,
    disclosure_tag, first_state as first_state_of, leaf_owner_tag, owner_hash, property_statement,
    recovery_hash, state_commitment, state_nullifier, vault_id,
};
use euthyna_starknet::vault::{OWNER_ETHEREUM, Owner, eth_personal_sign_hash};
use euthyna_starknet::vault_hub::{
    IVaultHubDispatcher, IVaultHubDispatcherTrait, IVaultHubSafeDispatcher,
    IVaultHubSafeDispatcherTrait, VaultHub,
};
use euthyna_starknet::virtual_os::{ProofFacts, VIRTUAL_SNOS, VIRTUAL_SNOS0, message_hash};
use snforge_std::signature::secp256k1_curve::{
    Secp256k1CurveKeyPair, Secp256k1CurveKeyPairImpl, Secp256k1CurveSignerImpl,
};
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
use starknet::eth_signature::public_key_point_to_eth_address;
use starknet::secp256_trait::signature_from_vrs;
use starknet::{ContractAddress, EthAddress, ResourcesBounds};

const NOW: u64 = 1_800_000_000;
const BLOCK: u64 = 1000;
const VALIDITY: u64 = 450;
const ROOTS: u64 = 120;
const DAY: u64 = 86400;
const BASE: u64 = 8453;
const SEED: felt252 = 'id-seed';
const WALLET: felt252 = 'wallet-secret';

#[derive(Drop, Copy)]
struct Setup {
    hub: ContractAddress,
    gate: ContractAddress,
    vaults: ContractAddress,
    alice: Secp256k1CurveKeyPair,
    bob: Secp256k1CurveKeyPair,
    carol: Secp256k1CurveKeyPair,
    guardian: Secp256k1CurveKeyPair,
    dave: Secp256k1CurveKeyPair,
}

fn key(secret: u256) -> Secp256k1CurveKeyPair {
    KeyPairTrait::<u256, starknet::secp256k1::Secp256k1Point>::from_secret_key(secret)
}

fn owner(key: Secp256k1CurveKeyPair) -> Owner {
    let address: EthAddress = public_key_point_to_eth_address(key.public_key);
    Owner { kind: OWNER_ETHEREUM, id: address.into() }
}

fn eth_signature(key: Secp256k1CurveKeyPair, digest: felt252) -> Span<felt252> {
    let hash = eth_personal_sign_hash(digest.into());
    let (r, sig_s) = key.sign(hash).unwrap();
    let address = public_key_point_to_eth_address(key.public_key);
    let y_parity: felt252 = if starknet::eth_signature::is_eth_signature_valid(
        hash, signature_from_vrs(27, r, sig_s), address,
    )
        .is_ok() {
        0
    } else {
        1
    };
    array![r.low.into(), r.high.into(), sig_s.low.into(), sig_s.high.into(), y_parity].span()
}

fn config(s: Setup) -> VaultConfig {
    VaultConfig {
        owners: array![owner(s.alice), owner(s.bob), owner(s.carol)].span(),
        threshold: 2,
        guardians: array![owner(s.guardian)].span(),
        guardian_threshold: 1,
        admin_delay: 2 * DAY,
        recovery_delay: 7 * DAY,
    }
}

fn first_state(s: Setup) -> VaultState {
    first_state_of(SEED, config(s))
}

fn id_of(s: Setup) -> felt252 {
    vault_id(SEED, @config(s))
}

fn setup() -> Setup {
    start_cheat_block_timestamp_global(NOW);
    start_cheat_block_number_global(BLOCK);
    let (hub, _) = declare("VaultHub")
        .unwrap()
        .contract_class()
        .deploy(
            @array![
                (*declare("EuthynaVault").unwrap().contract_class().class_hash).into(),
                (*declare("SharedGate").unwrap().contract_class().class_hash).into(),
                (*declare("ShieldedVaults").unwrap().contract_class().class_hash).into(),
                VALIDITY.into(), ROOTS.into(), 0, 0,
            ],
        )
        .unwrap();
    let hub_d = IVaultHubDispatcher { contract_address: hub };
    let s = Setup {
        hub,
        gate: hub_d.get_shared_gate(),
        vaults: hub_d.get_shielded_vaults(),
        alice: key(0xa11ce),
        bob: key(0xb0b),
        carol: key(0xca201),
        guardian: key(0x6a2d),
        dave: key(0xda7e),
    };
    vaults_d(s).create(state_commitment(@first_state(s)), array!['encrypted'].span());
    s
}

fn vaults_d(s: Setup) -> IShieldedVaultsDispatcher {
    IShieldedVaultsDispatcher { contract_address: s.vaults }
}

fn vaults_safe(s: Setup) -> IShieldedVaultsSafeDispatcher {
    IShieldedVaultsSafeDispatcher { contract_address: s.vaults }
}

fn digest(s: Setup, state: @VaultState, action: @ShieldedAction) -> felt252 {
    approval_digest(
        starknet::get_tx_info().chain_id, s.vaults, state_commitment(state), action_hash(action),
    )
}

/// `signers` approve `action` on `state`. `blob`: names the encrypted state published with it.
fn request(
    s: Setup,
    state: VaultState,
    action: ShieldedAction,
    signers: Array<Secp256k1CurveKeyPair>,
    blob: felt252,
) -> ShieldedRequest {
    let d = digest(s, @state, @action);
    let mut approvals = array![];
    for k in signers {
        approvals.append(Approval { signer: owner(k), signature: eth_signature(k, d) });
    }
    ShieldedRequest { state, action, approvals: approvals.span(), blob_hash: blob_hash(blob) }
}

fn blob(salt: felt252) -> Span<felt252> {
    array!['encrypted', salt].span()
}

fn blob_hash(salt: felt252) -> felt252 {
    core::poseidon::poseidon_hash_span(blob(salt))
}

fn zero_fees(contract: ContractAddress) {
    cheat_resource_bounds(
        contract,
        array![ResourcesBounds { resource: 0, max_amount: 0, max_price_per_unit: 0 }].span(),
        CheatSpan::TargetCalls(1),
    );
    cheat_caller_address(contract, Zero::zero(), CheatSpan::TargetCalls(1));
}

fn calls(s: Setup, requests: Array<ShieldedRequest>) -> Array<Call> {
    let mut calldata = array![];
    requests.span().serialize(ref calldata);
    array![
        Call { to: s.vaults, selector: selector!("authorize_actions"), calldata: calldata.span() },
    ]
}

/// Proves the actions; returns the message hash, its body and the entries.
fn prove_full(
    s: Setup, requests: Array<ShieldedRequest>,
) -> (felt252, Span<felt252>, Span<ShieldedEntry>) {
    let mut spy = spy_messages_to_l1();
    zero_fees(s.vaults);
    IVirtualShieldedAccountDispatcher { contract_address: s.vaults }
        .__execute__(calls(s, requests));
    let messages = spy.get_messages().messages;
    assert_eq!(messages.len(), 1);
    let (_, message) = messages.at(0);
    let payload = message.payload.span();
    let mut body = payload.slice(3, payload.len() - 3);
    let mut entries = array![];
    while !body.is_empty() {
        let mut fields = array![];
        let mut k = 0;
        while k != 10 {
            fields.append(*body.pop_front().unwrap());
            k += 1;
        }
        let f = fields.span();
        entries
            .append(
                ShieldedEntry {
                    nullifier: *f[0],
                    new_commitment: *f[1],
                    effect: *f[2],
                    a: *f[3],
                    b: *f[4],
                    c: *f[5],
                    d: *f[6],
                    hash_low: *f[7],
                    hash_high: *f[8],
                    blob_hash: *f[9],
                },
            );
    }
    (message_hash(s.vaults, payload), payload, entries.span())
}

fn prove(s: Setup, requests: Array<ShieldedRequest>) -> (felt252, Span<ShieldedEntry>) {
    let (msg, _, entries) = prove_full(s, requests);
    (msg, entries)
}

#[feature("safe_dispatcher")]
fn proving_error(s: Setup, requests: Array<ShieldedRequest>) -> felt252 {
    zero_fees(s.vaults);
    let err = IVirtualShieldedAccountSafeDispatcher { contract_address: s.vaults }
        .__execute__(calls(s, requests))
        .unwrap_err();
    *err.at(0)
}

fn attach(contract: ContractAddress, msg: felt252) {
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
    cheat_proof_facts(contract, out.span(), CheatSpan::TargetCalls(1));
}

fn blobs_of(salts: Array<felt252>) -> Span<Span<felt252>> {
    let mut out = array![];
    for salt in salts {
        out.append(blob(salt));
    }
    out.span()
}

/// Proves and publishes one action; returns the next state (what waits or changes is up to the
/// caller).
fn act(
    s: Setup,
    state: VaultState,
    action: ShieldedAction,
    signers: Array<Secp256k1CurveKeyPair>,
    blob: felt252,
) -> VaultState {
    let (msg, entries) = prove(s, array![request(s, state, action, signers, blob)]);
    attach(s.vaults, msg);
    vaults_d(s).publish_batch(entries, blobs_of(array![blob]));
    let mut next = state;
    next.nonce += 1;
    next
}

fn hash_bytes(value: u256) -> ByteArray {
    let mut out: ByteArray = Default::default();
    out.append_word(value.high.into(), 16);
    out.append_word(value.low.into(), 16);
    out
}

fn sign_foreign(hash: u256) -> ShieldedAction {
    ShieldedAction::SignForeign((WALLET, 0, BASE.into(), hash_bytes(hash)))
}

fn contains(haystack: Span<felt252>, needle: felt252) -> bool {
    for item in haystack {
        if *item == needle {
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------- signing

#[test]
fn test_two_owners_sign_and_nothing_public_names_the_vault() {
    let s = setup();
    let state = first_state(s);
    let (msg, body, entries) = prove_full(
        s, array![request(s, state, sign_foreign(0x77), array![s.alice, s.bob], 's1')],
    );
    let mut events = spy_events();
    attach(s.vaults, msg);
    vaults_d(s).publish_batch(entries, blobs_of(array!['s1']));
    let path = wallet_path(id_of(s), WALLET, 0, BASE.into());
    events
        .assert_emitted(
            @array![
                (
                    s.hub,
                    VaultHub::Event::SignRequested(
                        VaultHub::SignRequested { path_id: path, domain: 0, payload_hash: 0x77 },
                    ),
                ),
            ],
        );
    assert!(IVaultHubDispatcher { contract_address: s.hub }.is_requested(path, 0, 0x77));
    // The attacker's view: proven message, publication calldata, events.
    let mut public: Array<felt252> = array![];
    public.append_span(body);
    entries.serialize(ref public);
    for (_, event) in events.get_events().events {
        public.append_span(event.keys.span());
        public.append_span(event.data.span());
    }
    let public = public.span();
    for k in array![s.alice, s.bob, s.carol, s.guardian] {
        assert!(!contains(public, owner(k).id));
    }
    assert!(!contains(public, SEED));
    assert!(!contains(public, id_of(s)));
    assert!(!contains(public, WALLET));
    assert!(!contains(public, state_commitment(@state)));
    assert!(!contains(public, config_hash(@config(s))));
    // The old state is spent, the new one is known.
    assert!(vaults_d(s).is_spent(state_nullifier(SEED, id_of(s), 0)));
    let mut next = state;
    next.nonce = 1;
    assert!(vaults_d(s).is_state(state_commitment(@next)));
}

#[test]
fn test_threshold_and_signers_are_checked_in_the_proof() {
    let s = setup();
    let state = first_state(s);
    let one = array![request(s, state, sign_foreign(1), array![s.alice], 's1')];
    assert_eq!(proving_error(s, one), 'THRESHOLD_NOT_MET');
    let stranger = array![request(s, state, sign_foreign(1), array![s.alice, s.dave], 's1')];
    assert_eq!(proving_error(s, stranger), 'NOT_A_SIGNER');
    let twice = array![request(s, state, sign_foreign(1), array![s.alice, s.alice], 's1')];
    assert_eq!(proving_error(s, twice), 'DUPLICATE_SIGNER');
    // An approval of another action does not count.
    let mut other = request(s, state, sign_foreign(1), array![s.alice, s.bob], 's1');
    other.action = sign_foreign(2);
    assert_eq!(proving_error(s, array![other]), 'INVALID_SIGNATURE');
    // Guardians do not sign for the owners.
    let guardian = array![request(s, state, sign_foreign(1), array![s.alice, s.guardian], 's1')];
    assert_eq!(proving_error(s, guardian), 'NOT_A_SIGNER');
}

#[test]
#[feature("safe_dispatcher")]
fn test_a_state_is_spent_once_and_approvals_die_with_it() {
    let s = setup();
    let state = first_state(s);
    let (msg, entries) = prove(
        s, array![request(s, state, sign_foreign(1), array![s.alice, s.bob], 's1')],
    );
    let (msg2, entries2) = prove(
        s, array![request(s, state, sign_foreign(2), array![s.alice, s.bob], 's2')],
    );
    attach(s.vaults, msg);
    vaults_d(s).publish_batch(entries, blobs_of(array!['s1']));
    // A second action proven on the same state: refused.
    attach(s.vaults, msg2);
    let err = vaults_safe(s).publish_batch(entries2, blobs_of(array!['s2'])).unwrap_err();
    assert_eq!(*err.at(0), 'STATE_SPENT');
    // Approvals of the old state do not move to the new one.
    let mut next = state;
    next.nonce = 1;
    let mut stale = request(s, state, sign_foreign(3), array![s.alice, s.bob], 's3');
    stale.state = next;
    assert_eq!(proving_error(s, array![stale]), 'INVALID_SIGNATURE');
}

#[test]
fn test_a_batch_chains_actions_of_one_vault() {
    let s = setup();
    let state = first_state(s);
    let mut next = state;
    next.nonce = 1;
    let (msg, entries) = prove(
        s,
        array![
            request(s, state, sign_foreign(1), array![s.alice, s.bob], 's1'),
            request(s, next, sign_foreign(2), array![s.bob, s.carol], 's2'),
        ],
    );
    attach(s.vaults, msg);
    vaults_d(s).publish_batch(entries, blobs_of(array!['s1', 's2']));
    let hub = IVaultHubDispatcher { contract_address: s.hub };
    assert!(hub.is_requested(wallet_path(id_of(s), WALLET, 0, BASE.into()), 0, 2));
}

#[test]
#[feature("safe_dispatcher")]
fn test_the_blob_is_the_proven_one() {
    let s = setup();
    let (msg, entries) = prove(
        s, array![request(s, first_state(s), sign_foreign(1), array![s.alice, s.bob], 's1')],
    );
    attach(s.vaults, msg);
    let err = vaults_safe(s).publish_batch(entries, blobs_of(array!['other'])).unwrap_err();
    assert_eq!(*err.at(0), 'BAD_BLOB');
}

// ---------------------------------------------------------------- clear signing

fn typed_signature(key: Secp256k1CurveKeyPair, hash: u256) -> Span<felt252> {
    let (r, sig_s) = key.sign(hash).unwrap();
    let address = public_key_point_to_eth_address(key.public_key);
    let y_parity: felt252 = if starknet::eth_signature::is_eth_signature_valid(
        hash, signature_from_vrs(27, r, sig_s), address,
    )
        .is_ok() {
        0
    } else {
        1
    };
    array![r.low.into(), r.high.into(), sig_s.low.into(), sig_s.high.into(), y_parity, 1].span()
}

/// Approvals of `shown` as typed data, submitted with `action`.
fn typed_request(
    s: Setup,
    state: VaultState,
    action: ShieldedAction,
    shown: ShieldedAction,
    signers: Array<Secp256k1CurveKeyPair>,
) -> ShieldedRequest {
    let hash = euthyna_starknet::clear_signing::typed_approval(@shown, digest(s, @state, @action));
    let mut approvals = array![];
    for k in signers {
        approvals.append(Approval { signer: owner(k), signature: typed_signature(k, hash) });
    }
    ShieldedRequest { state, action, approvals: approvals.span(), blob_hash: blob_hash('b') }
}

fn pay(value: u256) -> ShieldedAction {
    let mut tx = native_transfer();
    tx.value = value;
    ShieldedAction::SignEvm((WALLET, tx))
}

#[test]
fn test_owners_approve_the_transaction_their_wallet_displays() {
    let s = setup();
    let state = first_state(s);
    let mut q = typed_request(s, state, pay(1000), pay(1000), array![s.alice]);
    // Bob signs the bare digest: both ways count.
    let mut approvals = array![*q.approvals[0]];
    approvals
        .append(
            Approval {
                signer: owner(s.bob), signature: eth_signature(s.bob, digest(s, @state, @pay(1000))),
            },
        );
    q.approvals = approvals.span();
    let (msg, entries) = prove(s, array![q]);
    attach(s.vaults, msg);
    vaults_d(s).publish_batch(entries, blobs_of(array!['b']));
    let mut tx = native_transfer();
    tx.value = 1000;
    assert!(
        IVaultHubDispatcher { contract_address: s.hub }
            .is_requested(wallet_path(id_of(s), WALLET, 0, BASE.into()), 0, signing_hash(@tx)),
    );
}

#[test]
fn test_a_wallet_that_displayed_something_else_approved_nothing() {
    let s = setup();
    let state = first_state(s);
    // The server shows 1 wei and submits 1000, with the digest of what it submits.
    let lie = typed_request(s, state, pay(1000), pay(1), array![s.alice, s.bob]);
    assert_eq!(proving_error(s, array![lie]), 'INVALID_SIGNATURE');
    // Or shows a harmless change of the account.
    let lie = typed_request(
        s, state, pay(1000), ShieldedAction::CancelRecovery, array![s.alice, s.bob],
    );
    assert_eq!(proving_error(s, array![lie]), 'INVALID_SIGNATURE');
}

#[test]
fn test_typed_and_bare_signatures_do_not_mix() {
    let s = setup();
    let state = first_state(s);
    // The signature of the typed data given as one of the digest.
    let mut q = typed_request(s, state, pay(1), pay(1), array![s.alice, s.bob]);
    let mut approvals = array![];
    for a in q.approvals {
        approvals.append(Approval { signer: *a.signer, signature: (*a.signature).slice(0, 5) });
    }
    q.approvals = approvals.span();
    assert_eq!(proving_error(s, array![q]), 'INVALID_SIGNATURE');
}

// ---------------------------------------------------------------- roles

fn agent_policy() -> GatePolicy {
    GatePolicy {
        expires_at: NOW + 30 * DAY,
        chains: array![ChainRule { id: BASE.into(), native: 0 }].span(),
        max_value: 1_000_000,
        max_gas_cost: 10_000_000_000_000_000,
        allowed_targets: array![0x2222222222222222222222222222222222222222.try_into().unwrap()]
            .span(),
        erc20_limits: array![].span(),
        erc20_recipients: array![].span(),
        budget: BudgetRule { period: 0, limit: 0 },
        prices: array![PriceRule { pair: 0, reference: 3_000_000_000_000_000_000_000 }].span(),
        conditions: array![].span(),
        permissions_root: 0,
        permissions_depth: 0,
        self_address: 0.try_into().unwrap(),
        final_above: 0,
        salt: 'policy-salt',
    }
}

fn native_transfer() -> Eip1559Tx {
    Eip1559Tx {
        chain_id: BASE,
        nonce: 0,
        max_priority_fee_per_gas: 1_000_000,
        max_fee_per_gas: 1_000_000_000,
        gas_limit: 21000,
        to: 0x2222222222222222222222222222222222222222.try_into().unwrap(),
        value: 1000,
        data: Default::default(),
    }
}

#[test]
#[feature("safe_dispatcher")]
fn test_a_shielded_vault_hires_an_agent_that_pays_from_its_wallet() {
    let s = setup();
    let agent: StarkCurveKeyPair = KeyPairTrait::from_secret_key('agent');
    let inner = role_inner(
        agent.public_key, gate_policy_commitment(@agent_policy()), WALLET, 'role-secret', 0,
    );
    let state = act(
        s,
        first_state(s),
        ShieldedAction::RegisterRole((inner, 0, 'owner-salt')),
        array![s.alice, s.carol],
        's1',
    );
    let gate = ISharedGateDispatcher { contract_address: s.gate };
    let id = id_of(s);
    assert_eq!(gate.get_node(0, 0), role_leaf(id, inner));
    assert_eq!(gate.get_leaf_owner_tag(0), leaf_owner_tag(id, 'owner-salt'));
    assert_eq!(gate.get_leaf_vault(0), s.vaults);
    // The agent pays through the shared gate, from the vault's wallet.
    let mut siblings = array![];
    let mut position: u64 = 0;
    let mut level = 0;
    while level != ROLE_TREE_DEPTH {
        siblings.append(gate.get_node(level, position ^ 1));
        position /= 2;
        level += 1;
    }
    let tx = native_transfer();
    let leaf = role_leaf(id, inner);
    let (r, sig_s) = agent
        .sign(role_request_hash(starknet::get_tx_info().chain_id, s.gate, leaf, signing_hash(@tx)))
        .unwrap();
    let role_request = RoleRequest {
        role: RoleOpening {
            vault: id,
            public_key: agent.public_key,
            wallet_secret: WALLET,
            role_secret: 'role-secret',
            epoch: 0,
            index: 0,
            siblings: siblings.span(),
        },
        payload: euthyna_starknet::payloads::RolePayload::Evm(tx.clone()),
        policy: agent_policy(),
        permission: array![].span(),
        witness: BudgetWitness {
            note: BudgetNote { window_start: 0, spent: 0, salt: 0 }, new_salt: 0,
        },
        state_blocks: array![].span(),
        r,
        s: sig_s,
    };
    let mut spy = spy_messages_to_l1();
    let mut calldata = array![];
    array![role_request].span().serialize(ref calldata);
    let no_dummies: Array<euthyna_starknet::shared_gate::DummyRequest> = array![];
    no_dummies.span().serialize(ref calldata);
    array![false].span().serialize(ref calldata);
    zero_fees(s.gate);
    IVirtualBatchAccountDispatcher { contract_address: s.gate }
        .__execute__(
            array![
                Call {
                    to: s.gate, selector: selector!("authorize_batch"), calldata: calldata.span(),
                },
            ],
        );
    let messages = spy.get_messages().messages;
    let (_, message) = messages.at(0);
    let payload = message.payload.span();
    let wallet = wallet_path(id, WALLET, 0, BASE.into());
    assert_eq!(*payload[4], wallet); // [class, TAG, n, root, path, ...]
    attach(s.gate, message_hash(s.gate, payload));
    gate
        .publish_batch(
            array![
                BatchEntry {
                    root: *payload[3],
                    path_id: wallet,
                    domain: 0,
                    chain: BASE.into(),
                    payload_hash: signing_hash(@tx),
                    budget_nullifier: *payload[9],
                    new_budget_note: *payload[10],
                    final_l1: false,
                },
            ]
                .span(),
        );
    assert!(
        IVaultHubDispatcher { contract_address: s.hub }.is_requested(wallet, 0, signing_hash(@tx)),
    );
    // The owners revoke it; another salt cannot.
    let wrong = ShieldedAction::SetRole((0, 'other-salt', 0, 0));
    let (msg, entries) = prove(s, array![request(s, state, wrong, array![s.alice, s.bob], 's2')]);
    attach(s.vaults, msg);
    let err = vaults_safe(s).publish_batch(entries, blobs_of(array!['s2'])).unwrap_err();
    assert_eq!(*err.at(0), 'BAD_OWNER_TAG');
    act(s, state, ShieldedAction::SetRole((0, 'owner-salt', 0, 0)), array![s.alice, s.bob], 's2');
    assert_eq!(gate.get_node(0, 0), 0);
}

#[test]
#[feature("safe_dispatcher")]
fn test_only_the_shielded_vaults_reach_their_entry_points() {
    let s = setup();
    cheat_caller_address(s.gate, 'STRANGER'.try_into().unwrap(), CheatSpan::TargetCalls(1));
    let err = ISharedGateSafeDispatcher { contract_address: s.gate }
        .insert_shielded_role(1, 0, 1)
        .unwrap_err();
    assert_eq!(*err.at(0), 'NOT_SHIELDED_VAULTS');
    cheat_caller_address(s.hub, 'STRANGER'.try_into().unwrap(), CheatSpan::TargetCalls(1));
    let err = IVaultHubSafeDispatcher { contract_address: s.hub }
        .request_shielded_signature(1, 0, 1)
        .unwrap_err();
    assert_eq!(*err.at(0), 'NOT_SHIELDED_VAULTS');
}

// ---------------------------------------------------------------- owners, delays, recovery

fn dave_config(s: Setup) -> VaultConfig {
    VaultConfig {
        owners: array![owner(s.dave)].span(),
        threshold: 1,
        guardians: array![owner(s.guardian)].span(),
        guardian_threshold: 1,
        admin_delay: 2 * DAY,
        recovery_delay: 7 * DAY,
    }
}

/// `state` once `ProposeConfig(c)` is published now.
fn with_change(state: VaultState, c: VaultConfig) -> VaultState {
    let mut next = state;
    next.change = config_hash(@c);
    next.change_after = NOW + state.config.admin_delay;
    next
}

/// `state` once `ProposeRecovery((owners, threshold))` is published at `at`.
fn with_recovery(state: VaultState, owners: Span<Owner>, threshold: u32, at: u64) -> VaultState {
    let mut next = state;
    next.recovery = recovery_hash(owners, threshold);
    next.recovery_after = at + state.config.recovery_delay;
    next
}

#[test]
fn test_owners_change_after_the_admin_delay() {
    let s = setup();
    let new_config = dave_config(s);
    let state = act(
        s, first_state(s), ShieldedAction::ProposeConfig(new_config), array![s.alice, s.bob], 's1',
    );
    let pending = with_change(state, new_config);
    // Too early.
    let early = array![request(s, pending, ShieldedAction::ApplyConfig(new_config), array![], 's2')];
    assert_eq!(proving_error(s, early), 'DELAY_NOT_ELAPSED');
    // Another configuration than the proposed one.
    start_cheat_block_timestamp_global(NOW + 2 * DAY);
    let other = array![request(s, pending, ShieldedAction::ApplyConfig(config(s)), array![], 's2')];
    assert_eq!(proving_error(s, other), 'PENDING_MISMATCH');
    // After the delay anyone holding the state applies it: Dave alone signs now.
    let applied = act(s, pending, ShieldedAction::ApplyConfig(new_config), array![], 's2');
    let mut now_dave = applied;
    now_dave.config = new_config;
    now_dave.change = 0;
    now_dave.change_after = 0;
    let after = act(s, now_dave, sign_foreign(5), array![s.dave], 's3');
    let old = array![request(s, after, sign_foreign(6), array![s.alice, s.bob], 's4')];
    assert_eq!(proving_error(s, old), 'NOT_A_SIGNER');
    // The wallets did not move: same id.
    assert_eq!(after.id, id_of(s));
}

#[test]
fn test_the_owners_drop_or_replace_their_change() {
    let s = setup();
    let c = dave_config(s);
    let state = act(s, first_state(s), ShieldedAction::ProposeConfig(c), array![s.alice, s.bob], '1');
    let pending = with_change(state, c);
    // Another change replaces it (its own delay).
    let mut c2 = config(s);
    c2.threshold = 3;
    let replaced = act(s, pending, ShieldedAction::ProposeConfig(c2), array![s.alice, s.bob], '2');
    let pending = with_change(replaced, c2);
    start_cheat_block_timestamp_global(NOW + 2 * DAY);
    let gone = array![request(s, pending, ShieldedAction::ApplyConfig(c), array![], '3')];
    assert_eq!(proving_error(s, gone), 'PENDING_MISMATCH');
    // Dropped: nothing left to apply, and nothing more to cancel.
    let mut clear = act(s, pending, ShieldedAction::CancelChange, array![s.alice, s.carol], '3');
    clear.change = 0;
    clear.change_after = 0;
    let nothing = array![request(s, clear, ShieldedAction::ApplyConfig(c2), array![], '4')];
    assert_eq!(proving_error(s, nothing), 'NOTHING_PENDING');
    let nothing = array![
        request(s, clear, ShieldedAction::CancelChange, array![s.alice, s.carol], '4'),
    ];
    assert_eq!(proving_error(s, nothing), 'NOTHING_PENDING');
}

#[test]
fn test_guardians_recover_unless_the_owners_cancel() {
    let s = setup();
    let new_owners = array![owner(s.dave)].span();
    let recovery = ShieldedAction::ProposeRecovery((new_owners, 1));
    // Owners cannot use the guardians' path.
    let by_owners = array![request(s, first_state(s), recovery.clone(), array![s.alice], 's1')];
    assert_eq!(proving_error(s, by_owners), 'NOT_A_SIGNER');
    let state = act(s, first_state(s), recovery.clone(), array![s.guardian], 's1');
    let pending = with_recovery(state, new_owners, 1, NOW);
    // The owners cancel it: nothing pending, the old owners keep the vault.
    let mut cleared = act(
        s, pending, ShieldedAction::CancelRecovery, array![s.alice, s.carol], 's2',
    );
    cleared.recovery = 0;
    cleared.recovery_after = 0;
    let apply = ShieldedAction::ApplyRecovery((new_owners, 1));
    let nothing = array![request(s, cleared, apply.clone(), array![], 's3')];
    assert_eq!(proving_error(s, nothing), 'NOTHING_PENDING');
    // A second recovery runs its delay: Dave owns the vault, the guardians stay.
    let again = act(s, cleared, recovery, array![s.guardian], 's3');
    let pending = with_recovery(again, new_owners, 1, NOW);
    let early = array![request(s, pending, apply.clone(), array![], 's4')];
    assert_eq!(proving_error(s, early), 'DELAY_NOT_ELAPSED');
    start_cheat_block_timestamp_global(NOW + 7 * DAY);
    let mut dave_owns = act(s, pending, apply, array![], 's4');
    dave_owns.config.owners = new_owners;
    dave_owns.config.threshold = 1;
    dave_owns.recovery = 0;
    dave_owns.recovery_after = 0;
    act(s, dave_owns, sign_foreign(9), array![s.dave], 's5');
}

#[test]
fn test_guardians_correct_their_recovery() {
    let s = setup();
    let wrong = array![owner(s.carol)].span();
    let right = array![owner(s.dave)].span();
    let state = act(
        s, first_state(s), ShieldedAction::ProposeRecovery((wrong, 1)), array![s.guardian], '1',
    );
    let pending = with_recovery(state, wrong, 1, NOW);
    // Two days later: other owners, and the whole delay again.
    start_cheat_block_timestamp_global(NOW + 2 * DAY);
    let state = act(
        s, pending, ShieldedAction::ProposeRecovery((right, 1)), array![s.guardian], '2',
    );
    let pending = with_recovery(state, right, 1, NOW + 2 * DAY);
    start_cheat_block_timestamp_global(NOW + 8 * DAY);
    let apply = ShieldedAction::ApplyRecovery((right, 1));
    let early = array![request(s, pending, apply.clone(), array![], '3')];
    assert_eq!(proving_error(s, early), 'DELAY_NOT_ELAPSED');
    start_cheat_block_timestamp_global(NOW + 9 * DAY);
    act(s, pending, apply, array![], '3');
}

#[test]
fn test_a_recovery_drops_what_the_former_owners_had_asked() {
    let s = setup();
    let c = dave_config(s);
    let new_owners = array![owner(s.bob)].span();
    let state = act(s, first_state(s), ShieldedAction::ProposeConfig(c), array![s.alice, s.bob], '1');
    let state = act(
        s,
        with_change(state, c),
        ShieldedAction::ProposeRecovery((new_owners, 1)),
        array![s.guardian],
        '2',
    );
    // Both wait.
    let pending = with_recovery(state, new_owners, 1, NOW);
    start_cheat_block_timestamp_global(NOW + 7 * DAY);
    let mut bobs = act(s, pending, ShieldedAction::ApplyRecovery((new_owners, 1)), array![], '3');
    bobs.config.owners = new_owners;
    bobs.config.threshold = 1;
    bobs.recovery = 0;
    bobs.recovery_after = 0;
    bobs.change = 0;
    bobs.change_after = 0;
    let old = array![request(s, bobs, ShieldedAction::ApplyConfig(c), array![], '4')];
    assert_eq!(proving_error(s, old), 'NOTHING_PENDING');
}

#[test]
fn test_configurations_that_cannot_work_are_refused() {
    let s = setup();
    let by = || array![s.alice, s.bob];
    let refused = |c: VaultConfig| proving_error(
        s, array![request(s, first_state(s), ShieldedAction::ProposeConfig(c), by(), 'x')],
    );
    let mut c = config(s);
    c.threshold = 4; // of 3
    assert_eq!(refused(c), 'BAD_CONFIG');
    let mut c = config(s);
    c.owners = array![owner(s.alice), owner(s.alice)].span();
    assert_eq!(refused(c), 'BAD_CONFIG');
    let mut c = config(s);
    c.owners = array![Owner { kind: 9, id: 1 }, owner(s.alice)].span(); // no such kind of key
    assert_eq!(refused(c), 'BAD_CONFIG');
    let mut c = config(s);
    c.admin_delay = 50 * 365 * DAY; // could not be undone
    assert_eq!(refused(c), 'BAD_CONFIG');
}

// ---------------------------------------------------------------- property proofs (phase 7)

fn property_calls(
    s: Setup, state: VaultState, challenge: felt252, properties: Span<(u8, felt252)>,
) -> Array<Call> {
    let mut calldata = array![];
    state.serialize(ref calldata);
    challenge.serialize(ref calldata);
    properties.serialize(ref calldata);
    array![
        Call { to: s.vaults, selector: selector!("prove_properties"), calldata: calldata.span() }
    ]
}

#[feature("safe_dispatcher")]
fn property_error(
    s: Setup, state: VaultState, challenge: felt252, properties: Span<(u8, felt252)>,
) -> felt252 {
    zero_fees(s.vaults);
    let err = IVirtualShieldedAccountSafeDispatcher { contract_address: s.vaults }
        .__execute__(property_calls(s, state, challenge, properties))
        .unwrap_err();
    *err.at(0)
}

#[test]
fn test_an_auditor_gets_proven_properties_and_nothing_else() {
    let s = setup();
    let state = first_state(s);
    let properties = array![
        (PROP_THRESHOLD_GTE, 2), (PROP_OWNERS_LTE, 3), (PROP_ADMIN_DELAY_GTE, (2 * DAY).into()),
        (PROP_RECOVERY_DELAY_GTE, (7 * DAY).into()),
        (PROP_IS_GUARDIAN, owner_hash(@owner(s.guardian))), (PROP_NO_PENDING, 0),
    ]
        .span();
    let mut spy = spy_messages_to_l1();
    zero_fees(s.vaults);
    IVirtualShieldedAccountDispatcher { contract_address: s.vaults }
        .__execute__(property_calls(s, state, 'audit-1', properties));
    let messages = spy.get_messages().messages;
    let (_, message) = messages.at(0);
    let payload = message.payload.span();
    let tag = disclosure_tag(id_of(s), 'audit-1');
    assert_eq!(*payload[1], PROPERTY_TAG);
    assert_eq!(*payload[2], tag);
    // Nothing else about the vault: no owner, no seed, no id.
    for o in config(s).owners {
        assert!(!contains(payload, *o.id));
    }
    assert!(!contains(payload, SEED) && !contains(payload, id_of(s)));
    attach(s.vaults, message_hash(s.vaults, payload));
    vaults_d(s).attest_properties(tag, NOW, properties);
    assert_eq!(vaults_d(s).attested_at(property_statement(tag, NOW, properties)), BLOCK);
    // Another challenge or another claim was never attested.
    assert_eq!(vaults_d(s).attested_at(property_statement(tag + 1, NOW, properties)), 0);
}

#[test]
fn test_false_properties_and_old_states_cannot_be_proven() {
    let s = setup();
    let state = first_state(s);
    assert_eq!(
        property_error(s, state, 'a', array![(PROP_THRESHOLD_GTE, 3)].span()), 'PROPERTY_FALSE',
    );
    assert_eq!(
        property_error(s, state, 'a', array![(PROP_IS_OWNER, owner_hash(@owner(s.dave)))].span()),
        'PROPERTY_FALSE',
    );
    let _ = act(s, state, sign_foreign(1), array![s.alice, s.bob], 's1');
    assert_eq!(
        property_error(s, state, 'a', array![(PROP_THRESHOLD_GTE, 2)].span()), 'STATE_SPENT',
    );
}

#[test]
#[feature("safe_dispatcher")]
fn test_a_hub_without_a_public_vault_class_creates_no_public_vault() {
    start_cheat_block_timestamp_global(NOW);
    let (hub, _) = declare("VaultHub")
        .unwrap()
        .contract_class()
        .deploy(
            @array![
                0, (*declare("SharedGate").unwrap().contract_class().class_hash).into(),
                (*declare("ShieldedVaults").unwrap().contract_class().class_hash).into(),
                VALIDITY.into(), ROOTS.into(), 0, 0,
            ],
        )
        .unwrap();
    let config = VaultConfig {
        owners: array![Owner { kind: OWNER_ETHEREUM, id: 1 }].span(),
        threshold: 1,
        guardians: array![].span(),
        guardian_threshold: 0,
        admin_delay: 0,
        recovery_delay: 0,
    };
    let err = IVaultHubSafeDispatcher { contract_address: hub }
        .create_vault(
            euthyna_starknet::vault::VaultConfig {
                owners: config.owners,
                threshold: 1,
                admin_delay: 0,
                guardians: array![].span(),
                guardian_threshold: 0,
                recovery_delay: 0,
            },
            'x',
        )
        .unwrap_err();
    assert_eq!(*err.at(0), 'PUBLIC_VAULTS_DISABLED');
    assert!(IVaultHubDispatcher { contract_address: hub }.get_shielded_vaults().is_non_zero());
}
