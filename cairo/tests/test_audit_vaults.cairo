// The attacks of the December 2026 audit (docs/AUDIT-2026-12.md), on the shielded vaults: each one
// worked before the fixes and must keep failing.
use core::num::traits::Zero;
use euthyna_starknet::role_tree::wallet_path;
use euthyna_starknet::shielded_vaults::{
    Approval, IShieldedVaultsDispatcher, IShieldedVaultsDispatcherTrait,
    IVirtualShieldedAccountDispatcher, IVirtualShieldedAccountDispatcherTrait,
    IVirtualShieldedAccountSafeDispatcher, IVirtualShieldedAccountSafeDispatcherTrait,
    PROP_IS_OWNER, ShieldedAction, ShieldedEntry, ShieldedRequest, VaultConfig, VaultState,
    action_hash, approval_digest, config_hash, first_state as first_state_of, owner_hash,
    recovery_hash, state_commitment, vault_id,
};
use euthyna_starknet::vault::{OWNER_ETHEREUM, Owner, eth_personal_sign_hash};
use euthyna_starknet::vault_hub::{IVaultHubDispatcher, IVaultHubDispatcherTrait};
use euthyna_starknet::virtual_os::{ProofFacts, VIRTUAL_SNOS, VIRTUAL_SNOS0, message_hash};
use snforge_std::signature::secp256k1_curve::{
    Secp256k1CurveKeyPair, Secp256k1CurveKeyPairImpl, Secp256k1CurveSignerImpl,
};
use snforge_std::signature::{KeyPairTrait, SignerTrait};
use snforge_std::{
    CheatSpan, ContractClassTrait, DeclareResultTrait, EventSpyTrait, MessageToL1SpyTrait,
    cheat_caller_address, cheat_proof_facts, cheat_resource_bounds, declare, spy_events,
    spy_messages_to_l1, start_cheat_block_number_global, start_cheat_block_timestamp_global,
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

// ---------------------------------------------------------------- C1: forged states

/// The victim's id and seed, the attacker as only owner.
fn forged(s: Setup, attacker: Secp256k1CurveKeyPair, nonce: u64) -> VaultState {
    let mut state = first_state(s);
    state.config = alone(attacker);
    state.nonce = nonce;
    state
}

fn alone(k: Secp256k1CurveKeyPair) -> VaultConfig {
    VaultConfig {
        owners: array![owner(k)].span(),
        threshold: 1,
        guardians: array![].span(),
        guardian_threshold: 0,
        admin_delay: 0,
        recovery_delay: 0,
    }
}

fn register(s: Setup, state: VaultState) {
    vaults_d(s).create(state_commitment(@state), array![].span());
}

#[test]
fn test_c1_one_owner_alone_cannot_forge_a_state() {
    let s = setup(); // alice, bob, carol: 2 of 3
    // A far nonce: registered by anyone, but it never came out of a proven action.
    let far = forged(s, s.carol, 1_000_000);
    register(s, far);
    let steal = array![request(s, far, sign_foreign(0xbad), array![s.carol], 'x')];
    assert_eq!(proving_error(s, steal), 'UNKNOWN_STATE');
    // The first nonce: the id is not the one this configuration gives.
    let first = forged(s, s.carol, 0);
    register(s, first);
    let steal = array![request(s, first, sign_foreign(0xbad), array![s.carol], 'x')];
    assert_eq!(proving_error(s, steal), 'NOT_A_FIRST_STATE');
}

#[test]
fn test_c1_a_first_state_carries_nothing_else() {
    let s = setup();
    // The true configuration, with a recovery to the attacker already due (it needs no approval).
    let mut state = first_state(s);
    state.recovery = recovery_hash(array![owner(s.dave)].span(), 1);
    state.recovery_after = 0;
    register(s, state);
    let grab = ShieldedAction::ApplyRecovery((array![owner(s.dave)].span(), 1));
    assert_eq!(
        proving_error(s, array![request(s, state, grab, array![], 'x')]), 'NOT_A_FIRST_STATE',
    );
}

#[test]
fn test_c1_the_same_seed_with_other_owners_is_another_vault() {
    let s = setup();
    // Whoever knows the seed can make a vault with it: its own.
    let mine = first_state_of(SEED, alone(s.dave));
    register(s, mine);
    act(s, mine, sign_foreign(0xbad), array![s.dave], 'x');
    let hub = IVaultHubDispatcher { contract_address: s.hub };
    assert!(!hub.is_requested(wallet_path(id_of(s), WALLET, 0, BASE.into()), 0, 0xbad));
    assert!(hub.is_requested(wallet_path(mine.id, WALLET, 0, BASE.into()), 0, 0xbad));
    // And it spends its own nonces: the victim still works.
    act(s, first_state(s), sign_foreign(0x2), array![s.alice, s.bob], 's1');
}

#[test]
fn test_c1_the_first_state_again_does_not_bring_former_owners_back() {
    let s = setup();
    act(s, first_state(s), sign_foreign(0x1), array![s.alice, s.bob], 's1');
    register(s, first_state(s));
    let again = array![request(s, first_state(s), sign_foreign(0x2), array![s.alice, s.bob], 'x')];
    assert_eq!(proving_error(s, again), 'STATE_SPENT');
}

#[test]
fn test_c1_properties_are_those_of_a_real_state() {
    let s = setup();
    let fake = forged(s, s.dave, 5);
    register(s, fake);
    let mut calldata = array![];
    fake.serialize(ref calldata);
    'audit'.serialize(ref calldata);
    array![(PROP_IS_OWNER, owner_hash(@owner(s.dave)))].span().serialize(ref calldata);
    zero_fees(s.vaults);
    #[feature("safe_dispatcher")]
    let err = IVirtualShieldedAccountSafeDispatcher { contract_address: s.vaults }
        .__execute__(
            array![
                Call {
                    to: s.vaults,
                    selector: selector!("prove_properties"),
                    calldata: calldata.span(),
                },
            ],
        )
        .unwrap_err();
    assert_eq!(*err.at(0), 'UNKNOWN_STATE');
}

// ---------------------------------------------------------------- H1: what the prover chooses

#[test]
fn test_h1_an_unreadable_blob_takes_nothing_from_the_owners() {
    let s = setup();
    let state = first_state(s);
    let mut r = request(s, state, sign_foreign(0x5), array![s.alice, s.bob], 's1');
    r.blob_hash = blob_hash('garbage');
    let (msg, entries) = prove(s, array![r]);
    attach(s.vaults, msg);
    vaults_d(s).publish_batch(entries, blobs_of(array!['garbage']));
    // The next state follows from what the owners have: they compute it, and act on it.
    let mut next = state;
    next.nonce = 1;
    assert!(vaults_d(s).is_state(state_commitment(@next)));
    act(s, next, sign_foreign(0x6), array![s.alice, s.bob], 's2');
}

#[test]
fn test_h1_publishing_a_first_state_early_does_not_block_it() {
    let s = setup();
    let state = first_state_of('another seed', alone(s.dave));
    // Someone copies the commitment and publishes it first, with a useless blob.
    register(s, state);
    let mut spy = spy_events();
    vaults_d(s).create(state_commitment(@state), blob('real'));
    // The real blob is published all the same.
    assert_eq!(spy.get_events().events.len(), 1);
    act(s, state, sign_foreign(1), array![s.dave], 's1');
}

// ---------------------------------------------------------------- H2, M1: recovery

#[test]
fn test_h2_an_impossible_recovery_is_refused_at_once() {
    let s = setup();
    let guardian = || array![s.guardian];
    // Two signatures from one owner; no owner; the same twice.
    for (owners, threshold) in array![
        (array![owner(s.dave)].span(), 2), (array![].span(), 1), (array![owner(s.dave)].span(), 0),
        (array![owner(s.dave), owner(s.dave)].span(), 1),
    ] {
        let bad = ShieldedAction::ProposeRecovery((owners, threshold));
        assert_eq!(
            proving_error(s, array![request(s, first_state(s), bad, guardian(), 'g')]),
            'BAD_CONFIG',
        );
    }
}

#[test]
fn test_m1_guardians_cannot_stop_the_change_that_removes_them() {
    let s = setup();
    let mut c = config(s);
    c.guardians = array![].span();
    c.guardian_threshold = 0;
    let mut state = act(
        s, first_state(s), ShieldedAction::ProposeConfig(c), array![s.alice, s.bob], 'a1',
    );
    state.change = config_hash(@c);
    state.change_after = NOW + 2 * DAY;
    // The guardian answers with a recovery to itself: the change still waits, on its own clock.
    let me = array![owner(s.guardian)].span();
    let mut state = act(
        s, state, ShieldedAction::ProposeRecovery((me, 1)), array![s.guardian], 'a2',
    );
    state.recovery = recovery_hash(me, 1);
    state.recovery_after = NOW + 7 * DAY;
    start_cheat_block_timestamp_global(NOW + 2 * DAY);
    let mut state = act(s, state, ShieldedAction::ApplyConfig(c), array![], 'a3');
    // Its recovery went with it.
    state.config = c;
    state.change = 0;
    state.change_after = 0;
    state.recovery = 0;
    state.recovery_after = 0;
    start_cheat_block_timestamp_global(NOW + 8 * DAY);
    let grab = array![request(s, state, ShieldedAction::ApplyRecovery((me, 1)), array![], 'a4')];
    assert_eq!(proving_error(s, grab), 'NOTHING_PENDING');
}

// ---------------------------------------------------------------- M2: repeated requests

#[test]
fn test_m2_a_repeated_request_does_not_take_the_batch_down() {
    let s = setup();
    let next = act(s, first_state(s), sign_foreign(0x42), array![s.alice, s.bob], 's1');
    let other = first_state_of('another vault', alone(s.dave)); // unrelated, honest
    register(s, other);
    let (msg, entries) = prove(
        s,
        array![
            request(s, other, sign_foreign(0x99), array![s.dave], 'o1'),
            request(s, next, sign_foreign(0x42), array![s.alice, s.bob], 's2') // asked before
        ],
    );
    attach(s.vaults, msg);
    vaults_d(s).publish_batch(entries, blobs_of(array!['o1', 's2']));
    let hub = IVaultHubDispatcher { contract_address: s.hub };
    assert!(hub.is_requested(wallet_path(other.id, WALLET, 0, BASE.into()), 0, 0x99));
}
