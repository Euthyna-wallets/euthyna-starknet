use core::num::traits::Zero;
use euthyna_starknet::eth_tx::{Eip1559Tx, signing_hash};
use euthyna_starknet::gate_policy::{BudgetRule, Erc20Limit, GatePolicy, gate_policy_commitment};
use euthyna_starknet::private_role_account::{
    IAccountDispatcher, IAccountDispatcherTrait, SIG_KIND_VAULT,
};
use euthyna_starknet::role_gate::{
    BudgetNote, BudgetWitness, IRoleGateDispatcher, IRoleGateDispatcherTrait,
    IVirtualAccountDispatcher, IVirtualAccountDispatcherTrait, agent_request_hash,
    budget_note_commitment,
};
use euthyna_starknet::vault::{
    Action, DOMAIN_ED25519, DOMAIN_SECP256K1, IEuthynaVaultDispatcher, IEuthynaVaultDispatcherTrait,
    IEuthynaVaultSafeDispatcher, IEuthynaVaultSafeDispatcherTrait, OWNER_ETHEREUM, OWNER_STARKNET,
    Owner, SIGNER_ETHEREUM, SIGNER_PASSKEY, SIGNER_STARKNET, VaultConfig, action_hash,
    eth_personal_sign_hash, owners_hash,
};
use euthyna_starknet::vault_hub::{
    IVaultHubDispatcher, IVaultHubDispatcherTrait, IVaultHubSafeDispatcher,
    IVaultHubSafeDispatcherTrait, PathBinding, VaultHub, chain_path,
};
use euthyna_starknet::virtual_os::{ProofFacts, VIRTUAL_SNOS, VIRTUAL_SNOS0, message_hash};
use euthyna_starknet::webauthn::{
    WebauthnSignature, base64url, challenge_bytes, passkey_id, signed_hash,
};
use snforge_std::signature::secp256k1_curve::{
    Secp256k1CurveKeyPair, Secp256k1CurveKeyPairImpl, Secp256k1CurveSignerImpl,
};
use snforge_std::signature::secp256r1_curve::{
    Secp256r1CurveKeyPair, Secp256r1CurveKeyPairImpl, Secp256r1CurveSignerImpl,
};
use snforge_std::signature::stark_curve::{
    StarkCurveKeyPair, StarkCurveKeyPairImpl, StarkCurveSignerImpl,
};
use snforge_std::signature::{KeyPairTrait, SignerTrait};
use snforge_std::{
    CheatSpan, ContractClassTrait, DeclareResultTrait, EventSpyAssertionsTrait, MessageToL1SpyTrait,
    cheat_caller_address, cheat_proof_facts, cheat_resource_bounds, declare, spy_events,
    spy_messages_to_l1, start_cheat_block_number_global, start_cheat_block_timestamp_global,
    start_cheat_caller_address, stop_cheat_caller_address,
};
use starknet::account::Call;
use starknet::eth_signature::public_key_point_to_eth_address;
use starknet::secp256_trait::{Secp256PointTrait, signature_from_vrs};
use starknet::{ContractAddress, EthAddress, ResourcesBounds};

const ALICE: felt252 = 'ALICE'; // Starknet wallet owner
const STRANGER: felt252 = 'STRANGER';
const NOW: u64 = 1_800_000_000;
const BLOCK: u64 = 1000;
const DAY: u64 = 86400;
const ADMIN_DELAY: u64 = 2 * DAY;
const EVM_WALLET: felt252 = 'evm/treasury';
const BASE: felt252 = 8453;
const RECOVERY_DELAY: u64 = 7 * DAY;
const GUARDIAN_SN: felt252 = 'GUARDIAN_FRIEND';
const CAROL: felt252 = 'CAROL';

#[derive(Drop, Copy)]
struct Setup {
    hub: ContractAddress,
    vault: ContractAddress,
    bob: Secp256k1CurveKeyPair, // Ethereum owner (MetaMask, Ledger...)
    bob_address: EthAddress,
}

fn alice() -> ContractAddress {
    ALICE.try_into().unwrap()
}

fn owner_alice() -> Owner {
    Owner { kind: OWNER_STARKNET, id: ALICE }
}

fn owner_bob(s: Setup) -> Owner {
    Owner { kind: OWNER_ETHEREUM, id: s.bob_address.into() }
}

fn hub_d(s: Setup) -> IVaultHubDispatcher {
    IVaultHubDispatcher { contract_address: s.hub }
}

fn vault_d(s: Setup) -> IEuthynaVaultDispatcher {
    IEuthynaVaultDispatcher { contract_address: s.vault }
}

fn vault_safe(s: Setup) -> IEuthynaVaultSafeDispatcher {
    IEuthynaVaultSafeDispatcher { contract_address: s.vault }
}

fn setup() -> Setup {
    start_cheat_block_timestamp_global(NOW);
    start_cheat_block_number_global(BLOCK);
    let vault_class = declare("EuthynaVault").unwrap().contract_class();
    let (hub, _) = declare("VaultHub")
        .unwrap()
        .contract_class()
        .deploy(
            @array![
                (*vault_class.class_hash).into(),
                (*declare("SharedGate").unwrap().contract_class().class_hash).into(), 450, 0,
            ],
        )
        .unwrap();
    let bob: Secp256k1CurveKeyPair = KeyPairTrait::from_secret_key(0xb0b_u256);
    let bob_address = public_key_point_to_eth_address(bob.public_key);
    let owners = array![
        Owner { kind: OWNER_STARKNET, id: ALICE },
        Owner { kind: OWNER_ETHEREUM, id: bob_address.into() },
    ];
    cheat_caller_address(hub, alice(), CheatSpan::TargetCalls(1));
    let vault = IVaultHubDispatcher { contract_address: hub }
        .create_vault(config(owners.span(), 2, guardians().span(), 2), 'acme');
    Setup { hub, vault, bob, bob_address }
}

fn config(
    owners: Span<Owner>, threshold: u32, guardians: Span<Owner>, guardian_threshold: u32,
) -> VaultConfig {
    VaultConfig {
        owners,
        threshold,
        admin_delay: ADMIN_DELAY,
        guardians,
        guardian_threshold,
        recovery_delay: RECOVERY_DELAY,
    }
}

/// Guardians: a Starknet wallet (friend), an Ethereum key (accountant), a passkey (CEO's phone).
fn guardians() -> Array<Owner> {
    array![
        Owner { kind: SIGNER_STARKNET, id: GUARDIAN_SN },
        Owner {
            kind: SIGNER_ETHEREUM,
            id: public_key_point_to_eth_address(guardian_eth().public_key).into()
        },
        Owner { kind: SIGNER_PASSKEY, id: passkey_owner_id(passkey()) },
    ]
}

fn guardian_eth() -> Secp256k1CurveKeyPair {
    KeyPairTrait::from_secret_key(0x6a4d_u256)
}

fn passkey() -> Secp256r1CurveKeyPair {
    KeyPairTrait::from_secret_key(0x9a55_u256)
}

fn passkey_owner_id(key: Secp256r1CurveKeyPair) -> felt252 {
    let (x, y) = key.public_key.get_coordinates().unwrap();
    passkey_id(x, y)
}

/// `personal_sign` of `digest`, as `[r_low, r_high, s_low, s_high, y_parity]`.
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

/// WebAuthn assertion over `digest`, laid out as a browser does.
fn passkey_signature(key: Secp256r1CurveKeyPair, digest: felt252) -> Span<felt252> {
    let mut client_data_json: ByteArray = "{\"type\":\"webauthn.get\",\"challenge\":\"";
    client_data_json.append(@base64url(@challenge_bytes(digest)));
    client_data_json.append(@"\",\"origin\":\"https://euthyna.app\"}");
    let mut authenticator_data: ByteArray = Default::default();
    authenticator_data
        .append_word(0x11111111111111111111111111111111111111111111111111111111111111, 31);
    authenticator_data.append_byte(0x11);
    authenticator_data.append_byte(0x05);
    authenticator_data.append_word(0, 4);
    let (r, sig_s) = key.sign(signed_hash(@authenticator_data, @client_data_json)).unwrap();
    let (x, y) = key.public_key.get_coordinates().unwrap();
    let mut out = array![];
    WebauthnSignature { x, y, r, s: sig_s, authenticator_data, client_data_json }
        .serialize(ref out);
    out.span()
}

/// Bob signs the approval digest in his Ethereum wallet (`personal_sign`), anyone relays it.
fn bob_approves(s: Setup, id: u64) {
    let signature = eth_signature(s.bob, vault_d(s).approval_digest(id));
    cheat_caller_address(s.vault, STRANGER.try_into().unwrap(), CheatSpan::TargetCalls(1));
    vault_d(s).approve_with_signature(id, owner_bob(s), signature);
}

fn alice_proposes(s: Setup, action: @Action) -> u64 {
    cheat_caller_address(s.vault, alice(), CheatSpan::TargetCalls(1));
    vault_d(s).propose(action_hash(action))
}

fn hash_bytes(value: u256) -> ByteArray {
    let mut out: ByteArray = Default::default();
    out.append_word(value.high.into(), 16);
    out.append_word(value.low.into(), 16);
    out
}

fn sign_action(hash: u256) -> Action {
    Action::SignForeign((EVM_WALLET, DOMAIN_SECP256K1, BASE, hash_bytes(hash)))
}

// ---------------------------------------------------------------- creation

#[test]
fn test_hub_creates_vault_with_starknet_and_ethereum_owners() {
    let s = setup();
    assert!(hub_d(s).is_vault(s.vault));
    assert_eq!(vault_d(s).get_hub(), s.hub);
    assert_eq!(vault_d(s).get_owners(), array![owner_alice(), owner_bob(s)]);
    assert_eq!(vault_d(s).get_threshold(), 2);
    assert_eq!(vault_d(s).get_admin_delay(), ADMIN_DELAY);
}

#[test]
fn test_threshold_above_owner_count_is_refused() {
    let mut calldata = array![];
    'HUB'.serialize(ref calldata);
    config(array![owner_alice()].span(), 2, array![].span(), 0).serialize(ref calldata);
    let err = declare("EuthynaVault").unwrap().contract_class().deploy(@calldata).unwrap_err();
    assert_eq!(*err.at(0), 'BAD_THRESHOLD');
}

// ---------------------------------------------------------------- foreign wallets

#[test]
fn test_two_owners_sign_an_evm_transaction_through_the_hub() {
    let s = setup();
    let tx_hash: u256 = 0x7e621e2084d8ba6d19adda0aefc5c135bf7e5e69d386dd2d24dc2de9322588b7;
    let action = sign_action(tx_hash);
    let id = alice_proposes(s, @action);
    // Only the hash of the action is public until execution.
    assert_eq!(vault_d(s).get_proposal(id).action_hash, action_hash(@action));
    bob_approves(s, id);
    assert_eq!(vault_d(s).approvals(id), 2);

    let mut events = spy_events();
    vault_d(s).execute(id, action);
    events
        .assert_emitted(
            @array![
                (
                    s.hub,
                    VaultHub::Event::SignRequested(
                        VaultHub::SignRequested {
                            vault: s.vault,
                            path_id: EVM_WALLET,
                            domain: DOMAIN_SECP256K1,
                            payload_hash: tx_hash,
                        },
                    ),
                ),
            ],
        );
    assert!(hub_d(s).is_requested(s.vault, EVM_WALLET, DOMAIN_SECP256K1, tx_hash));
}

#[test]
fn test_solana_message_is_bound_by_its_keccak() {
    let s = setup();
    let message: ByteArray = "solana transfer message bytes";
    let action = Action::SignForeign(('sol/ops', DOMAIN_ED25519, 'solana', message.clone()));
    let id = alice_proposes(s, @action);
    bob_approves(s, id);
    let mut events = spy_events();
    vault_d(s).execute(id, action);
    events
        .assert_emitted(
            @array![
                (
                    s.hub,
                    VaultHub::Event::SignRequested(
                        VaultHub::SignRequested {
                            vault: s.vault,
                            path_id: 'sol/ops',
                            domain: DOMAIN_ED25519,
                            payload_hash: euthyna_starknet::eth_tx::keccak_be(@message),
                        },
                    ),
                ),
            ],
        );
}

#[test]
#[feature("safe_dispatcher")]
fn test_one_approval_is_not_enough() {
    let s = setup();
    let action = sign_action(1);
    let id = alice_proposes(s, @action);
    let err = vault_safe(s).execute(id, action).unwrap_err();
    assert_eq!(*err.at(0), 'THRESHOLD_NOT_MET');
}

#[test]
#[feature("safe_dispatcher")]
fn test_executing_another_action_than_approved_fails() {
    let s = setup();
    let id = alice_proposes(s, @sign_action(1));
    bob_approves(s, id);
    let err = vault_safe(s).execute(id, sign_action(2)).unwrap_err();
    assert_eq!(*err.at(0), 'ACTION_MISMATCH');
}

#[test]
#[feature("safe_dispatcher")]
fn test_proposal_executes_once() {
    let s = setup();
    let action = sign_action(3);
    let id = alice_proposes(s, @action);
    bob_approves(s, id);
    vault_d(s).execute(id, action.clone());
    let err = vault_safe(s).execute(id, action).unwrap_err();
    assert_eq!(*err.at(0), 'ALREADY_EXECUTED');
}

#[test]
#[feature("safe_dispatcher")]
fn test_same_signature_request_cannot_be_emitted_twice() {
    let s = setup();
    let id = alice_proposes(s, @sign_action(4));
    bob_approves(s, id);
    vault_d(s).execute(id, sign_action(4));
    let id2 = alice_proposes(s, @sign_action(4));
    bob_approves(s, id2);
    let err = vault_safe(s).execute(id2, sign_action(4)).unwrap_err();
    assert_eq!(*err.at(0), 'ALREADY_REQUESTED');
}

#[test]
#[feature("safe_dispatcher")]
fn test_only_vaults_request_signatures() {
    let s = setup();
    cheat_caller_address(s.hub, STRANGER.try_into().unwrap(), CheatSpan::TargetCalls(1));
    let err = IVaultHubSafeDispatcher { contract_address: s.hub }
        .request_signature(EVM_WALLET, DOMAIN_SECP256K1, BASE, hash_bytes(5))
        .unwrap_err();
    assert_eq!(*err.at(0), 'NOT_A_VAULT');
    cheat_caller_address(s.hub, STRANGER.try_into().unwrap(), CheatSpan::TargetCalls(1));
    let err = IVaultHubSafeDispatcher { contract_address: s.hub }
        .request_gate_signature(EVM_WALLET, BASE, 5)
        .unwrap_err();
    assert_eq!(*err.at(0), 'NOT_A_GATE');
}

#[test]
#[feature("safe_dispatcher")]
fn test_secp256k1_payload_must_be_32_bytes() {
    let s = setup();
    let action = Action::SignForeign((EVM_WALLET, DOMAIN_SECP256K1, BASE, "short"));
    let id = alice_proposes(s, @action);
    bob_approves(s, id);
    let err = vault_safe(s).execute(id, action).unwrap_err();
    assert_eq!(*err.at(0), 'BAD_PAYLOAD');
}

// ---------------------------------------------------------------- owners

// ---------------------------------------------------------------- one wallet, one chain

fn sign_on(path_id: felt252, domain: u64, chain: felt252, payload: ByteArray) -> Action {
    Action::SignForeign((path_id, domain, chain, payload))
}

fn approved(s: Setup, action: @Action) -> u64 {
    let id = alice_proposes(s, action);
    bob_approves(s, id);
    id
}

#[test]
fn test_a_path_is_bound_to_its_first_curve_and_chain() {
    let s = setup();
    let action = sign_action(0x11);
    let id = approved(s, @action);
    vault_d(s).execute(id, action);
    assert_eq!(
        hub_d(s).get_path_binding(s.vault, EVM_WALLET),
        PathBinding { domain: DOMAIN_SECP256K1, chain: BASE },
    );
    // Same wallet, same chain: allowed.
    let again = sign_action(0x12);
    let id = approved(s, @again);
    vault_d(s).execute(id, again);
    assert!(hub_d(s).is_requested(s.vault, EVM_WALLET, DOMAIN_SECP256K1, 0x12));
}

#[test]
#[feature("safe_dispatcher")]
fn test_a_wallet_cannot_sign_on_a_second_chain() {
    let s = setup();
    let first = sign_action(0x21);
    let id = approved(s, @first);
    vault_d(s).execute(id, first);
    // The EVM key on Bitcoin would give the Bitcoin address to anyone who saw one EVM signature.
    let bitcoin = sign_on(EVM_WALLET, DOMAIN_SECP256K1, 'bitcoin', hash_bytes(0x22));
    let id = approved(s, @bitcoin);
    let err = vault_safe(s).execute(id, bitcoin).unwrap_err();
    assert_eq!(*err.at(0), 'PATH_BINDING_MISMATCH');
    // Nor on another EVM chain.
    let arbitrum = sign_on(EVM_WALLET, DOMAIN_SECP256K1, 42161, hash_bytes(0x23));
    let id = approved(s, @arbitrum);
    let err = vault_safe(s).execute(id, arbitrum).unwrap_err();
    assert_eq!(*err.at(0), 'PATH_BINDING_MISMATCH');
}

#[test]
#[feature("safe_dispatcher")]
fn test_a_path_cannot_serve_both_curves() {
    let s = setup();
    let message: ByteArray = "solana transfer message bytes";
    let solana = sign_on('wallet-1', DOMAIN_ED25519, 'solana', message);
    let id = approved(s, @solana);
    vault_d(s).execute(id, solana);
    let evm = sign_on('wallet-1', DOMAIN_SECP256K1, 'solana', hash_bytes(0x31));
    let id = approved(s, @evm);
    let err = vault_safe(s).execute(id, evm).unwrap_err();
    assert_eq!(*err.at(0), 'PATH_BINDING_MISMATCH');
}

#[test]
#[feature("safe_dispatcher")]
fn test_a_request_names_its_chain() {
    let s = setup();
    let action = sign_on(EVM_WALLET, DOMAIN_SECP256K1, 0, hash_bytes(0x41));
    let id = approved(s, @action);
    let err = vault_safe(s).execute(id, action).unwrap_err();
    assert_eq!(*err.at(0), 'BAD_CHAIN');
}

#[test]
fn test_bindings_are_per_vault() {
    // Paths are namespaced by vault (the NEAR path is euthyna/<vault>/<path>): another vault's
    // binding of the same path id does not constrain this one.
    let s = setup();
    let action = sign_action(0x51);
    let id = approved(s, @action);
    vault_d(s).execute(id, action);
    assert_eq!(
        hub_d(s).get_path_binding(STRANGER.try_into().unwrap(), EVM_WALLET),
        PathBinding { domain: 0, chain: 0 },
    );
}

#[test]
#[feature("safe_dispatcher")]
fn test_strangers_cannot_propose_or_approve() {
    let s = setup();
    cheat_caller_address(s.vault, STRANGER.try_into().unwrap(), CheatSpan::TargetCalls(1));
    assert_eq!(*vault_safe(s).propose(1).unwrap_err().at(0), 'NOT_OWNER');
    let id = alice_proposes(s, @sign_action(1));
    cheat_caller_address(s.vault, STRANGER.try_into().unwrap(), CheatSpan::TargetCalls(1));
    assert_eq!(*vault_safe(s).approve(id).unwrap_err().at(0), 'NOT_OWNER');
}

#[test]
#[feature("safe_dispatcher")]
fn test_ethereum_signature_of_another_key_is_refused() {
    let s = setup();
    let id = alice_proposes(s, @sign_action(1));
    let digest: u256 = vault_d(s).approval_digest(id).into();
    let mallory: Secp256k1CurveKeyPair = KeyPairTrait::from_secret_key(0xbad_u256);
    let err = vault_safe(s)
        .approve_with_signature(
            id, owner_bob(s), eth_signature(mallory, digest.try_into().unwrap()),
        )
        .unwrap_err();
    assert_eq!(*err.at(0), 'INVALID_SIGNATURE');
}

#[test]
#[feature("safe_dispatcher")]
fn test_double_approval_is_refused() {
    let s = setup();
    let id = alice_proposes(s, @sign_action(1));
    cheat_caller_address(s.vault, alice(), CheatSpan::TargetCalls(1));
    assert_eq!(*vault_safe(s).approve(id).unwrap_err().at(0), 'ALREADY_APPROVED');
}

#[test]
#[feature("safe_dispatcher")]
fn test_admin_actions_wait_for_the_delay() {
    let s = setup();
    let carol = Owner { kind: OWNER_STARKNET, id: 'CAROL' };
    let action = Action::AddOwner(carol);
    let id = alice_proposes(s, @action);
    bob_approves(s, id);
    assert_eq!(*vault_safe(s).execute(id, action.clone()).unwrap_err().at(0), 'DELAY_NOT_ELAPSED');
    start_cheat_block_timestamp_global(NOW + ADMIN_DELAY);
    vault_d(s).execute(id, action);
    assert_eq!(vault_d(s).get_owners().len(), 3);
}

#[test]
#[feature("safe_dispatcher")]
fn test_removed_owner_approval_no_longer_counts() {
    let s = setup();
    // Lower the threshold to 1, then remove Bob.
    let lower = Action::SetThreshold(1);
    let id = alice_proposes(s, @lower);
    bob_approves(s, id);
    start_cheat_block_timestamp_global(NOW + ADMIN_DELAY);
    vault_d(s).execute(id, lower);
    // Bob approves a pending transfer, then is removed: his approval no longer counts.
    let pending_id = alice_proposes(s, @sign_action(9));
    bob_approves(s, pending_id);
    assert_eq!(vault_d(s).approvals(pending_id), 2);
    let remove_bob = Action::RemoveOwner(owner_bob(s));
    let rid = alice_proposes(s, @remove_bob);
    start_cheat_block_timestamp_global(NOW + 2 * ADMIN_DELAY);
    vault_d(s).execute(rid, remove_bob);
    assert_eq!(vault_d(s).get_owners(), array![owner_alice()]);
    assert_eq!(vault_d(s).approvals(pending_id), 1);
    let err = vault_safe(s)
        .approve_with_signature(pending_id, owner_bob(s), array![1, 0, 1, 0, 0].span())
        .unwrap_err();
    assert_eq!(*err.at(0), 'NOT_OWNER');
}

#[test]
#[feature("safe_dispatcher")]
fn test_cannot_remove_below_threshold() {
    let s = setup();
    let action = Action::RemoveOwner(owner_bob(s));
    let id = alice_proposes(s, @action);
    bob_approves(s, id);
    start_cheat_block_timestamp_global(NOW + ADMIN_DELAY);
    assert_eq!(*vault_safe(s).execute(id, action).unwrap_err().at(0), 'BAD_THRESHOLD');
}

// ---------------------------------------------------------------- vault-owned private account

#[test]
fn test_vault_approves_a_hash_for_its_private_account() {
    let s = setup();
    let (account, _) = declare("PrivateRoleAccount")
        .unwrap()
        .contract_class()
        .deploy(@array!['POOL', 0, 'AGENT_PK', 'COMMITMENT', s.vault.into()])
        .unwrap();
    let hash = 'private-tx-hash';
    let account_d = IAccountDispatcher { contract_address: account };
    assert_eq!(account_d.is_valid_signature(hash, array![SIG_KIND_VAULT]), 0);
    let action = Action::ApproveHash((account, hash));
    let id = alice_proposes(s, @action);
    bob_approves(s, id);
    vault_d(s).execute(id, action);
    assert!(vault_d(s).is_hash_approved(account, hash));
    assert_eq!(account_d.is_valid_signature(hash, array![SIG_KIND_VAULT]), starknet::VALIDATED);
    // Another hash, or a hash approved for another account, is still refused.
    assert_eq!(account_d.is_valid_signature('other', array![SIG_KIND_VAULT]), 0);
    assert_eq!(account_d.is_valid_signature(hash, array![SIG_KIND_VAULT, 1]), 0);
}

// ---------------------------------------------------------------- gate administered by the vault

const AGENT_ID: felt252 = 'agent-ops';
const USDC: u256 = 1_000_000;

fn usdc() -> EthAddress {
    0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238.try_into().unwrap()
}

fn supplier() -> EthAddress {
    0x2222222222222222222222222222222222222222.try_into().unwrap()
}

fn gate_policy() -> GatePolicy {
    GatePolicy {
        expires_at: NOW + 30 * DAY,
        chain_ids: array![11155111].span(),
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
        conditions: array![].span(),
        salt: 'hidden',
    }
}

fn usdc_transfer(amount: u256) -> Eip1559Tx {
    let recipient: felt252 = supplier().into();
    let recipient: u256 = recipient.into();
    let mut data: ByteArray = Default::default();
    data.append_word(0xa9059cbb, 4);
    data.append_word(recipient.high.into(), 16);
    data.append_word(recipient.low.into(), 16);
    data.append_word(amount.high.into(), 16);
    data.append_word(amount.low.into(), 16);
    Eip1559Tx {
        chain_id: 11155111,
        nonce: 7,
        max_priority_fee_per_gas: 1_500_000_000,
        max_fee_per_gas: 30_000_000_000,
        gas_limit: 60000,
        to: usdc(),
        value: 0,
        data,
    }
}

#[test]
fn test_agent_of_the_vault_gate_gets_a_vault_wallet_signature() {
    let s = setup();
    let (registry, _) = declare("MockEvmFactRegistry")
        .unwrap()
        .contract_class()
        .deploy(@array![])
        .unwrap();
    let (gate, _) = declare("RoleGate")
        .unwrap()
        .contract_class()
        .deploy(@array![s.vault.into(), 450, registry.into(), s.hub.into()])
        .unwrap();
    let agent: StarkCurveKeyPair = KeyPairTrait::from_secret_key('AGENT');
    let policy = gate_policy();

    // The owners attach the gate and register the agent on the vault wallet, in one action.
    let mut register_gate = array![];
    gate.serialize(ref register_gate);
    let mut register_agent = array![];
    (
        AGENT_ID,
        agent.public_key,
        gate_policy_commitment(@policy),
        EVM_WALLET,
        budget_note_commitment(
            gate, AGENT_ID, 0, @BudgetNote { window_start: 0, spent: 0, salt: 's' },
        ),
    )
        .serialize(ref register_agent);
    let calls = array![
        Call { to: s.hub, selector: selector!("register_gate"), calldata: register_gate.span() },
        Call { to: gate, selector: selector!("register_agent"), calldata: register_agent.span() },
    ];
    let action = Action::Call(calls.span());
    let id = alice_proposes(s, @action);
    bob_approves(s, id);
    vault_d(s).execute(id, action);
    assert_eq!(hub_d(s).gate_vault(gate), s.vault);

    // The agent proves a transfer within its hidden policy (virtual execution)...
    let tx = usdc_transfer(5 * USDC);
    let chain_id = tx.chain_id;
    let payload_hash = signing_hash(@tx);
    let (r, sig_s) = agent
        .sign(agent_request_hash(starknet::get_tx_info().chain_id, gate, AGENT_ID, payload_hash))
        .unwrap();
    let mut calldata = array![];
    (
        AGENT_ID,
        tx,
        policy,
        BudgetWitness { note: BudgetNote { window_start: 0, spent: 0, salt: 's' }, new_salt: 'n' },
        ArrayTrait::<u256>::new().span(),
        r,
        sig_s,
    )
        .serialize(ref calldata);
    let mut messages = spy_messages_to_l1();
    cheat_resource_bounds(
        gate,
        array![ResourcesBounds { resource: 0, max_amount: 0, max_price_per_unit: 0 }].span(),
        CheatSpan::TargetCalls(1),
    );
    cheat_caller_address(gate, Zero::zero(), CheatSpan::TargetCalls(1));
    IVirtualAccountDispatcher { contract_address: gate }
        .__execute__(
            array![Call { to: gate, selector: selector!("authorize"), calldata: calldata.span() }],
        );
    let msgs = messages.get_messages().messages;
    let (_, message) = msgs.at(0);
    let msg_hash = message_hash(gate, message.payload.span());

    // ...then anyone publishes: the hub asks the NEAR arm to sign with the vault wallet.
    let facts = ProofFacts {
        proof_version: 0,
        program_variant: VIRTUAL_SNOS,
        virtual_program_hash: 0,
        starknet_os_output_version: VIRTUAL_SNOS0,
        base_block_number: BLOCK - 5,
        base_block_hash: 0,
        starknet_os_config_hash: 0,
        message_to_l1_hashes: array![msg_hash].span(),
    };
    let mut facts_out = array![];
    facts.serialize(ref facts_out);
    cheat_proof_facts(gate, facts_out.span(), CheatSpan::TargetCalls(1));
    let mut events = spy_events();
    IRoleGateDispatcher { contract_address: gate }.publish(AGENT_ID, chain_id, payload_hash, 0, 0);
    events
        .assert_emitted(
            @array![
                (
                    s.hub,
                    VaultHub::Event::SignRequested(
                        VaultHub::SignRequested {
                            vault: s.vault,
                            // The role's wallet on this chain, not the role path itself.
                            path_id: chain_path(EVM_WALLET, chain_id.into()),
                            domain: DOMAIN_SECP256K1,
                            payload_hash,
                        },
                    ),
                ),
            ],
        );
}

#[test]
#[feature("safe_dispatcher")]
fn test_vault_cannot_register_a_gate_it_does_not_administer() {
    let s = setup();
    let (gate, _) = declare("RoleGate")
        .unwrap()
        .contract_class()
        .deploy(@array![STRANGER, 450, 0, s.hub.into()])
        .unwrap();
    start_cheat_caller_address(s.hub, s.vault);
    let err = IVaultHubSafeDispatcher { contract_address: s.hub }.register_gate(gate).unwrap_err();
    stop_cheat_caller_address(s.hub);
    assert_eq!(*err.at(0), 'GATE_ADMIN_MISMATCH');
}

// ---------------------------------------------------------------- passkeys

#[test]
#[feature("safe_dispatcher")]
fn test_passkey_owner_approves_with_face_id() {
    let s = setup();
    let phone: Secp256r1CurveKeyPair = KeyPairTrait::from_secret_key(0xface_u256);
    let owner_phone = Owner { kind: SIGNER_PASSKEY, id: passkey_owner_id(phone) };
    cheat_caller_address(s.hub, alice(), CheatSpan::TargetCalls(1));
    let vault = hub_d(s)
        .create_vault(
            config(array![owner_alice(), owner_phone].span(), 2, array![].span(), 0), 'pk',
        );
    let s2 = Setup { hub: s.hub, vault, bob: s.bob, bob_address: s.bob_address };
    let action = sign_action(0x77);
    let id = alice_proposes(s2, @action);
    // Another passkey cannot approve for this one.
    let other: Secp256r1CurveKeyPair = KeyPairTrait::from_secret_key(0xbeef_u256);
    let err = vault_safe(s2)
        .approve_with_signature(
            id, owner_phone, passkey_signature(other, vault_d(s2).approval_digest(id)),
        )
        .unwrap_err();
    assert_eq!(*err.at(0), 'INVALID_SIGNATURE');
    // A signature over another proposal does not count either.
    let id2 = alice_proposes(s2, @sign_action(0x78));
    let err = vault_safe(s2)
        .approve_with_signature(
            id, owner_phone, passkey_signature(phone, vault_d(s2).approval_digest(id2)),
        )
        .unwrap_err();
    assert_eq!(*err.at(0), 'INVALID_SIGNATURE');
    vault_d(s2)
        .approve_with_signature(
            id, owner_phone, passkey_signature(phone, vault_d(s2).approval_digest(id)),
        );
    vault_d(s2).execute(id, action);
    assert!(hub_d(s).is_requested(vault, EVM_WALLET, DOMAIN_SECP256K1, 0x77));
}

// ---------------------------------------------------------------- recovery

fn carol() -> Owner {
    Owner { kind: SIGNER_STARKNET, id: CAROL }
}

/// Guardians want to hand the vault to Carol alone (owners lost their keys).
fn start_recovery(s: Setup) -> u64 {
    vault_d(s).propose_recovery(owners_hash(array![carol()].span(), 1))
}

fn friend_approves_recovery(s: Setup, id: u64) {
    cheat_caller_address(s.vault, GUARDIAN_SN.try_into().unwrap(), CheatSpan::TargetCalls(1));
    vault_d(s).approve_recovery(id);
}

fn accountant_approves_recovery(s: Setup, id: u64) {
    let guardian = *guardians()[1];
    vault_d(s)
        .approve_recovery_with_signature(
            id, guardian, eth_signature(guardian_eth(), vault_d(s).recovery_digest(id)),
        );
}

#[test]
#[feature("safe_dispatcher")]
fn test_guardians_recover_the_vault_after_the_delay() {
    let s = setup();
    assert_eq!(vault_d(s).get_guardians(), guardians());
    let id = start_recovery(s);
    friend_approves_recovery(s, id);
    let err = vault_safe(s).execute_recovery(id, array![carol()].span(), 1).unwrap_err();
    assert_eq!(*err.at(0), 'THRESHOLD_NOT_MET');
    accountant_approves_recovery(s, id);
    let err = vault_safe(s).execute_recovery(id, array![carol()].span(), 1).unwrap_err();
    assert_eq!(*err.at(0), 'DELAY_NOT_ELAPSED');
    start_cheat_block_timestamp_global(NOW + RECOVERY_DELAY);
    // Exactly the owner set the guardians approved.
    let err = vault_safe(s)
        .execute_recovery(id, array![carol(), owner_alice()].span(), 1)
        .unwrap_err();
    assert_eq!(*err.at(0), 'OWNERS_MISMATCH');
    vault_d(s).execute_recovery(id, array![carol()].span(), 1);
    assert_eq!(vault_d(s).get_owners(), array![carol()]);
    assert_eq!(vault_d(s).get_threshold(), 1);
    // Same vault, so same wallets on every chain: Carol signs with them right away.
    cheat_caller_address(s.vault, CAROL.try_into().unwrap(), CheatSpan::TargetCalls(1));
    let action = sign_action(0x99);
    let pid = vault_d(s).propose(action_hash(@action));
    vault_d(s).execute(pid, action);
    assert!(hub_d(s).is_requested(s.vault, EVM_WALLET, DOMAIN_SECP256K1, 0x99));
    // Former owners lost their rights.
    cheat_caller_address(s.vault, alice(), CheatSpan::TargetCalls(1));
    assert_eq!(*vault_safe(s).propose(1).unwrap_err().at(0), 'NOT_OWNER');
    // A recovery runs once.
    let err = vault_safe(s).execute_recovery(id, array![carol()].span(), 1).unwrap_err();
    assert_eq!(*err.at(0), 'ALREADY_EXECUTED');
}

#[test]
fn test_passkey_guardian_approves_recovery() {
    let s = setup();
    let id = start_recovery(s);
    let guardian = *guardians()[2];
    vault_d(s)
        .approve_recovery_with_signature(
            id, guardian, passkey_signature(passkey(), vault_d(s).recovery_digest(id)),
        );
    friend_approves_recovery(s, id);
    assert_eq!(vault_d(s).recovery_approvals(id), 2);
    start_cheat_block_timestamp_global(NOW + RECOVERY_DELAY);
    vault_d(s).execute_recovery(id, array![carol()].span(), 1);
    assert_eq!(vault_d(s).get_owners(), array![carol()]);
}

#[test]
#[feature("safe_dispatcher")]
fn test_owners_cancel_a_hostile_recovery() {
    let s = setup();
    let id = start_recovery(s);
    friend_approves_recovery(s, id);
    accountant_approves_recovery(s, id);
    // The owners still have their keys: they cancel during the delay (no admin delay for this).
    let cancel = Action::CancelRecovery(id);
    let cid = alice_proposes(s, @cancel);
    bob_approves(s, cid);
    vault_d(s).execute(cid, cancel);
    start_cheat_block_timestamp_global(NOW + RECOVERY_DELAY);
    let err = vault_safe(s).execute_recovery(id, array![carol()].span(), 1).unwrap_err();
    assert_eq!(*err.at(0), 'RECOVERY_CANCELLED');
    assert_eq!(vault_d(s).get_owners(), array![owner_alice(), owner_bob(s)]);
}

#[test]
#[feature("safe_dispatcher")]
fn test_strangers_cannot_approve_a_recovery() {
    let s = setup();
    let id = start_recovery(s);
    cheat_caller_address(s.vault, STRANGER.try_into().unwrap(), CheatSpan::TargetCalls(1));
    assert_eq!(*vault_safe(s).approve_recovery(id).unwrap_err().at(0), 'NOT_GUARDIAN');
    // An owner is not a guardian.
    cheat_caller_address(s.vault, alice(), CheatSpan::TargetCalls(1));
    assert_eq!(*vault_safe(s).approve_recovery(id).unwrap_err().at(0), 'NOT_GUARDIAN');
    // A guardian's signature over another recovery does not count.
    let id2 = start_recovery(s);
    let guardian = *guardians()[1];
    let err = vault_safe(s)
        .approve_recovery_with_signature(
            id, guardian, eth_signature(guardian_eth(), vault_d(s).recovery_digest(id2)),
        )
        .unwrap_err();
    assert_eq!(*err.at(0), 'INVALID_SIGNATURE');
}

#[test]
#[feature("safe_dispatcher")]
fn test_recovery_disabled_without_guardians() {
    let s = setup();
    cheat_caller_address(s.hub, alice(), CheatSpan::TargetCalls(1));
    let vault = hub_d(s)
        .create_vault(config(array![owner_alice()].span(), 1, array![].span(), 0), 'solo');
    let err = IEuthynaVaultSafeDispatcher { contract_address: vault }
        .propose_recovery(1)
        .unwrap_err();
    assert_eq!(*err.at(0), 'RECOVERY_DISABLED');
}

#[test]
#[feature("safe_dispatcher")]
fn test_guardian_changes_wait_for_the_admin_delay() {
    let s = setup();
    let action = Action::RemoveGuardian(*guardians()[0]);
    let id = alice_proposes(s, @action);
    bob_approves(s, id);
    assert_eq!(*vault_safe(s).execute(id, action.clone()).unwrap_err().at(0), 'DELAY_NOT_ELAPSED');
    start_cheat_block_timestamp_global(NOW + ADMIN_DELAY);
    vault_d(s).execute(id, action);
    assert_eq!(vault_d(s).get_guardians().len(), 2);
}

// ---------------------------------------------------------------- gasless (relayer)

#[test]
#[feature("safe_dispatcher")]
fn test_ethereum_owner_proposes_without_gas_and_signature_is_single_use() {
    let s = setup();
    let action = sign_action(0x55);
    let h = action_hash(@action);
    let signature = eth_signature(s.bob, vault_d(s).propose_digest(h));
    // The relayer (any account) submits Bob's signed proposal.
    cheat_caller_address(s.vault, STRANGER.try_into().unwrap(), CheatSpan::TargetCalls(1));
    let id = vault_d(s).propose_with_signature(h, owner_bob(s), signature);
    assert_eq!(vault_d(s).approvals(id), 1);
    // Replaying the same signature fails: the propose nonce moved.
    let err = vault_safe(s).propose_with_signature(h, owner_bob(s), signature).unwrap_err();
    assert_eq!(*err.at(0), 'INVALID_SIGNATURE');
    // A passkey-less stranger key is refused.
    let mallory: Secp256k1CurveKeyPair = KeyPairTrait::from_secret_key(0xbad_u256);
    let err = vault_safe(s)
        .propose_with_signature(
            h, owner_bob(s), eth_signature(mallory, vault_d(s).propose_digest(h)),
        )
        .unwrap_err();
    assert_eq!(*err.at(0), 'INVALID_SIGNATURE');
    // Alice approves, the relayer executes: nobody but the relayer paid Starknet gas.
    cheat_caller_address(s.vault, alice(), CheatSpan::TargetCalls(1));
    vault_d(s).approve(id);
    vault_d(s).execute(id, action);
    assert!(hub_d(s).is_requested(s.vault, EVM_WALLET, DOMAIN_SECP256K1, 0x55));
}
