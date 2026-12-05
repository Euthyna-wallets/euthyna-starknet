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
    Owner, action_hash, eth_personal_sign_hash,
};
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
    CheatSpan, ContractClassTrait, DeclareResultTrait, EventSpyAssertionsTrait, MessageToL1SpyTrait,
    cheat_caller_address, cheat_proof_facts, cheat_resource_bounds, declare, spy_events,
    spy_messages_to_l1, start_cheat_block_number_global, start_cheat_block_timestamp_global,
    start_cheat_caller_address, stop_cheat_caller_address,
};
use starknet::account::Call;
use starknet::eth_signature::public_key_point_to_eth_address;
use starknet::secp256_trait::signature_from_vrs;
use starknet::{ContractAddress, EthAddress, ResourcesBounds};

const ALICE: felt252 = 'ALICE'; // Starknet wallet owner
const STRANGER: felt252 = 'STRANGER';
const NOW: u64 = 1_800_000_000;
const BLOCK: u64 = 1000;
const DAY: u64 = 86400;
const ADMIN_DELAY: u64 = 2 * DAY;
const EVM_WALLET: felt252 = 'evm/treasury';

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
        .deploy(@array![(*vault_class.class_hash).into()])
        .unwrap();
    let bob: Secp256k1CurveKeyPair = KeyPairTrait::from_secret_key(0xb0b_u256);
    let bob_address = public_key_point_to_eth_address(bob.public_key);
    let owners = array![
        Owner { kind: OWNER_STARKNET, id: ALICE },
        Owner { kind: OWNER_ETHEREUM, id: bob_address.into() },
    ];
    cheat_caller_address(hub, alice(), CheatSpan::TargetCalls(1));
    let vault = IVaultHubDispatcher { contract_address: hub }
        .create_vault(owners.span(), 2, ADMIN_DELAY, 'acme');
    Setup { hub, vault, bob, bob_address }
}

/// Bob signs the approval digest in his Ethereum wallet (`personal_sign`), anyone relays it.
fn bob_approves(s: Setup, id: u64) {
    let digest: u256 = vault_d(s).approval_digest(id).into();
    let hash = eth_personal_sign_hash(digest);
    let (r, sig_s) = s.bob.sign(hash).unwrap();
    let y_parity = !starknet::eth_signature::is_eth_signature_valid(
        hash, signature_from_vrs(27, r, sig_s), s.bob_address,
    )
        .is_ok();
    cheat_caller_address(s.vault, STRANGER.try_into().unwrap(), CheatSpan::TargetCalls(1));
    vault_d(s).approve_with_signature(id, s.bob_address.into(), r, sig_s, y_parity);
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
    Action::SignForeign((EVM_WALLET, DOMAIN_SECP256K1, hash_bytes(hash)))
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
    ('HUB', array![owner_alice()].span(), 2_u32, 0_u64).serialize(ref calldata);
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
    let action = Action::SignForeign(('sol/ops', DOMAIN_ED25519, message.clone()));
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
        .request_signature(EVM_WALLET, DOMAIN_SECP256K1, hash_bytes(5))
        .unwrap_err();
    assert_eq!(*err.at(0), 'NOT_A_VAULT');
    cheat_caller_address(s.hub, STRANGER.try_into().unwrap(), CheatSpan::TargetCalls(1));
    let err = IVaultHubSafeDispatcher { contract_address: s.hub }
        .request_gate_signature(EVM_WALLET, 5)
        .unwrap_err();
    assert_eq!(*err.at(0), 'NOT_A_GATE');
}

#[test]
#[feature("safe_dispatcher")]
fn test_secp256k1_payload_must_be_32_bytes() {
    let s = setup();
    let action = Action::SignForeign((EVM_WALLET, DOMAIN_SECP256K1, "short"));
    let id = alice_proposes(s, @action);
    bob_approves(s, id);
    let err = vault_safe(s).execute(id, action).unwrap_err();
    assert_eq!(*err.at(0), 'BAD_PAYLOAD');
}

// ---------------------------------------------------------------- owners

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
    let (r, sig_s) = mallory.sign(eth_personal_sign_hash(digest)).unwrap();
    let mut refused = 0;
    for parity in array![false, true] {
        let res = vault_safe(s).approve_with_signature(id, s.bob_address.into(), r, sig_s, parity);
        if res.is_err() {
            assert_eq!(*res.unwrap_err().at(0), 'INVALID_SIGNATURE');
            refused += 1;
        }
    }
    assert_eq!(refused, 2);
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
        .approve_with_signature(pending_id, s.bob_address.into(), 1, 1, false)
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
    IRoleGateDispatcher { contract_address: gate }.publish(AGENT_ID, payload_hash, 0, 0);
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
