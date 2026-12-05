//! Euthyna × STRK20: `euthyna_starknet::PrivateRoleAccount` against StarkWare's real privacy pool
//! (starkware-libs/starknet-privacy, injected into its test crate by `run.sh`).
//!
//! Scenes:
//! - hidden agent rules, enforced by the pool inside the proven virtual execution;
//! - unlinkable identities: a treasury funds agents privately, agents pay suppliers;
//! - cross-chain exit: funds arrive from another chain, leave to bridge addresses, no public link;
//! - read-only disclosure: an accountant with the viewing key reads, cannot spend.
use euthyna_starknet::policy::{PrivateRolePolicy, TokenLimit, policy_commitment};
use euthyna_starknet::private_role_account::{
    SIG_KIND_AGENT, SIG_KIND_OWNER, SIG_KIND_VAULT, agent_message_hash,
};
use euthyna_starknet::vault::{
    Action, IEuthynaVaultDispatcher, IEuthynaVaultDispatcherTrait, OWNER_STARKNET, Owner,
    VaultConfig, action_hash,
};
use privacy::actions::{
    ClientAction, CreateEncNoteInput, DepositInput, OpenChannelInput, OpenSubchannelInput,
    ServerAction, SetViewingKeyInput, UseNoteInput, WithdrawInput,
};
use privacy::errors;
use privacy::hashes::compute_note_id;
use privacy::tests::utils_for_tests::{
    PrivacyCfgTrait, Test, TestTrait, User, UserTrait, decrypt_channel_info,
};
use privacy::utils::decode_note_amount;
use snforge_std::signature::stark_curve::{
    StarkCurveKeyPair, StarkCurveKeyPairImpl, StarkCurveSignerImpl,
};
use snforge_std::signature::{KeyPairTrait, SignerTrait};
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, MessageToL1SpyTrait, TokenTrait, declare,
    spy_messages_to_l1, start_cheat_block_timestamp_global, start_cheat_chain_id_global,
    start_cheat_caller_address, start_cheat_signature, start_cheat_transaction_hash,
    stop_cheat_caller_address, stop_cheat_signature, stop_cheat_transaction_hash,
};
use starknet::ContractAddress;
use starknet::account::Call;
use starkware_utils_testing::test_utils::{TokenHelperTrait, assert_panic_with_felt_error};

const RANDOM: felt252 = 0x24a7f3e2b1c9d8e6f5a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e;
const SALT: felt252 = 0x7f8e9d0c1b2a3948576e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b;
const SALT_120: u128 = 0x1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c;
const NOW: u64 = 1_800_000_000;
const LIMIT: u128 = 60;
// cairo/../scripts/vectors/eth_vectors.py: owner key 0x11..11, signature over hash 0x1234.
const OWNER: felt252 = 0x19E7E376E7C213B7E7e7e46cc70A5dD086DAff2A;
const OWNER_R: u256 = 0xeba812471ed1ddaa54e5ce9a73156f3faed41a4cfbbbc026ab043bdeff2f72a6;
const OWNER_S: u256 = 0x3653effd7e441e95e8c3e6067f25ee608e8cc6636ee420509e295f3ffebc717d;
// Bridge deposit addresses (NEAR Intents 1Click) used as cross-chain exits.
const EXIT_TO_BASE: felt252 = 'NEAR_INTENTS_DEPOSIT_BASE';
// Starknet wallet owning the Euthyna vault in these scenes (threshold 1, no admin delay).
const VAULT_OWNER: felt252 = 'VAULT_OWNER';
const EXIT_TO_SOLANA: felt252 = 'NEAR_INTENTS_DEPOSIT_SOLANA';

/// A pool user that is a `PrivateRoleAccount`.
#[derive(Drop, Copy)]
struct RoleAccount {
    user: User,
    key: StarkCurveKeyPair,
    policy: PrivateRolePolicy,
}

#[derive(Drop, Copy)]
struct Scene {
    test: Test,
    token: snforge_std::Token,
    funder: User,
    supplier: User,
    stranger: User,
    treasury: RoleAccount,
    agent: RoleAccount,
    agent_b: RoleAccount,
    vault: ContractAddress,
}

fn policy_for(
    token: ContractAddress, recipients: Span<ContractAddress>, limit: u128, salt: felt252,
) -> PrivateRolePolicy {
    PrivateRolePolicy {
        expires_at: NOW + 3600,
        token_limits: array![TokenLimit { token, max_amount: limit }].span(),
        allowed_recipients: recipients,
        allow_withdraw: false,
        allowed_contracts: array![].span(),
        salt,
    }
}

fn deploy_role_account(
    ref test: Test, secret: felt252, policy: PrivateRolePolicy,
) -> RoleAccount {
    deploy_role_account_for(ref test, secret, policy, 0.try_into().unwrap())
}

fn deploy_role_account_for(
    ref test: Test, secret: felt252, policy: PrivateRolePolicy, vault: ContractAddress,
) -> RoleAccount {
    let key: StarkCurveKeyPair = KeyPairTrait::from_secret_key(secret);
    let class = declare("PrivateRoleAccount").unwrap().contract_class();
    let (address, _) = class
        .deploy(
            @array![
                test.privacy.address.into(), OWNER, key.public_key, policy_commitment(@policy),
                vault.into(),
            ],
        )
        .unwrap();
    let mut user = test.new_user();
    user.address = address;
    RoleAccount { user, key, policy }
}

fn register(ref test: Test, user: User) {
    test
        .privacy
        .execute_actions_e2e(
            :user, client_actions: [ClientAction::SetViewingKey(SetViewingKeyInput { random: RANDOM })]
                .span(),
        );
}

fn open_channel(from: User, to: User, token: ContractAddress, index: usize) -> Array<ClientAction> {
    array![
        ClientAction::OpenChannel(
            OpenChannelInput { recipient_addr: to.address, index, random: RANDOM, salt: SALT },
        ),
        ClientAction::OpenSubchannel(
            OpenSubchannelInput {
                recipient_addr: to.address,
                recipient_public_key: to.public_key,
                channel_key: from.compute_channel_key(recipient: to),
                index: 0,
                token,
                salt: SALT,
            },
        ),
    ]
}

fn note(to: User, token: ContractAddress, amount: u128, index: usize) -> CreateEncNoteInput {
    CreateEncNoteInput {
        recipient_addr: to.address,
        recipient_public_key: to.public_key,
        token,
        amount,
        index,
        salt: SALT_120,
    }
}

/// Funder (funds arriving from another chain) deposits 100 and pays them privately to `to`.
/// `channel_index`: index of this channel among the funder's outgoing channels.
fn fund_privately(
    ref test: Test, token: snforge_std::Token, funder: User, to: User, channel_index: usize,
) {
    let token_addr = token.contract_address();
    funder.increase_token_balance(:token, amount: 100);
    funder.approve(:token, amount: 100);
    let mut actions = open_channel(funder, to, token_addr, channel_index);
    actions.append(ClientAction::Deposit(DepositInput { token: token_addr, amount: 100 }));
    actions.append(ClientAction::CreateEncNote(note(to, token_addr, 100, 0)));
    test.privacy.execute_actions_e2e(user: funder, client_actions: actions.span());
}

fn scene() -> Scene {
    start_cheat_chain_id_global('TEST');
    start_cheat_block_timestamp_global(NOW);
    let mut test: Test = Default::default();
    let token = test.new_token();
    let token_addr = token.contract_address();
    let funder = test.new_user();
    let supplier = test.new_user();
    let stranger = test.new_user();

    let vault = deploy_vault();
    let agent = deploy_role_account_for(
        ref test,
        'AGENT_A',
        policy_for(token_addr, array![supplier.address].span(), LIMIT, 'a'),
        vault,
    );
    let agent_b = deploy_role_account(
        ref test, 'AGENT_B', policy_for(token_addr, array![supplier.address].span(), LIMIT, 'b'),
    );
    // The treasury operator may only fund the company's own agents, up to 1000 per transaction.
    let treasury = deploy_role_account(
        ref test,
        'TREASURY',
        policy_for(token_addr, array![agent.user.address, agent_b.user.address].span(), 1000, 't'),
    );

    register(ref test, funder);
    register(ref test, supplier);
    register(ref test, stranger);
    for account in array![agent, agent_b, treasury] {
        role_tx(test, account, [ClientAction::SetViewingKey(SetViewingKeyInput { random: RANDOM })].span())
            .expect('registration failed');
    }
    fund_privately(ref test, token, funder, agent.user, 0);
    Scene { test, token, funder, supplier, stranger, treasury, agent, agent_b, vault }
}

/// Euthyna vault on Starknet (hub address unused here: no foreign signature in these scenes).
fn deploy_vault() -> ContractAddress {
    let mut calldata = array!['HUB'];
    VaultConfig {
        owners: array![Owner { kind: OWNER_STARKNET, id: VAULT_OWNER }].span(),
        threshold: 1,
        admin_delay: 0,
        guardians: array![].span(),
        guardian_threshold: 0,
        recovery_delay: 0,
    }
        .serialize(ref calldata);
    let (vault, _) = declare("EuthynaVault").unwrap().contract_class().deploy(@calldata).unwrap();
    vault
}

/// The vault's owners approve `hash` for `account` (propose + execute, threshold 1).
fn vault_approves(vault: ContractAddress, account: ContractAddress, hash: felt252) {
    let action = Action::ApproveHash((account, hash));
    let dispatcher = IEuthynaVaultDispatcher { contract_address: vault };
    start_cheat_caller_address(vault, VAULT_OWNER.try_into().unwrap());
    let id = dispatcher.propose(action_hash(@action));
    stop_cheat_caller_address(vault);
    dispatcher.execute(id, action);
}

fn vault_tx(
    test: Test, account: RoleAccount, client_actions: Span<ClientAction>, tx_hash: felt252,
) -> Result<Span<ServerAction>, Array<felt252>> {
    let calls = wrap(test, account.user, client_actions);
    start_cheat_transaction_hash(test.privacy.address, tx_hash);
    let result = run_with_signature(test, calls, array![SIG_KIND_VAULT].span());
    stop_cheat_transaction_hash(test.privacy.address);
    result
}

fn wrap(test: Test, user: User, client_actions: Span<ClientAction>) -> Array<Call> {
    test
        .privacy
        .wrap_inputs_into_calls(
            user_addr: user.address, user_private_key: user.private_key, :client_actions,
        )
}

/// Agent signature for the pool's custom validation: [r, s, ...hidden policy].
fn agent_signature(
    user: User, key: StarkCurveKeyPair, calls: Span<Call>, policy: @PrivateRolePolicy,
) -> Span<felt252> {
    let hash = agent_message_hash('TEST', user.address, calls, array![].span());
    let (r, s) = key.sign(hash).unwrap();
    let mut signature = array![r, s];
    policy.serialize(ref signature);
    signature.span()
}

fn owner_signature() -> Span<felt252> {
    array![
        SIG_KIND_OWNER, OWNER_R.low.into(), OWNER_R.high.into(), OWNER_S.low.into(),
        OWNER_S.high.into(), 1,
    ]
        .span()
}

/// Runs the virtual (client) half with `signature`, then applies the proven server actions.
/// Returns what the real transaction publishes.
fn run_with_signature(
    test: Test, calls: Array<Call>, signature: Span<felt252>,
) -> Result<Span<ServerAction>, Array<felt252>> {
    let mut spy = spy_messages_to_l1();
    start_cheat_signature(test.privacy.address, signature);
    let result = test.privacy.safe_execute_with_calls(calls);
    stop_cheat_signature(test.privacy.address);
    result?;
    let messages = spy.get_messages().messages;
    assert_eq!(messages.len(), 1);
    let (_from, message) = messages.at(0);
    let mut payload = message.payload.span();
    let _class_hash = payload.pop_front();
    let server_actions = Serde::<Span<ServerAction>>::deserialize(ref payload).unwrap();
    test.privacy.apply_actions(actions: server_actions);
    Ok(server_actions)
}

fn role_tx(
    test: Test, account: RoleAccount, client_actions: Span<ClientAction>,
) -> Result<Span<ServerAction>, Array<felt252>> {
    let calls = wrap(test, account.user, client_actions);
    let signature = agent_signature(account.user, account.key, calls.span(), @account.policy);
    run_with_signature(test, calls, signature)
}

fn owner_tx(
    test: Test, account: RoleAccount, client_actions: Span<ClientAction>,
) -> Result<Span<ServerAction>, Array<felt252>> {
    let calls = wrap(test, account.user, client_actions);
    start_cheat_transaction_hash(test.privacy.address, 0x1234);
    let result = run_with_signature(test, calls, owner_signature());
    stop_cheat_transaction_hash(test.privacy.address);
    result
}

/// Spend a received note of `amount_in` (sent by `sender`): pay `recipient` and keep the change.
fn payment_actions(
    s: Scene, payer: User, sender: User, amount_in: u128, recipient: User, amount: u128,
) -> Span<ClientAction> {
    let token = s.token.contract_address();
    // Phases must not regress: both channels first, then both subchannels.
    let to_recipient = open_channel(payer, recipient, token, 0);
    let to_self = open_channel(payer, payer, token, 1);
    let mut actions = array![*to_recipient[0], *to_self[0], *to_recipient[1], *to_self[1]];
    actions
        .append(
            ClientAction::UseNote(
                UseNoteInput { channel_key: sender.compute_channel_key(recipient: payer), token, index: 0 },
            ),
        );
    actions.append(ClientAction::CreateEncNote(note(recipient, token, amount, 0)));
    actions.append(ClientAction::CreateEncNote(note(payer, token, amount_in - amount, 0)));
    actions.span()
}

fn agent_payment(s: Scene, recipient: User, amount: u128) -> Span<ClientAction> {
    payment_actions(s, s.agent.user, s.funder, 100, recipient, amount)
}

fn felts_of(actions: Span<ServerAction>) -> Span<felt252> {
    let mut out = array![];
    actions.serialize(ref out);
    out.span()
}

fn contains(haystack: Span<felt252>, needle: felt252) -> bool {
    for item in haystack {
        if *item == needle {
            return true;
        }
    }
    false
}

// ======================================================================= hidden agent rules

#[test]
fn test_agent_pays_allowed_supplier_privately() {
    let s = scene();
    let token = s.token.contract_address();
    let published = role_tx(s.test, s.agent, agent_payment(s, s.supplier, 50)).unwrap();

    let (note_id, expected) = s.agent.user.compute_enc_note(create_note_input: note(s.supplier, token, 50, 0));
    assert_eq!(s.test.privacy.get_note(:note_id), expected);
    let nullifier = s.agent.user.compute_nullifier(sender: s.funder, token_addr: token, index: 0);
    assert!(s.test.privacy.nullifier_exists(:nullifier));
    // Funds never left the pool.
    assert_eq!(s.token.balance_of(address: s.test.privacy.address), 100);
    // The hidden policy (sent in the virtual transaction's signature) never reaches the chain.
    let felts = felts_of(published);
    assert!(!contains(felts, 'a'), "policy salt leaked");
    assert!(!contains(felts, policy_commitment(@s.agent.policy)), "policy commitment published");
}

#[test]
fn test_agent_cannot_pay_a_stranger() {
    let s = scene();
    let result = role_tx(s.test, s.agent, agent_payment(s, s.stranger, 10));
    assert_panic_with_felt_error(:result, expected_error: errors::INVALID_SIGNATURE);
}

#[test]
fn test_agent_cannot_exceed_hidden_limit() {
    let s = scene();
    let result = role_tx(s.test, s.agent, agent_payment(s, s.supplier, LIMIT + 1));
    assert_panic_with_felt_error(:result, expected_error: errors::INVALID_SIGNATURE);
}

#[test]
fn test_agent_cannot_present_a_looser_policy() {
    let s = scene();
    let mut looser = s.agent;
    looser.policy.allowed_recipients = array![s.supplier.address, s.stranger.address].span();
    let result = role_tx(s.test, looser, agent_payment(s, s.stranger, 10));
    assert_panic_with_felt_error(:result, expected_error: errors::INVALID_SIGNATURE);
}

/// The pool falls back to `is_valid_signature` when custom validation fails. The agent key must not
/// pass there (otherwise the hidden policy would be bypassable).
#[test]
fn test_agent_cannot_bypass_policy_through_fallback() {
    let s = scene();
    let calls = wrap(s.test, s.agent.user, agent_payment(s, s.stranger, 10));
    start_cheat_transaction_hash(s.test.privacy.address, 0x1234);
    let (r, sig_s) = s.agent.key.sign(0x1234).unwrap();
    let result = run_with_signature(s.test, calls.clone(), array![r, sig_s].span());
    assert_panic_with_felt_error(:result, expected_error: errors::INVALID_SIGNATURE);
    let result = run_with_signature(s.test, calls, array![SIG_KIND_AGENT, r, sig_s].span());
    assert_panic_with_felt_error(:result, expected_error: errors::INVALID_SIGNATURE);
    stop_cheat_transaction_hash(s.test.privacy.address);
}

/// The owner (the NEAR MPC key of the Euthyna vault) keeps full control, outside the agent policy.
#[test]
fn test_owner_can_override_the_policy() {
    let s = scene();
    owner_tx(s.test, s.agent, agent_payment(s, s.stranger, 80)).unwrap();
    let token = s.token.contract_address();
    let (note_id, expected) = s.agent.user.compute_enc_note(create_note_input: note(s.stranger, token, 80, 0));
    assert_eq!(s.test.privacy.get_note(:note_id), expected);
}

/// The Starknet vault (multisig of the company's wallets) overrides the policy by approving the
/// exact private transaction hash. Only that hash is public on the vault; the payment stays private.
#[test]
fn test_vault_can_override_the_policy_by_approving_the_hash() {
    let s = scene();
    let unapproved = vault_tx(s.test, s.agent, agent_payment(s, s.stranger, 80), 0x5678);
    assert_panic_with_felt_error(result: unapproved, expected_error: errors::INVALID_SIGNATURE);
    vault_approves(s.vault, s.agent.user.address, 0x5678);
    vault_tx(s.test, s.agent, agent_payment(s, s.stranger, 80), 0x5678).unwrap();
    let token = s.token.contract_address();
    let (note_id, expected) = s.agent.user.compute_enc_note(create_note_input: note(s.stranger, token, 80, 0));
    assert_eq!(s.test.privacy.get_note(:note_id), expected);
}

/// A hash approved for one account does not authorize another account of the same vault.
#[test]
fn test_vault_approval_is_bound_to_the_account() {
    let s = scene();
    vault_approves(s.vault, s.agent_b.user.address, 0x5678);
    let result = vault_tx(s.test, s.agent, agent_payment(s, s.stranger, 80), 0x5678);
    assert_panic_with_felt_error(:result, expected_error: errors::INVALID_SIGNATURE);
}

// ======================================================================= unlinkable identities

/// The treasury funds two agents in one private transaction; each agent then pays the supplier.
/// Public data of the funding transaction never contains the treasury's address: nobody can tell
/// the two agents belong to the same company. (Known STRK20 leak: opening a channel publishes the
/// recipient address once, so each agent is seen as "received a channel", not from whom.)
#[test]
fn test_treasury_funds_agents_without_public_link() {
    let s = scene();
    let token = s.token.contract_address();
    // The treasury receives 100 from the funder (arrival from another chain).
    let mut test = s.test;
    fund_privately(ref test, s.token, s.funder, s.treasury.user, 1);

    let t = s.treasury.user;
    let a = s.agent.user;
    let b = s.agent_b.user;
    let to_a = open_channel(t, a, token, 0);
    let to_b = open_channel(t, b, token, 1);
    let mut actions = array![*to_a[0], *to_b[0], *to_a[1], *to_b[1]];
    actions
        .append(
            ClientAction::UseNote(
                UseNoteInput { channel_key: s.funder.compute_channel_key(recipient: t), token, index: 0 },
            ),
        );
    actions.append(ClientAction::CreateEncNote(note(a, token, 30, 0)));
    actions.append(ClientAction::CreateEncNote(note(b, token, 70, 0)));
    let published = role_tx(s.test, s.treasury, actions.span()).unwrap();

    let felts = felts_of(published);
    assert!(!contains(felts, t.into_felt()), "treasury address is public");
    assert!(!contains(felts, s.funder.address.into()), "funder address is public");
    assert!(!contains(felts, 30) && !contains(felts, 70), "amounts are public");

    // Agent B pays the supplier from the treasury's note: works with its own hidden rules.
    role_tx(s.test, s.agent_b, payment_actions(s, b, t, 70, s.supplier, 40)).unwrap();
    let (note_id, expected) = b.compute_enc_note(create_note_input: note(s.supplier, token, 40, 0));
    assert_eq!(s.test.privacy.get_note(:note_id), expected);
}

#[test]
fn test_treasury_operator_cannot_fund_outsiders() {
    let s = scene();
    let token = s.token.contract_address();
    let mut test = s.test;
    fund_privately(ref test, s.token, s.funder, s.treasury.user, 1);
    let result = role_tx(
        s.test, s.treasury, payment_actions(s, s.treasury.user, s.funder, 100, s.stranger, 10),
    );
    assert_panic_with_felt_error(:result, expected_error: errors::INVALID_SIGNATURE);
    let _ = token;
}

// ======================================================================= cross-chain exit

/// Funds arrive from chain A (public deposit by the source wallet), go to the treasury privately,
/// and leave in two parts to bridge deposit addresses for chains B and C, signed by the owner (the
/// NEAR MPC). The withdrawals publish only the exit address, token and amount: neither the source
/// wallet nor the treasury appears; the auditor alone can decrypt who withdrew.
#[test]
fn test_cross_chain_exit_breaks_the_link() {
    let s = scene();
    let token = s.token.contract_address();
    let mut test = s.test;
    fund_privately(ref test, s.token, s.funder, s.treasury.user, 1);
    let t = s.treasury.user;
    let exit_base: ContractAddress = EXIT_TO_BASE.try_into().unwrap();
    let exit_solana: ContractAddress = EXIT_TO_SOLANA.try_into().unwrap();
    let actions = array![
        ClientAction::UseNote(
            UseNoteInput { channel_key: s.funder.compute_channel_key(recipient: t), token, index: 0 },
        ),
        ClientAction::Withdraw(WithdrawInput { to_addr: exit_base, token, amount: 60, random: RANDOM }),
        ClientAction::Withdraw(
            WithdrawInput { to_addr: exit_solana, token, amount: 40, random: RANDOM + 1 },
        ),
    ];
    let published = owner_tx(s.test, s.treasury, actions.span()).unwrap();

    assert_eq!(s.token.balance_of(address: exit_base), 60);
    assert_eq!(s.token.balance_of(address: exit_solana), 40);
    let felts = felts_of(published);
    assert!(!contains(felts, s.funder.address.into()), "source wallet is public");
    assert!(!contains(felts, t.into_felt()), "treasury is public");
}

/// An agent cannot use withdrawals to exfiltrate funds when its role does not allow it.
#[test]
fn test_agent_cannot_withdraw_without_role() {
    let s = scene();
    let token = s.token.contract_address();
    // Balanced transaction (10 out, 90 back to itself): only the withdrawal breaks the role.
    let mut actions = open_channel(s.agent.user, s.agent.user, token, 0);
    actions
        .append(
            ClientAction::UseNote(
                UseNoteInput {
                    channel_key: s.funder.compute_channel_key(recipient: s.agent.user),
                    token,
                    index: 0,
                },
            ),
        );
    // Phase order: use notes, create notes, withdraw.
    actions.append(ClientAction::CreateEncNote(note(s.agent.user, token, 90, 0)));
    actions
        .append(
            ClientAction::Withdraw(
                WithdrawInput { to_addr: s.supplier.address, token, amount: 10, random: RANDOM },
            ),
        );
    let result = role_tx(s.test, s.agent, actions.span());
    assert_panic_with_felt_error(:result, expected_error: errors::INVALID_SIGNATURE);
}

// ======================================================================= read-only disclosure

/// The accountant receives the agent account's viewing key. From public storage alone they recover
/// who paid the agent and how much; they cannot move the funds.
#[test]
fn test_accountant_reads_with_viewing_key_but_cannot_spend() {
    let s = scene();
    let token = s.token.contract_address();
    let viewing_key = s.agent.user.private_key;

    // Read: incoming channel -> (channel key, sender) -> note -> amount.
    let enc_channel = s.agent.user.get_channel_info(channel_index: 0);
    let (channel_key, sender) = decrypt_channel_info(
        enc_channel_info: enc_channel, recipient_private_key: viewing_key,
    );
    assert_eq!(sender, s.funder.address);
    let note_id = compute_note_id(:channel_key, :token, index: 0);
    let stored = s.test.privacy.get_note(:note_id);
    assert_eq!(decode_note_amount(packed_value: stored.packed_value, :channel_key, :token, index: 0), 100);

    // Spend attempt with the viewing key but without the agent's signing key: refused.
    let accountant: StarkCurveKeyPair = KeyPairTrait::from_secret_key('ACCOUNTANT');
    let mut forged = s.agent;
    forged.key = accountant;
    let result = role_tx(s.test, forged, agent_payment(s, s.supplier, 10));
    assert_panic_with_felt_error(:result, expected_error: errors::INVALID_SIGNATURE);
}

#[generate_trait]
impl UserFeltImpl of UserFeltTrait {
    fn into_felt(self: User) -> felt252 {
        self.address.into()
    }
}

/// A dedicated "exit" role: the agent may withdraw, but only to the bridge address of its route
/// and within its cap.
#[test]
fn test_exit_role_withdraws_only_to_its_bridge() {
    let s = scene();
    let token = s.token.contract_address();
    let exit_base: ContractAddress = EXIT_TO_BASE.try_into().unwrap();
    let mut test = s.test;
    let mut exit_policy = policy_for(token, array![exit_base].span(), 50, 'exit');
    exit_policy.allow_withdraw = true;
    let exit_agent = deploy_role_account(ref test, 'EXIT_AGENT', exit_policy);
    role_tx(test, exit_agent, [ClientAction::SetViewingKey(SetViewingKeyInput { random: RANDOM })].span())
        .unwrap();
    fund_privately(ref test, s.token, s.funder, exit_agent.user, 1);
    let test = test;

    let withdraw = |to: ContractAddress, amount: u128| {
        let mut actions = open_channel(exit_agent.user, exit_agent.user, token, 0);
        actions
            .append(
                ClientAction::UseNote(
                    UseNoteInput {
                        channel_key: s.funder.compute_channel_key(recipient: exit_agent.user),
                        token,
                        index: 0,
                    },
                ),
            );
        actions.append(ClientAction::CreateEncNote(note(exit_agent.user, token, 100 - amount, 0)));
        actions.append(ClientAction::Withdraw(WithdrawInput { to_addr: to, token, amount, random: RANDOM }));
        role_tx(test, exit_agent, actions.span())
    };
    // Elsewhere: refused. Over the cap: refused. To its bridge within the cap: done.
    assert_panic_with_felt_error(
        result: withdraw(s.stranger.address, 10), expected_error: errors::INVALID_SIGNATURE,
    );
    assert_panic_with_felt_error(result: withdraw(exit_base, 51), expected_error: errors::INVALID_SIGNATURE);
    withdraw(exit_base, 50).unwrap();
    assert_eq!(s.token.balance_of(address: exit_base), 50);
}
