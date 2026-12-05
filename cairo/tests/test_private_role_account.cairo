use euthyna_starknet::policy::{PrivateRolePolicy, TokenLimit, policy_commitment};
use euthyna_starknet::pool_types::{
    CreateEncNoteInput, InvokeExternalInput, OpenChannelInput, PoolClientAction, UseNoteInput,
    WithdrawInput,
};
use euthyna_starknet::private_role_account::{
    IAccountDispatcher, IAccountDispatcherTrait, IAccountSafeDispatcher,
    IAccountSafeDispatcherTrait, ICustomSignatureValidationDispatcher,
    ICustomSignatureValidationDispatcherTrait, ICustomSignatureValidationSafeDispatcher,
    ICustomSignatureValidationSafeDispatcherTrait, IPrivateRoleAccountDispatcher,
    IPrivateRoleAccountDispatcherTrait, IPrivateRoleAccountSafeDispatcher,
    IPrivateRoleAccountSafeDispatcherTrait, ISRC5Dispatcher, ISRC5DispatcherTrait, SIG_KIND_AGENT,
    SIG_KIND_OWNER, agent_message_hash,
};
use snforge_std::signature::stark_curve::{
    StarkCurveKeyPair, StarkCurveKeyPairImpl, StarkCurveSignerImpl,
};
use snforge_std::signature::{KeyPairTrait, SignerTrait};
use snforge_std::{
    CheatSpan, ContractClassTrait, DeclareResultTrait, cheat_caller_address, cheat_signature,
    cheat_transaction_hash, declare, start_cheat_block_timestamp_global,
};
use starknet::account::Call;
use starknet::{ContractAddress, VALIDATED};

const POOL: felt252 = 'POOL';
const TOKEN: felt252 = 'USDC';
const SUPPLIER: felt252 = 'SUPPLIER';
const STRANGER: felt252 = 'STRANGER';
const SWAP: felt252 = 'SWAP_ANONYMIZER';
const NOW: u64 = 1_800_000_000;
// scripts/vectors/eth_vectors.py: private key 0x11..11, signature over hash 0x1234.
const OWNER: felt252 = 0x19E7E376E7C213B7E7e7e46cc70A5dD086DAff2A;
const OWNER_R: u256 = 0xeba812471ed1ddaa54e5ce9a73156f3faed41a4cfbbbc026ab043bdeff2f72a6;
const OWNER_S: u256 = 0x3653effd7e441e95e8c3e6067f25ee608e8cc6636ee420509e295f3ffebc717d;
const OWNER_V: felt252 = 1;

fn a(value: felt252) -> ContractAddress {
    value.try_into().unwrap()
}

fn policy() -> PrivateRolePolicy {
    PrivateRolePolicy {
        expires_at: NOW + 3600,
        token_limits: array![TokenLimit { token: a(TOKEN), max_amount: 1000 }].span(),
        allowed_recipients: array![a(SUPPLIER)].span(),
        allow_withdraw: false,
        allowed_contracts: array![a(SWAP)].span(),
        salt: 'salt',
    }
}

#[derive(Drop)]
struct Setup {
    account: ContractAddress,
    key: StarkCurveKeyPair,
}

fn setup() -> Setup {
    start_cheat_block_timestamp_global(NOW);
    let key: StarkCurveKeyPair = KeyPairTrait::from_secret_key('AGENT');
    let class = declare("PrivateRoleAccount").unwrap().contract_class();
    let (account, _) = class
        .deploy(@array![POOL, OWNER, key.public_key, policy_commitment(@policy()), 0])
        .unwrap();
    Setup { account, key }
}

fn pool_calls(account: ContractAddress, actions: Span<PoolClientAction>) -> Span<Call> {
    let mut calldata = array![];
    account.serialize(ref calldata);
    'VIEWING_PRIVATE_KEY'.serialize(ref calldata);
    actions.serialize(ref calldata);
    array![Call { to: a(POOL), selector: selector!("compile_actions"), calldata: calldata.span() }]
        .span()
}

fn agent_signature(
    account: ContractAddress, key: StarkCurveKeyPair, calls: Span<Call>, policy: @PrivateRolePolicy,
) -> Span<felt252> {
    let hash = agent_message_hash(
        starknet::get_tx_info().chain_id, account, calls, array![].span(),
    );
    let (r, s) = key.sign(hash).unwrap();
    let mut sig = array![r, s];
    policy.serialize(ref sig);
    sig.span()
}

fn note_to(recipient: felt252, amount: u128) -> PoolClientAction {
    PoolClientAction::CreateEncNote(
        CreateEncNoteInput {
            recipient_addr: a(recipient),
            recipient_public_key: 1,
            token: a(TOKEN),
            amount,
            index: 0,
            salt: 2,
        },
    )
}

fn use_note() -> PoolClientAction {
    PoolClientAction::UseNote(UseNoteInput { channel_key: 1, token: a(TOKEN), index: 0 })
}

#[feature("safe_dispatcher")]
fn custom_error(account: ContractAddress, calls: Span<Call>, sig: Span<felt252>) -> felt252 {
    let result = ICustomSignatureValidationSafeDispatcher { contract_address: account }
        .is_custom_signature_valid(calls, array![].span(), sig);
    *result.unwrap_err().at(0)
}

#[test]
fn test_supports_pool_custom_validation() {
    let Setup { account, key: _ } = setup();
    let src5 = ISRC5Dispatcher { contract_address: account };
    assert!(src5.supports_interface(selector!("is_custom_signature_valid")));
    assert!(
        src5.supports_interface(0x2ceccef7f994940b3962a6c67e0ba4fcd37df7d131417c604f91e03caecc1cd)
    );
}

#[test]
fn test_payment_within_hidden_policy_is_accepted() {
    let Setup { account, key } = setup();
    // Pay the supplier and keep the change in a note to self (not counted in the limit).
    let calls = pool_calls(
        account,
        array![
            use_note(), note_to(SUPPLIER, 600),
            PoolClientAction::CreateEncNote(
                CreateEncNoteInput {
                    recipient_addr: account,
                    recipient_public_key: 1,
                    token: a(TOKEN),
                    amount: 5000,
                    index: 1,
                    salt: 3,
                },
            ),
        ]
            .span(),
    );
    let sig = agent_signature(account, key, calls, @policy());
    let result = ICustomSignatureValidationDispatcher { contract_address: account }
        .is_custom_signature_valid(calls, array![].span(), sig);
    assert_eq!(result, VALIDATED);
}

#[test]
fn test_stranger_recipient_is_refused() {
    let Setup { account, key } = setup();
    let calls = pool_calls(account, array![use_note(), note_to(STRANGER, 1)].span());
    let sig = agent_signature(account, key, calls, @policy());
    assert_eq!(custom_error(account, calls, sig), 'RECIPIENT_NOT_ALLOWED');
}

#[test]
fn test_split_payments_over_limit_are_refused() {
    let Setup { account, key } = setup();
    let calls = pool_calls(
        account, array![use_note(), note_to(SUPPLIER, 600), note_to(SUPPLIER, 401)].span(),
    );
    let sig = agent_signature(account, key, calls, @policy());
    assert_eq!(custom_error(account, calls, sig), 'AMOUNT_OVER_LIMIT');
}

#[test]
fn test_withdraw_is_refused_when_not_allowed() {
    let Setup { account, key } = setup();
    let calls = pool_calls(
        account,
        array![
            use_note(),
            PoolClientAction::Withdraw(
                WithdrawInput { to_addr: a(SUPPLIER), token: a(TOKEN), amount: 1, random: 9 },
            ),
        ]
            .span(),
    );
    let sig = agent_signature(account, key, calls, @policy());
    assert_eq!(custom_error(account, calls, sig), 'WITHDRAW_NOT_ALLOWED');
}

#[test]
fn test_channel_to_stranger_is_refused() {
    let Setup { account, key } = setup();
    let calls = pool_calls(
        account,
        array![
            PoolClientAction::OpenChannel(
                OpenChannelInput { recipient_addr: a(STRANGER), index: 0, random: 1, salt: 2 },
            ),
        ]
            .span(),
    );
    let sig = agent_signature(account, key, calls, @policy());
    assert_eq!(custom_error(account, calls, sig), 'RECIPIENT_NOT_ALLOWED');
}

#[test]
fn test_invoke_only_allowed_contracts() {
    let Setup { account, key } = setup();
    let ok = pool_calls(
        account,
        array![
            PoolClientAction::InvokeExternal(
                InvokeExternalInput { contract_address: a(SWAP), calldata: array![].span() },
            ),
        ]
            .span(),
    );
    let sig = agent_signature(account, key, ok, @policy());
    assert_eq!(
        ICustomSignatureValidationDispatcher { contract_address: account }
            .is_custom_signature_valid(ok, array![].span(), sig),
        VALIDATED,
    );
    let bad = pool_calls(
        account,
        array![
            PoolClientAction::InvokeExternal(
                InvokeExternalInput { contract_address: a('DRAINER'), calldata: array![].span() },
            ),
        ]
            .span(),
    );
    let sig = agent_signature(account, key, bad, @policy());
    assert_eq!(custom_error(account, bad, sig), 'CONTRACT_NOT_ALLOWED');
}

#[test]
fn test_forged_policy_is_refused() {
    let Setup { account, key } = setup();
    let mut forged = policy();
    forged.allowed_recipients = array![a(STRANGER)].span();
    let calls = pool_calls(account, array![use_note(), note_to(STRANGER, 1)].span());
    let sig = agent_signature(account, key, calls, @forged);
    assert_eq!(custom_error(account, calls, sig), 'COMMITMENT_MISMATCH');
}

#[test]
fn test_other_key_is_refused() {
    let Setup { account, key: _ } = setup();
    let attacker: StarkCurveKeyPair = KeyPairTrait::from_secret_key('ATTACKER');
    let calls = pool_calls(account, array![use_note(), note_to(SUPPLIER, 1)].span());
    let sig = agent_signature(account, attacker, calls, @policy());
    assert_eq!(custom_error(account, calls, sig), 'INVALID_SIGNATURE');
}

#[test]
fn test_actions_for_another_user_are_refused() {
    let Setup { account, key } = setup();
    let calls = pool_calls(a('OTHER_ACCOUNT'), array![use_note()].span());
    let sig = agent_signature(account, key, calls, @policy());
    assert_eq!(custom_error(account, calls, sig), 'WRONG_USER');
}

#[test]
fn test_expired_role_is_refused() {
    let Setup { account, key } = setup();
    start_cheat_block_timestamp_global(NOW + 3601);
    let calls = pool_calls(account, array![use_note(), note_to(SUPPLIER, 1)].span());
    let sig = agent_signature(account, key, calls, @policy());
    assert_eq!(custom_error(account, calls, sig), 'ROLE_EXPIRED');
}

#[test]
fn test_is_valid_signature_rejects_agent_and_accepts_owner() {
    let Setup { account, key } = setup();
    let acc = IAccountDispatcher { contract_address: account };
    // Agent signature through the pool fallback path (cases II/III) must not validate.
    let (r, s) = key.sign(0x1234).unwrap();
    assert_eq!(acc.is_valid_signature(0x1234, array![r, s]), 0);
    assert_eq!(acc.is_valid_signature(0x1234, array![SIG_KIND_AGENT, r, s]), 0);
    // Owner (secp256k1 from the NEAR MPC) validates.
    let owner_sig = array![
        SIG_KIND_OWNER, OWNER_R.low.into(), OWNER_R.high.into(), OWNER_S.low.into(),
        OWNER_S.high.into(), OWNER_V,
    ];
    assert_eq!(acc.is_valid_signature(0x1234, owner_sig), VALIDATED);
    let bad_owner_sig = array![
        SIG_KIND_OWNER, OWNER_R.low.into(), OWNER_R.high.into(), OWNER_S.low.into(),
        OWNER_S.high.into(), 0,
    ];
    assert_eq!(acc.is_valid_signature(0x1234, bad_owner_sig), 0);
}

#[test]
#[feature("safe_dispatcher")]
fn test_agent_public_path_is_limited_to_pool_approve() {
    let Setup { account, key } = setup();
    let (r, s) = key.sign(0xabc).unwrap();
    let approve = Call {
        to: a(TOKEN), selector: selector!("approve"), calldata: array![POOL, 100, 0].span(),
    };
    cheat_transaction_hash(account, 0xabc, CheatSpan::TargetCalls(1));
    cheat_signature(account, array![SIG_KIND_AGENT, r, s].span(), CheatSpan::TargetCalls(1));
    assert_eq!(
        IAccountDispatcher { contract_address: account }.__validate__(array![approve]), VALIDATED
    );

    let transfer = Call {
        to: a(TOKEN), selector: selector!("transfer"), calldata: array![STRANGER, 100, 0].span(),
    };
    cheat_transaction_hash(account, 0xabc, CheatSpan::TargetCalls(1));
    cheat_signature(account, array![SIG_KIND_AGENT, r, s].span(), CheatSpan::TargetCalls(1));
    let result = IAccountSafeDispatcher { contract_address: account }
        .__validate__(array![transfer]);
    assert_eq!(*result.unwrap_err().at(0), 'AGENT_CALL_FORBIDDEN');

    let approve_stranger = Call {
        to: a(TOKEN), selector: selector!("approve"), calldata: array![STRANGER, 100, 0].span(),
    };
    cheat_transaction_hash(account, 0xabc, CheatSpan::TargetCalls(1));
    cheat_signature(account, array![SIG_KIND_AGENT, r, s].span(), CheatSpan::TargetCalls(1));
    let result = IAccountSafeDispatcher { contract_address: account }
        .__validate__(array![approve_stranger]);
    assert_eq!(*result.unwrap_err().at(0), 'AGENT_CALL_FORBIDDEN');
}

#[test]
#[feature("safe_dispatcher")]
fn test_policy_rotation_only_by_self() {
    let Setup { account, key: _ } = setup();
    let result = IPrivateRoleAccountSafeDispatcher { contract_address: account }
        .set_policy_commitment('new');
    assert_eq!(*result.unwrap_err().at(0), 'ONLY_SELF');
    cheat_caller_address(account, account, CheatSpan::TargetCalls(1));
    IPrivateRoleAccountDispatcher { contract_address: account }.set_policy_commitment('new');
    assert_eq!(
        IPrivateRoleAccountDispatcher { contract_address: account }.get_policy_commitment(), 'new',
    );
}
