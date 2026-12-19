// Payloads beyond EVM transactions (cairo/src/payloads.cairo), with vectors from
// client/scripts/payload_vectors.mjs (viem for EIP-712 and personal_sign, the BIP143 example).
use euthyna_starknet::conditions::{
    AnyPermission, BitcoinPermission, Condition, DelegationPermission, OP_ALLOWANCE,
    OP_ALLOWANCE_PRICED, OP_AND, OP_ARRAY_EVERY, OP_BITMASK, OP_EQ, OP_EQ_BYTES, OP_EQ_SELF,
    OP_LEN_LTE, OP_LT, OP_OR, Permission, PermissionWitness, PersonalPermission, SOLANA_ACCOUNT,
    SolanaPermission, TypedPermission, permission_leaf,
};
use euthyna_starknet::eth_tx::Eip1559Tx;
use euthyna_starknet::gate_policy::{BudgetRule, GatePolicy};
use euthyna_starknet::payloads::{
    BitcoinPayload, BtcInput, BtcOutput, DelegationPayload, PersonalPayload, RolePayload,
    SignTarget, SolanaPayload, TypedPayload, check_payload, p2wpkh_script,
};
use euthyna_starknet::role_tree::hash_pair;

const NOW: u64 = 1_800_000_000;
const PKH: u256 = 0x1d0f172a0ecb48aee1be1f2687d2963ae33f71a1;
const SELF_EVM: felt252 = 0x5e1f5e1f5e1f5e1f5e1f5e1f5e1f5e1f5e1f5e1f;
const SOL_SELF: u256 = 0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;
const SOL_TO: u256 = 0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb;
const COMPUTE_BUDGET: u256 = 0x0306466fe5211732ffecadba72c39be7bc8ce5bbc5f7126b2c439b3a40000000;

fn cond(parent: u32, op: u8, param: u32, value: u256) -> Condition {
    Condition { parent, op, param, value }
}

/// A policy whose only permissions are `permissions` (a tree of 1 or 2 leaves).
fn policy_with(permissions: Span<AnyPermission>) -> GatePolicy {
    let (root, depth) = if permissions.len() == 1 {
        (permission_leaf(permissions[0]), 0)
    } else {
        (hash_pair(permission_leaf(permissions[0]), permission_leaf(permissions[1])), 1)
    };
    GatePolicy {
        expires_at: NOW + 86400,
        chain_ids: array![].span(),
        max_value: 0,
        max_gas_cost: 0,
        allowed_targets: array![].span(),
        erc20_limits: array![].span(),
        erc20_recipients: array![].span(),
        budget: BudgetRule { period: 0, limit: 0 },
        conditions: array![].span(),
        permissions_root: root,
        permissions_depth: depth,
        self_address: SELF_EVM.try_into().unwrap(),
        final_above: 0,
        salt: 'payloads',
    }
}

fn witnesses(permissions: Span<AnyPermission>) -> Span<PermissionWitness> {
    if permissions.len() == 1 {
        return array![
            PermissionWitness {
                permission: permissions[0].clone(), index: 0, siblings: array![].span(),
            },
        ]
            .span();
    }
    array![
        PermissionWitness {
            permission: permissions[0].clone(),
            index: 0,
            siblings: array![permission_leaf(permissions[1])].span(),
        },
        PermissionWitness {
            permission: permissions[1].clone(),
            index: 1,
            siblings: array![permission_leaf(permissions[0])].span(),
        },
    ]
        .span()
}

fn run(permissions: Array<AnyPermission>, payload: RolePayload) -> (Array<SignTarget>, u256, u256) {
    let p = permissions.span();
    check_payload(@policy_with(p), @payload, witnesses(p), NOW)
}

// ---------------------------------------------------------------- Bitcoin

fn script_a() -> ByteArray {
    let mut b: ByteArray = Default::default();
    b.append_word(0x76a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac, 25);
    b
}

fn script_b() -> ByteArray {
    let mut b: ByteArray = Default::default();
    b.append_word(0x76a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac, 25);
    b
}

/// The BIP143 native P2WPKH example (input 1 spends the P2WPKH output).
fn bip143_tx() -> BitcoinPayload {
    BitcoinPayload {
        network: 'bitcoin',
        version: 1,
        inputs: array![
            BtcInput {
                txid: 0xfff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f,
                vout: 0,
                amount: 625000000,
                sequence: 0xffffffee,
            },
            BtcInput {
                txid: 0xef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a,
                vout: 1,
                amount: 600000000,
                sequence: 0xffffffff,
            },
        ]
            .span(),
        outputs: array![
            BtcOutput { amount: 112340000, script: script_a() },
            BtcOutput { amount: 223450000, script: script_b() },
        ]
            .span(),
        locktime: 17,
    }
}

fn btc_permission(recipients: Array<u256>, max_amount: u64, max_fee: u64) -> AnyPermission {
    AnyPermission::Bitcoin(
        BitcoinPermission {
            network: 'bitcoin',
            self_pubkey_hash: PKH,
            recipients: recipients.span(),
            max_amount,
            max_fee,
            price: 100_000_000_000 // 100,000 USD per bitcoin, in micro-USD
        },
    )
}

fn both() -> Array<u256> {
    array![
        0x4a984a43a8e27e485573da922dd6b9f6200daff787f56678547a862ebb410d6d,
        0x9ec4997ca9a9916e0e2b25239d93363ed29f75daafd3dbcb1ac8234bce90e0c2
    ]
}

#[test]
fn test_bitcoin_bip143_vector_and_one_signature_per_input() {
    let (targets, digest, charged) = run(
        array![btc_permission(both(), 400_000_000, 900_000_000)], RolePayload::Bitcoin(bip143_tx()),
    );
    assert_eq!(targets.len(), 2);
    assert_eq!(
        *targets[1].hash, 0xc37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670
    );
    assert_eq!(
        *targets[0].hash, 0x3540ba3dccd7af0db829bae86c44164ba8e487675549ee8b5b47b6dd74bd7694
    );
    assert_eq!(*targets[0].chain, 'bitcoin');
    assert_eq!(*targets[0].domain, 0);
    assert_eq!(digest, 0xc94659727f9c6395117d61dd69db66d1ea9edb80d6d8f0397469200f1d5d27b1);
    // Sent 335,790,000 + fee 889,210,000 sats at 100,000 USD.
    assert_eq!(charged, 1_225_000_000_000);
}

#[test]
#[should_panic(expected: 'OUTPUT_NOT_ALLOWED')]
fn test_bitcoin_output_to_an_unlisted_script() {
    run(
        array![
            btc_permission(
                array![0x4a984a43a8e27e485573da922dd6b9f6200daff787f56678547a862ebb410d6d],
                400_000_000,
                900_000_000
            )
        ],
        RolePayload::Bitcoin(bip143_tx()),
    );
}

#[test]
#[should_panic(expected: 'FEE_OVER_LIMIT')]
fn test_bitcoin_fee_cap() {
    run(array![btc_permission(both(), 400_000_000, 1_000)], RolePayload::Bitcoin(bip143_tx()));
}

#[test]
#[should_panic(expected: 'AMOUNT_OVER_LIMIT')]
fn test_bitcoin_amount_cap() {
    run(array![btc_permission(both(), 1_000, 900_000_000)], RolePayload::Bitcoin(bip143_tx()));
}

#[test]
fn test_bitcoin_change_to_the_wallet_is_not_spent() {
    let mut tx = bip143_tx();
    tx
        .outputs =
            array![
                BtcOutput { amount: 112340000, script: script_a() },
                BtcOutput { amount: 1_100_000_000, script: p2wpkh_script(PKH) },
            ]
        .span();
    // Sent 112,340,000, fee 12,660,000.
    let (_, _, charged) = run(
        array![
            btc_permission(
                array![0x4a984a43a8e27e485573da922dd6b9f6200daff787f56678547a862ebb410d6d],
                200_000_000,
                20_000_000
            )
        ],
        RolePayload::Bitcoin(tx),
    );
    assert_eq!(charged, (112_340_000 + 12_660_000) * 1000);
}

// ---------------------------------------------------------------- EIP-712 and personal_sign

fn permit_encoded() -> ByteArray {
    let mut b: ByteArray = Default::default();
    b.append_word(0x6e71edae12b1b97f4d1f60370fef10105fa2faae0126114a169c64845d6126, 31);
    b.append_word(0xc90000000000000000000000005e1f5e1f5e1f5e1f5e1f5e1f5e1f5e1f5e1f, 31);
    b.append_word(0x5e1f0000000000000000000000002222222222222222222222222222222222, 31);
    b.append_word(0x22222200000000000000000000000000000000000000000000000000000000, 31);
    b.append_word(0x004c4b40000000000000000000000000000000000000000000000000000000, 31);
    b.append_word(0x00000000000000000000000000000000000000000000000000000000000000, 31);
    b.append_word(0x0000713fb300, 6);
    b
}


fn permit_permission(spender: u256) -> AnyPermission {
    AnyPermission::Typed(
        TypedPermission {
            chain_id: 8453,
            domain_separator: 0x2fa7265e7c5d81118673727957699e4d68f74cd74b7db77da710fe8a2c7834f,
            type_hash: 0x6e71edae12b1b97f4d1f60370fef10105fa2faae0126114a169c64845d6126c9,
            // owner is us, spender is the router, value charged (USDC), deadline before 2e9
            conditions: array![
                cond(0, OP_AND, 0, 0), cond(0, OP_EQ_SELF, 0, 0), cond(0, OP_EQ, 1, spender),
                cond(0, OP_ALLOWANCE, 2, 6), cond(0, OP_LT, 4, 2_000_000_000),
            ]
                .span(),
        },
    )
}

fn permit() -> RolePayload {
    RolePayload::Typed(
        TypedPayload {
            chain_id: 8453,
            domain_separator: 0x2fa7265e7c5d81118673727957699e4d68f74cd74b7db77da710fe8a2c7834f,
            encoded: permit_encoded(),
        },
    )
}

#[test]
fn test_typed_permit_matches_viem_and_is_charged() {
    let (targets, digest, charged) = run(
        array![permit_permission(0x2222222222222222222222222222222222222222)], permit(),
    );
    assert_eq!(digest, 0xe2be12b98c2c243f4479eb923a59cc6bafdc0f17f28bd71b650cf017c51e0954);
    assert_eq!(
        *targets[0].hash, 0xe2be12b98c2c243f4479eb923a59cc6bafdc0f17f28bd71b650cf017c51e0954
    );
    assert_eq!(*targets[0].chain, 8453);
    assert_eq!(charged, 5_000_000);
}

#[test]
#[should_panic(expected: 'PARAMETER_NOT_ALLOWED')]
fn test_typed_permit_to_another_spender() {
    run(array![permit_permission(0x6666)], permit());
}

#[test]
#[should_panic(expected: 'FUNCTION_NOT_ALLOWED')]
fn test_typed_data_of_another_domain() {
    run(
        array![permit_permission(0x2222222222222222222222222222222222222222)],
        RolePayload::Typed(
            TypedPayload { chain_id: 8453, domain_separator: 1, encoded: permit_encoded() },
        ),
    );
}

#[test]
#[should_panic(expected: 'WRONG_PERMISSION_KIND')]
fn test_a_permission_of_another_kind() {
    run(array![btc_permission(both(), 1, 1)], permit());
}

fn login() -> ByteArray {
    "Sign in to Euthyna: 42"
}

#[test]
fn test_personal_message() {
    let one = AnyPermission::Personal(
        PersonalPermission {
            chain_id: 1,
            message_hash: 0x5d9f94334fdc15d12b634e92ad12269b0613ace64df84ceee93c71ae073531ab,
        },
    );
    let payload = RolePayload::Personal(PersonalPayload { chain_id: 1, message: login() });
    let (targets, _, _) = run(array![one], payload);
    assert_eq!(
        *targets[0].hash, 0x1179ee322f818dd9747d8cefb12da25a12debddd5ec1306d7f14033dc4e616a8
    );
    let any = AnyPermission::Personal(PersonalPermission { chain_id: 1, message_hash: 0 });
    run(array![any], RolePayload::Personal(PersonalPayload { chain_id: 1, message: "other" }));
}

#[test]
#[should_panic(expected: 'PARAMETER_NOT_ALLOWED')]
fn test_personal_message_not_listed() {
    let one = AnyPermission::Personal(
        PersonalPermission {
            chain_id: 1,
            message_hash: 0x5d9f94334fdc15d12b634e92ad12269b0613ace64df84ceee93c71ae073531ab,
        },
    );
    run(array![one], RolePayload::Personal(PersonalPayload { chain_id: 1, message: "other" }));
}

// ---------------------------------------------------------------- Solana

fn sol_transfer() -> ByteArray {
    let mut b: ByteArray = Default::default();
    b.append_word(0x01000103aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa, 31);
    b.append_word(0xaaaaaaaaaabbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb, 31);
    b.append_word(0xbbbbbbbbbbbb00000000000000000000000000000000000000000000000000, 31);
    b.append_word(0x00000000000000111111111111111111111111111111111111111111111111, 31);
    b.append_word(0x111111111111111101020200010c020000000065cd1d00000000, 26);
    b
}
fn sol_transfer_v0() -> ByteArray {
    let mut b: ByteArray = Default::default();
    b.append_word(0x8001000103aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa, 31);
    b.append_word(0xaaaaaaaaaaaabbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb, 31);
    b.append_word(0xbbbbbbbbbbbbbb000000000000000000000000000000000000000000000000, 31);
    b.append_word(0x00000000000000001111111111111111111111111111111111111111111111, 31);
    b.append_word(0x11111111111111111101020200010c020000000065cd1d0000000000, 28);
    b
}
fn sol_two() -> ByteArray {
    let mut b: ByteArray = Default::default();
    b.append_word(0x01000204aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa, 31);
    b.append_word(0xaaaaaaaaaabbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb, 31);
    b.append_word(0xbbbbbbbbbbbb00000000000000000000000000000000000000000000000000, 31);
    b.append_word(0x000000000000000306466fe5211732ffecadba72c39be7bc8ce5bbc5f7126b, 31);
    b.append_word(0x2c439b3a400000001111111111111111111111111111111111111111111111, 31);
    b.append_word(0x1111111111111111110203000502400d0300020200010c020000000065cd1d, 31);
    b.append_word(0x00000000, 4);
    b
}

fn system_transfer(to: u256) -> AnyPermission {
    let mut prefix: ByteArray = Default::default();
    prefix.append_word(0x02000000, 4);
    AnyPermission::Solana(
        SolanaPermission {
            cluster: 'solana',
            program: 0,
            data_prefix: prefix,
            self_key: SOL_SELF,
            // from us, to `to`, lamports charged at 150 USD per SOL
            conditions: array![
                cond(0, OP_AND, 0, 0), cond(0, OP_EQ_SELF, SOLANA_ACCOUNT, 0),
                cond(0, OP_EQ, SOLANA_ACCOUNT + 1, to),
                cond(0, OP_ALLOWANCE_PRICED, 4, 150_000_000 * 256 + 9),
            ]
                .span(),
        },
    )
}

fn compute_budget() -> AnyPermission {
    let mut prefix: ByteArray = Default::default();
    prefix.append_byte(2);
    AnyPermission::Solana(
        SolanaPermission {
            cluster: 'solana',
            program: COMPUTE_BUDGET,
            data_prefix: prefix,
            self_key: SOL_SELF,
            conditions: array![].span(),
        },
    )
}

#[test]
fn test_solana_transfer_legacy_and_v0() {
    let (targets, digest, charged) = run(
        array![system_transfer(SOL_TO)],
        RolePayload::Solana(SolanaPayload { cluster: 'solana', message: sol_transfer() }),
    );
    assert_eq!(*targets[0].domain, 1);
    assert_eq!(*targets[0].chain, 'solana');
    assert_eq!(digest, 0x2bd2a2e7348824f71baf53f7046ae8635725bcd795b1263f7119fef203455d85);
    assert_eq!(charged, 75_000_000); // 0.5 SOL at 150 USD
    let (_, _, charged) = run(
        array![system_transfer(SOL_TO)],
        RolePayload::Solana(SolanaPayload { cluster: 'solana', message: sol_transfer_v0() }),
    );
    assert_eq!(charged, 75_000_000);
}

#[test]
fn test_solana_one_permission_per_instruction() {
    let (_, _, charged) = run(
        array![compute_budget(), system_transfer(SOL_TO)],
        RolePayload::Solana(SolanaPayload { cluster: 'solana', message: sol_two() }),
    );
    assert_eq!(charged, 75_000_000);
}

#[test]
#[should_panic(expected: 'PERMISSION_COUNT')]
fn test_solana_an_instruction_without_permission() {
    run(
        array![system_transfer(SOL_TO)],
        RolePayload::Solana(SolanaPayload { cluster: 'solana', message: sol_two() }),
    );
}

#[test]
#[should_panic(expected: 'PARAMETER_NOT_ALLOWED')]
fn test_solana_transfer_to_someone_else() {
    run(
        array![system_transfer(0x1234)],
        RolePayload::Solana(SolanaPayload { cluster: 'solana', message: sol_transfer() }),
    );
}

#[test]
#[should_panic(expected: 'FUNCTION_NOT_ALLOWED')]
fn test_solana_other_cluster() {
    run(
        array![system_transfer(SOL_TO)],
        RolePayload::Solana(SolanaPayload { cluster: 'solana-devnet', message: sol_transfer() }),
    );
}

#[test]
#[should_panic(expected: 'BAD_MESSAGE')]
fn test_solana_trailing_bytes() {
    let mut message = sol_transfer();
    message.append_byte(0);
    run(
        array![system_transfer(SOL_TO)],
        RolePayload::Solana(SolanaPayload { cluster: 'solana', message }),
    );
}

// ---------------------------------------------------------------- dynamic ABI parameters

fn dyn_ok() -> ByteArray {
    let mut b: ByteArray = Default::default();
    b.append_word(0xb3c15783000000000000000000000000000000000000000000000000000000, 31);
    b.append_word(0x00000000600000000000000000000000000000000000000000000000000000, 31);
    b.append_word(0x0000000000a000000000000000000000000000000000000000000000000000, 31);
    b.append_word(0x00000000001201000000000000000000000000000000000000000000000000, 31);
    b.append_word(0x0000000000000004deadbeef00000000000000000000000000000000000000, 31);
    b.append_word(0x00000000000000000000000000000000000000000000000000000000000000, 31);
    b.append_word(0x00000000000000000003000000000000000000000000111111111111111111, 31);
    b.append_word(0x11111111111111111111110000000000000000000000002222222222222222, 31);
    b.append_word(0x22222222222222222222222200000000000000000000000011111111111111, 31);
    b.append_word(0x11111111111111111111111111, 13);
    b
}
fn dyn_bad_path() -> ByteArray {
    let mut b: ByteArray = Default::default();
    b.append_word(0xb3c15783000000000000000000000000000000000000000000000000000000, 31);
    b.append_word(0x00000000600000000000000000000000000000000000000000000000000000, 31);
    b.append_word(0x0000000000a000000000000000000000000000000000000000000000000000, 31);
    b.append_word(0x00000000001201000000000000000000000000000000000000000000000000, 31);
    b.append_word(0x0000000000000004deadbeef00000000000000000000000000000000000000, 31);
    b.append_word(0x00000000000000000000000000000000000000000000000000000000000000, 31);
    b.append_word(0x00000000000000000002000000000000000000000000111111111111111111, 31);
    b.append_word(0x11111111111111111111110000000000000000000000003333333333333333, 31);
    b.append_word(0x333333333333333333333333, 12);
    b
}
fn dyn_bad_bytes() -> ByteArray {
    let mut b: ByteArray = Default::default();
    b.append_word(0xb3c15783000000000000000000000000000000000000000000000000000000, 31);
    b.append_word(0x00000000600000000000000000000000000000000000000000000000000000, 31);
    b.append_word(0x0000000000a000000000000000000000000000000000000000000000000000, 31);
    b.append_word(0x00000000001201000000000000000000000000000000000000000000000000, 31);
    b.append_word(0x0000000000000004deadbeee00000000000000000000000000000000000000, 31);
    b.append_word(0x00000000000000000000000000000000000000000000000000000000000000, 31);
    b.append_word(0x00000000000000000001000000000000000000000000111111111111111111, 31);
    b.append_word(0x1111111111111111111111, 11);
    b
}
fn dyn_long_path() -> ByteArray {
    let mut b: ByteArray = Default::default();
    b.append_word(0xb3c15783000000000000000000000000000000000000000000000000000000, 31);
    b.append_word(0x00000000600000000000000000000000000000000000000000000000000000, 31);
    b.append_word(0x0000000000a000000000000000000000000000000000000000000000000000, 31);
    b.append_word(0x00000000001201000000000000000000000000000000000000000000000000, 31);
    b.append_word(0x0000000000000004deadbeef00000000000000000000000000000000000000, 31);
    b.append_word(0x00000000000000000000000000000000000000000000000000000000000000, 31);
    b.append_word(0x00000000000000000004000000000000000000000000111111111111111111, 31);
    b.append_word(0x11111111111111111111110000000000000000000000002222222222222222, 31);
    b.append_word(0x22222222222222222222222200000000000000000000000011111111111111, 31);
    b.append_word(0x11111111111111111111111111000000000000000000000000222222222222, 31);
    b.append_word(0x2222222222222222222222222222, 14);
    b
}
fn dyn_bad_flags() -> ByteArray {
    let mut b: ByteArray = Default::default();
    b.append_word(0xb3c15783000000000000000000000000000000000000000000000000000000, 31);
    b.append_word(0x00000000600000000000000000000000000000000000000000000000000000, 31);
    b.append_word(0x0000000000a000000000000000000000000000000000000000000000000000, 31);
    b.append_word(0x00000000001202000000000000000000000000000000000000000000000000, 31);
    b.append_word(0x0000000000000004deadbeef00000000000000000000000000000000000000, 31);
    b.append_word(0x00000000000000000000000000000000000000000000000000000000000000, 31);
    b.append_word(0x00000000000000000001000000000000000000000000111111111111111111, 31);
    b.append_word(0x1111111111111111111111, 11);
    b
}

/// swap(bytes data, address[] path, uint256 flags): data is exactly 0xdeadbeef, every hop is A or
/// B, at most 3 hops, low byte of flags is 0x01 and the next is 0x12.
fn swap_permission() -> AnyPermission {
    AnyPermission::Evm(
        Permission {
            chain_id: 8453,
            target: 0x4444444444444444444444444444444444444444_felt252.try_into().unwrap(),
            selector: 0xb3c15783,
            any_function: false,
            max_value: 0,
            conditions: array![
                cond(0, OP_AND, 0, 0),
                cond(
                    0,
                    OP_EQ_BYTES,
                    0,
                    0xd4fd4e189132273036449fc9e11198c739161b4c0116a9a2dccdfa1c492006f1
                ),
                cond(0, OP_ARRAY_EVERY, 1, 0), cond(0, OP_LEN_LTE, 1, 3),
                cond(0, OP_BITMASK, 2, 0xffff * 0x1000000000000000000000000000000 + 0x1201),
                cond(2, OP_OR, 0, 0), cond(5, OP_EQ, 0, 0x1111111111111111111111111111111111111111),
                cond(5, OP_EQ, 0, 0x2222222222222222222222222222222222222222),
            ]
                .span(),
        },
    )
}

fn swap(data: ByteArray) -> RolePayload {
    RolePayload::Evm(
        Eip1559Tx {
            chain_id: 8453,
            nonce: 0,
            max_priority_fee_per_gas: 1,
            max_fee_per_gas: 1,
            gas_limit: 100000,
            to: 0x4444444444444444444444444444444444444444_felt252.try_into().unwrap(),
            value: 0,
            data,
        },
    )
}

fn evm_policy() -> GatePolicy {
    let mut p = policy_with(array![swap_permission()].span());
    p.chain_ids = array![8453].span();
    p.max_gas_cost = 1_000_000;
    p
}

fn run_swap(data: ByteArray) {
    let w = witnesses(array![swap_permission()].span());
    check_payload(@evm_policy(), @swap(data), w, NOW);
}

#[test]
fn test_dynamic_parameters_that_hold() {
    run_swap(dyn_ok());
}

#[test]
#[should_panic(expected: 'PARAMETER_NOT_ALLOWED')]
fn test_array_every_refuses_an_unlisted_hop() {
    run_swap(dyn_bad_path());
}

#[test]
#[should_panic(expected: 'PARAMETER_NOT_ALLOWED')]
fn test_bytes_must_match() {
    run_swap(dyn_bad_bytes());
}

#[test]
#[should_panic(expected: 'PARAMETER_NOT_ALLOWED')]
fn test_array_length_bound() {
    run_swap(dyn_long_path());
}

#[test]
#[should_panic(expected: 'PARAMETER_NOT_ALLOWED')]
fn test_bitmask() {
    run_swap(dyn_bad_flags());
}

// ---------------------------------------------------------------- trading sessions

fn delegation(chain_id: u64, address: felt252) -> AnyPermission {
    AnyPermission::Delegation(
        DelegationPermission { chain_id, address: address.try_into().unwrap() },
    )
}

fn session(chain_id: u64) -> RolePayload {
    RolePayload::Delegation(
        DelegationPayload {
            chain_id,
            address: 0x63c0c19a282a1b52b07dd5a65b58948a07dae32b_felt252.try_into().unwrap(),
            nonce: 3,
        },
    )
}

#[test]
fn test_eip7702_session_matches_viem() {
    let (targets, digest, _) = run(
        array![delegation(8453, 0x63c0c19a282a1b52b07dd5a65b58948a07dae32b)], session(8453),
    );
    assert_eq!(digest, 0x2a4c91582b3b464d7916371a7106b5cb8c25741c21a38698564567f92eede524);
    assert_eq!(*targets[0].chain, 8453);
}

#[test]
#[should_panic(expected: 'PARAMETER_NOT_ALLOWED')]
fn test_eip7702_to_another_account() {
    run(array![delegation(8453, 0x1234)], session(8453));
}

#[test]
#[should_panic(expected: 'FUNCTION_NOT_ALLOWED')]
fn test_eip7702_on_every_chain_is_refused() {
    run(array![delegation(0, 0x63c0c19a282a1b52b07dd5a65b58948a07dae32b)], session(0));
}

fn hl_encoded() -> ByteArray {
    let mut b: ByteArray = Default::default();
    b.append_word(0x4464abf6148f115d79362d98320081aa2ae8a5c840083cb65820bffc213943, 31);
    b.append_word(0x788afeb2efbce9049d0c9bb8cb99898193148e2effc2394786b9a6521ed70d, 31);
    b.append_word(0x8b830000000000000000000000001111111111111111111111111111111111, 31);
    b.append_word(0x111111052d512126fae2f4410912aa194f97435d54663c2411876d7b56c5ff, 31);
    b.append_word(0x785d9b8b000000000000000000000000000000000000000000000000000001, 31);
    b.append_word(0x9b2dcd7c00, 5);
    b
}

fn hl_permission(agent: u256) -> AnyPermission {
    AnyPermission::Typed(
        TypedPermission {
            chain_id: 421614,
            domain_separator: 0xfeb1393ca4412a4ca577bd51d04f0a77033514c602f4d0a11490fb95f7428df6,
            type_hash: 0x4464abf6148f115d79362d98320081aa2ae8a5c840083cb65820bffc21394378,
            conditions: array![
                cond(0, OP_AND, 0, 0),
                cond(
                    0, OP_EQ, 0, 0x8afeb2efbce9049d0c9bb8cb99898193148e2effc2394786b9a6521ed70d8b83
                ),
                cond(0, OP_EQ, 1, agent),
            ]
                .span(),
        },
    )
}

fn hl_payload() -> RolePayload {
    RolePayload::Typed(
        TypedPayload {
            chain_id: 421614,
            domain_separator: 0xfeb1393ca4412a4ca577bd51d04f0a77033514c602f4d0a11490fb95f7428df6,
            encoded: hl_encoded(),
        },
    )
}

#[test]
fn test_hyperliquid_approve_agent_matches_viem() {
    let (_, digest, _) = run(
        array![hl_permission(0x1111111111111111111111111111111111111111)], hl_payload(),
    );
    assert_eq!(digest, 0x76aec92029b2c2d17f25faf255f5bfd0c137224fd00bfbf1422bb73eb2a11986);
}

#[test]
#[should_panic(expected: 'PARAMETER_NOT_ALLOWED')]
fn test_hyperliquid_another_agent_is_refused() {
    run(array![hl_permission(0x2222)], hl_payload());
}
