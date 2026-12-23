// What Ethereum owners read in their wallet (`clear_signing`): the same hashes as viem's
// (`node client/scripts/clear_vectors.mjs`), so what the proof rebuilds is what wallets sign.
use euthyna_starknet::clear_signing as clear;
use euthyna_starknet::eth_tx::{Eip1559Tx, keccak_be};
use euthyna_starknet::shielded_vaults::{ShieldedAction, VaultConfig};
use euthyna_starknet::vault::Owner;

const DIGEST: felt252 = 0x4a3b2c1d0e0f00112233445566778899aabbccddeeff00112233445566778;

fn tx(to: felt252, value: u256, data: ByteArray) -> Eip1559Tx {
    Eip1559Tx {
        chain_id: 8453,
        nonce: 7,
        max_priority_fee_per_gas: 1_000_000,
        max_fee_per_gas: 1_000_000_000,
        gas_limit: 60000,
        to: to.try_into().unwrap(),
        value,
        data,
    }
}

const USDC: felt252 = 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913;

fn transfer() -> ByteArray {
    let mut data: ByteArray = Default::default();
    data.append_word(0xa9059cbb, 4);
    data.append_word(0x22222222, 16);
    data.append_word(0x22222222222222222222222222222222, 16);
    data.append_word(0, 16);
    data.append_word(100_000_000, 16);
    data
}

fn owners() -> Span<Owner> {
    array![
        Owner { kind: 1, id: 0x19E7E376E7C213B7E7e7e46cc70A5dD086DAff2A }, Owner { kind: 6, id: 0x55 },
    ]
        .span()
}

fn hash(action: ShieldedAction) -> u256 {
    clear::typed_approval(@action, DIGEST)
}

fn evm(to: felt252, value: u256, data: ByteArray) -> u256 {
    hash(ShieldedAction::SignEvm((5, tx(to, value, data))))
}

#[test]
fn test_types_are_the_hashes_of_their_names() {
    let types: Array<(ByteArray, u256)> = array![
        (
            "Payment(uint256 network,address to,uint256 amount,uint256 maxNetworkFee,bytes32 approval)",
            clear::PAYMENT_TYPE,
        ),
        (
            "TokenPayment(uint256 network,address token,address to,uint256 amount,uint256 maxNetworkFee,bytes32 approval)",
            clear::TOKEN_PAYMENT_TYPE,
        ),
        (
            "ContractCall(uint256 network,address contract,uint256 value,bytes data,uint256 maxNetworkFee,bytes32 approval)",
            clear::CONTRACT_CALL_TYPE,
        ),
        (
            "Owners(bytes32[] owners,uint256 signaturesNeeded,bytes32[] guardians,uint256 guardiansNeeded,uint256 delayBeforeChange,uint256 delayBeforeRecovery,bytes32 approval)",
            clear::OWNERS_TYPE,
        ),
        (
            "Recovery(bytes32[] newOwners,uint256 signaturesNeeded,bytes32 approval)",
            clear::RECOVERY_TYPE,
        ),
        ("AccountChange(string change,bytes32 approval)", clear::ACCOUNT_CHANGE_TYPE),
    ];
    for (name, expected) in types {
        assert_eq!(keccak_be(@name), expected);
    }
}

#[test]
fn test_payments() {
    assert_eq!(
        evm(0x2222222222222222222222222222222222222222, 1_500_000_000_000_000_000, ""),
        0x7e42cd5ec67f9e4e7cdb94113eddd5826163a0539cf68fb131093869ad6b0019,
    );
    assert_eq!(
        evm(USDC, 0, transfer()),
        0xa6516fd5155e5b59489e60ece4c2fa3fc7b5571f7650dcf2c649d06703c5b6b5,
    );
}

#[test]
fn test_what_is_no_plain_transfer_is_shown_raw() {
    assert_eq!(
        evm(USDC, 1, transfer()),
        0xbcd4011ed04d96928c6e9e2543baae7722bcece1b9012cc9de5ad4d14684d5f3,
    );
    let mut more = transfer();
    more.append_byte(0);
    assert_eq!(evm(USDC, 0, more), 0xb80bc2b9352a429ce488b1cae7f67f6f9ed177771b40b549f2b39941966ce73a);
}

#[test]
fn test_account_changes() {
    let mut payload: ByteArray = Default::default();
    payload.append_word(0x11111111111111111111111111111111, 16);
    payload.append_word(0x11111111111111111111111111111111, 16);
    assert_eq!(
        hash(ShieldedAction::SignForeign((5, 0, 8453, payload))),
        0x9a4e602de305a20c9f1a92f96b9daa6d95e69d63a30227573498f302ef9a24e3,
    );
    assert_eq!(
        hash(ShieldedAction::RegisterRole((1, 2, 3))),
        0x91a05b4854a3432552fbc72e09811d3e5c83ca7b093a7d8fc12b1abbb39537e7,
    );
    assert_eq!(
        hash(ShieldedAction::SetRole((1, 3, 4, 2))),
        0x0eacd28bdc6e5a4e8f06d86dd2dad49e101977866300b41f45491111e000811a,
    );
    assert_eq!(
        hash(ShieldedAction::SetRole((1, 3, 0, 0))),
        0xb53e569b948a2fde9e55dd6987fab36674c581c9630f12f8263651c229102e9b,
    );
    let config = VaultConfig {
        owners: owners(),
        threshold: 2,
        guardians: array![Owner { kind: 3, id: 0x66 }].span(),
        guardian_threshold: 1,
        admin_delay: 172800,
        recovery_delay: 604800,
    };
    assert_eq!(
        hash(ShieldedAction::ProposeConfig(config)),
        0x1e184955479cb59d0bd97f9ceef226f09bb6d3ccb6fbee67b9641d0dd6364cb4,
    );
    assert_eq!(
        hash(ShieldedAction::ProposeRecovery((owners(), 1))),
        0x795ffb05a55298374cea67e1365646fad5262db33b49e054564e2d1ced147d79,
    );
    assert_eq!(
        hash(ShieldedAction::CancelChange),
        0x267541e643c298d30b5478efbd1f785c5df6b6205d07dfe60a61beb7236462a5,
    );
    assert_eq!(
        hash(ShieldedAction::CancelRecovery),
        0xe166d2f5df5db54070869ad5db481c9937527b2cff1cf69959c6d02351cc0c24,
    );
}
