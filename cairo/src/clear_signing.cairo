//! What an Ethereum owner reads in their wallet when they approve (EIP-712 typed data).
//!
//! Signing a bare digest means trusting whoever showed it. Here the proof rebuilds, from the action
//! itself, the message the wallet displayed: network, recipient, amount... A website or a server
//! that shows one thing and submits another gets a signature the proof refuses. Every message ends
//! with `approval`, the digest that ties it to this action on this state of this vault.
//!
//! - a transfer of the chain's coin: `Payment`;
//! - an ERC-20 `transfer`: `TokenPayment` (the calldata is read here, not shown raw);
//! - any other EVM transaction: `ContractCall`;
//! - owners and guardians: `Owners`, `Recovery`; everything else: `AccountChange`, in words.
//! `client/clear_signing.mjs` builds the same messages.
use crate::eth_tx::{Eip1559Tx, decode_erc20_transfer, keccak_be};
use crate::shielded_vaults::{ShieldedAction, VaultConfig};
use crate::vault::Owner;

/// hashDomain({ name: "Euthyna", version: "1" })
pub const DOMAIN_SEPARATOR: u256 = 0xce109e8d956781a48d785389bcd8c433e870fbd2dc4eb16194dd0399e22b9821;
/// Payment(uint256 network,address to,uint256 amount,uint256 maxNetworkFee,bytes32 approval)
pub const PAYMENT_TYPE: u256 = 0x04305ce334971900e71bec17a8b3fce0cb619d46d35084ef82f86a9e52f316df;
/// TokenPayment(uint256 network,address token,address to,uint256 amount,uint256
/// maxNetworkFee,bytes32 approval)
pub const TOKEN_PAYMENT_TYPE: u256 = 0xb61e85fa531b19561f3973a9310706cca1087c02eda412463ff02df3f825b45f;
/// ContractCall(uint256 network,address contract,uint256 value,bytes data,uint256
/// maxNetworkFee,bytes32 approval)
pub const CONTRACT_CALL_TYPE: u256 = 0x15723599bdb5dca7e656180af4d393bc8839ff6a1da5e7d668cf02a84180ae31;
/// Owners(bytes32[] owners,uint256 signaturesNeeded,bytes32[] guardians,uint256
/// guardiansNeeded,uint256 delayBeforeChange,uint256 delayBeforeRecovery,bytes32 approval)
pub const OWNERS_TYPE: u256 = 0x04b3e1e4d7c2e00207c70e82ac9433d03a3260a77e21a4ef86570ada95890279;
/// Recovery(bytes32[] newOwners,uint256 signaturesNeeded,bytes32 approval)
pub const RECOVERY_TYPE: u256 = 0x03072f78ab78546c9d6429a7a58ae98fe372d3cf354cb655d27fc28d87512c81;
/// AccountChange(string change,bytes32 approval)
pub const ACCOUNT_CHANGE_TYPE: u256 = 0x147aa56ed3fe3ac9a602c91c51d9aef258915d6915ffa89de74c21157b698b68;

fn append(ref out: ByteArray, word: u256) {
    out.append_word(word.high.into(), 16);
    out.append_word(word.low.into(), 16);
}

fn hash_words(words: Span<u256>) -> u256 {
    let mut data: ByteArray = Default::default();
    for word in words {
        append(ref data, *word);
    }
    keccak_be(@data)
}

fn word(value: felt252) -> u256 {
    value.into()
}

/// An owner as 32 bytes: an Ethereum address as it is, any other kind as its id.
fn signers(list: Span<Owner>) -> u256 {
    let mut words = array![];
    for signer in list {
        words.append(word(*signer.id));
    }
    hash_words(words.span())
}

fn owners(config: @VaultConfig, approval: u256) -> u256 {
    hash_words(
        array![
            OWNERS_TYPE, signers(*config.owners), (*config.threshold).into(),
            signers(*config.guardians), (*config.guardian_threshold).into(),
            (*config.admin_delay).into(), (*config.recovery_delay).into(), approval,
        ]
            .span(),
    )
}

fn change(words: ByteArray, approval: u256) -> u256 {
    hash_words(array![ACCOUNT_CHANGE_TYPE, keccak_be(@words), approval].span())
}

fn evm(tx: @Eip1559Tx, approval: u256) -> u256 {
    let network: u256 = (*tx.chain_id).into();
    let to = word((*tx.to).into());
    let fee: u256 = (*tx.gas_limit).into() * (*tx.max_fee_per_gas).into();
    if tx.data.len() == 0 {
        return hash_words(array![PAYMENT_TYPE, network, to, *tx.value, fee, approval].span());
    }
    if *tx.value == 0 {
        if let Some((recipient, amount)) = decode_erc20_transfer(tx.data) {
            return hash_words(
                array![
                    TOKEN_PAYMENT_TYPE, network, to, word(recipient.into()), amount, fee, approval,
                ]
                    .span(),
            );
        }
    }
    hash_words(
        array![CONTRACT_CALL_TYPE, network, to, *tx.value, keccak_be(tx.data), fee, approval]
            .span(),
    )
}

/// The EIP-712 hash an Ethereum owner signs to approve `action`; `digest`: `approval_digest` of the
/// action on the vault's state.
pub fn typed_approval(action: @ShieldedAction, digest: felt252) -> u256 {
    let approval = word(digest);
    let message = match action {
        ShieldedAction::SignEvm((_, tx)) => evm(tx, approval),
        ShieldedAction::SignForeign(_) => change(
            "Sign raw data with the account (not readable here)", approval,
        ),
        ShieldedAction::RegisterRole(_) => change("Give a role", approval),
        ShieldedAction::SetRole((
            _, _, inner, _,
        )) => if *inner == 0 {
            change("Remove a member", approval)
        } else {
            change("Change what a role may do", approval)
        },
        ShieldedAction::ProposeConfig(config) => owners(config, approval),
        ShieldedAction::ApplyConfig(config) => owners(config, approval),
        ShieldedAction::ProposeRecovery((
            list, threshold,
        )) => hash_words(
            array![RECOVERY_TYPE, signers(*list), (*threshold).into(), approval].span(),
        ),
        ShieldedAction::ApplyRecovery((
            list, threshold,
        )) => hash_words(
            array![RECOVERY_TYPE, signers(*list), (*threshold).into(), approval].span(),
        ),
        ShieldedAction::CancelChange => change("Cancel the change of owners", approval),
        ShieldedAction::CancelRecovery => change("Cancel the recovery", approval),
    };
    let mut data: ByteArray = Default::default();
    data.append_byte(0x19);
    data.append_byte(0x01);
    append(ref data, DOMAIN_SEPARATOR);
    append(ref data, message);
    keccak_be(@data)
}
