// Cross-check of the JS encoders (client/gate.mjs) with Cairo. Values from
// `node client/scripts/vectors.mjs`.
use core::num::traits::Bounded;
use core::poseidon::poseidon_hash_span;
use euthyna_starknet::eth_tx::{Eip1559Tx, signing_hash};
use euthyna_starknet::gate_policy::{
    BudgetRule, ChainRule, Erc20Limit, EthStateCondition, GatePolicy, PriceRule,
    gate_policy_commitment,
};
use euthyna_starknet::role_gate::{
    BudgetNote, BudgetNote as RoleBudgetNote, agent_request_hash, budget_note_commitment,
    budget_nullifier,
};
use euthyna_starknet::role_tree::{role_inner, role_leaf, wallet_path};
use euthyna_starknet::shared_gate::{role_note_commitment, role_note_nullifier, role_request_hash};
use euthyna_starknet::shielded_vaults as sh;
use euthyna_starknet::vault::{
    APPROVAL_TAG, Action, OWNER_ETHEREUM, Owner, action_hash, eth_personal_sign_hash,
};
use euthyna_starknet::webauthn::{base64url, challenge_bytes, passkey_id, verify};
use starknet::EthAddress;


const USDC: u256 = 1_000_000;

fn addr(value: felt252) -> EthAddress {
    value.try_into().unwrap()
}

fn transfer_data() -> ByteArray {
    let mut data: ByteArray = Default::default();
    data.append_byte(0xa9);
    data.append_byte(0x05);
    data.append_byte(0x9c);
    data.append_byte(0xbb);
    let recipient: u256 = 0x2222222222222222222222222222222222222222;
    let amount: u256 = 5_000_000;
    data.append_word(recipient.high.into(), 16);
    data.append_word(recipient.low.into(), 16);
    data.append_word(amount.high.into(), 16);
    data.append_word(amount.low.into(), 16);
    data
}

#[test]
fn test_js_encoders_match_cairo() {
    let policy = GatePolicy {
        expires_at: 1_800_003_600,
        chains: array![
            ChainRule { id: 11155111, native: 0 }, ChainRule { id: 84532, native: 0 },
        ]
            .span(),
        max_value: 0,
        max_gas_cost: 10_000_000_000_000_000,
        allowed_targets: array![].span(),
        erc20_limits: array![
            Erc20Limit {
                token: addr(0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238),
                max_amount: 10 * USDC,
                counts_in_budget: true,
                decimals: 6,
            },
        ]
            .span(),
        erc20_recipients: array![addr(0x2222222222222222222222222222222222222222)].span(),
        budget: BudgetRule { period: 86400, limit: 15 * USDC },
        prices: array![
            PriceRule { pair: 'ETH/USD', reference: 3_000_000_000_000_000_000_000 },
            PriceRule { pair: 0, reference: 3_850_000_000_000 },
        ]
            .span(),
        conditions: array![
            EthStateCondition {
                chain_id: 1,
                account: addr(0x4444444444444444444444444444444444444444),
                slot: 0x1234,
                min_value: 50_000 * USDC,
                max_value: Bounded::MAX,
                max_age: 3600,
            },
        ]
            .span(),
        permissions_root: 0,
        permissions_depth: 0,
        self_address: 0.try_into().unwrap(),
        final_above: 0,
        salt: 'secret-salt-123',
    };
    assert_eq!(
        gate_policy_commitment(@policy),
        0x5c314a67d304aced72ffda5de9580701d080cc0a2f39e9efd4905beccbc5863,
    );

    let tx = Eip1559Tx {
        chain_id: 11155111,
        nonce: 7,
        max_priority_fee_per_gas: 1_500_000_000,
        max_fee_per_gas: 30_000_000_000,
        gas_limit: 60000,
        to: addr(0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238),
        value: 0,
        data: transfer_data(),
    };
    let mut serialized = array![];
    tx.serialize(ref serialized);
    assert_eq!(serialized.len(), 13);
    assert_eq!(
        poseidon_hash_span(serialized.span()),
        0x20a81025e40f645e8a1a654396bc14d21f96dbe750336e19b0d49466a49ade6,
    );
    let gate = 0x1234.try_into().unwrap();
    let payload_hash = signing_hash(@tx);
    assert_eq!(
        agent_request_hash('TEST', gate, 'agent-treasury-1', payload_hash),
        0x6509ce384867dba9d290b7b12a1f7699df32c407024bebd4f180e5c9f51996d,
    );
    let note = BudgetNote { window_start: 1_800_000_000, spent: 6 * USDC, salt: 's1' };
    assert_eq!(
        budget_note_commitment(gate, 'agent-treasury-1', 0, @note),
        0x6f35856cf5cbad694c8a700405ec52e42dfc01f83abf779acc8f29f75de6f51,
    );
    assert_eq!(
        budget_nullifier(gate, 'agent-treasury-1', 's1'),
        0x37474a84960648adb6d0ab95aac1f00f900ebd514bce968bf362c3e8281aef1,
    );
}

/// Values from `node client/scripts/vault_vectors.mjs` (client/vault.mjs).
#[test]
fn test_js_vault_encoders_match_cairo() {
    let mut payload: ByteArray = Default::default();
    payload.append_word(0x7e621e2084d8ba6d19adda0aefc5c135, 16);
    payload.append_word(0xbf7e5e69d386dd2d24dc2de9322588b7, 16);
    let evm = Action::SignForeign(('evm/treasury', 0, 8453, payload));
    let sol_message: ByteArray = "a Solana message longer than thirty-one bytes!";
    let sol = Action::SignForeign(('sol/ops', 1, 'solana', sol_message.clone()));
    let call = Action::Call(
        array![
            starknet::account::Call {
                to: 0x1234.try_into().unwrap(), selector: 0x99, calldata: array![1, 2].span()
            }
        ]
            .span(),
    );
    let add = Action::AddOwner(
        Owner { kind: OWNER_ETHEREUM, id: 0x19E7E376E7C213B7E7e7e46cc70A5dD086DAff2A },
    );
    assert_eq!(
        action_hash(@evm), 0x16efbff6d63a10ce1db883782191b842c727c52ef3bed9804071b6314a969d8
    );
    assert_eq!(
        action_hash(@sol), 0x11ef96a2f38abc42406c38d44a4239a50e51d86d0458b98df2f71d45be16e0c,
    );
    assert_eq!(
        action_hash(@call), 0x5461e1c4435b7bc620c847bf1ecd762d5ca3f4c176580aa8b4e86568a3abdcd
    );
    assert_eq!(
        action_hash(@add), 0x29e6615894e73e47f3e71bcceae931ab3712c745d9593f7e33819359613a3d7
    );
    assert_eq!(
        action_hash(@Action::SetThreshold(2)),
        0x5f4f7d2cce4ac473d815ab03b707b1bb79cb4fdf0ef1b10eb30cb9fc05ab361,
    );
    assert_eq!(
        action_hash(@Action::ApproveHash((0x55.try_into().unwrap(), 0x66))),
        0x2ae3764bcb0cf655ae81d088584dc7a9fb30b7115c9c1e4508f14be32692f75,
    );
    let digest = poseidon_hash_span(
        array![APPROVAL_TAG, 'SN_SEPOLIA', 0x1234, 1, action_hash(@evm)].span(),
    );
    assert_eq!(digest, 0x5cad1a25179688f23de519dee62bf84fbe5633c495ec2ea553a157c8b06a0e8);
    // viem hashMessage({ raw: digest })
    assert_eq!(
        eth_personal_sign_hash(digest.into()),
        0xcf887172d59c4176d6c2516f59602d2b26c1cf9b65a60e1912e6dfeba73d05b6,
    );
    assert_eq!(
        euthyna_starknet::vault_hub::payload_hash(1, @sol_message),
        0xeb855726c082a4171abb22be50405b4e7b0efe3c6e1be081ee3b4c208c2eb138,
    );
}

/// Passkey assertion generated by `node client/scripts/passkey_vector.mjs` (Node P-256, WebAuthn
/// layout of a browser `navigator.credentials.get`).
fn js_passkey() -> euthyna_starknet::webauthn::WebauthnSignature {
    let mut adata: ByteArray = Default::default();
    adata.append_word(0xd6efea45ce19b2b09241cfe35af91bba, 16);
    adata.append_word(0x79aa662255de641d03b79f98a7d24f20, 16);
    adata.append_word(0x0500000000, 5);
    euthyna_starknet::webauthn::WebauthnSignature {
        x: 0x1e698700d8e3af11ad172d091d701648a8764b1bd77547fd61294b621d0ae0d4,
        y: 0x34661a03d8628303535d3f7cad7cea05b0ffb141eff45dabb15becfe2bab5cdf,
        r: 0x6a5add9ea24a5549767cdd0ebb80812a24bd8f7fff444ad9184339737eebde80,
        s: 0x7c4c5f855d1d3990e41a52efddbf6b5d1ce853c26a66da4943b01ee58bc4b9d3,
        authenticator_data: adata,
        client_data_json: "{\"type\":\"webauthn.get\",\"challenge\":\"BHF3mAwvIlHAUk77aTndfMuhcm6aEVOZpdNq5xq5qrA\",\"origin\":\"https://euthyna.app\",\"crossOrigin\":false}",
    }
}

#[test]
fn test_js_passkey_assertion_verifies_in_cairo() {
    let digest = 0x47177980c2f2251c0524efb6939dd7ccba1726e9a115399a5d36ae71ab9aab0;
    let sig = js_passkey();
    let id = passkey_id(sig.x, sig.y);
    assert_eq!(id, 0x114cd242082df4ed0dc7ed653ee689522fffc20ea85220aa8ab0ceab97358b7);
    assert_eq!(base64url(@challenge_bytes(digest)), "BHF3mAwvIlHAUk77aTndfMuhcm6aEVOZpdNq5xq5qrA");
    assert!(verify(id, digest, @sig));
    // Another challenge, another key id, a tampered signature: refused.
    assert!(!verify(id, digest + 1, @sig));
    assert!(!verify(id + 1, digest, @sig));
    let mut bad = js_passkey();
    bad.s = bad.s + 1;
    assert!(!verify(id, digest, @bad));
    // "user present" flag cleared: refused.
    let mut no_up = js_passkey();
    let mut adata: ByteArray = Default::default();
    adata.append_word(0xd6efea45ce19b2b09241cfe35af91bba, 16);
    adata.append_word(0x79aa662255de641d03b79f98a7d24f20, 16);
    adata.append_word(0x0400000000, 5);
    no_up.authenticator_data = adata;
    assert!(!verify(id, digest, @no_up));
}

#[test]
fn test_js_owners_hash_matches_cairo() {
    let carol = Owner { kind: 0, id: 'CAROL' };
    assert_eq!(
        euthyna_starknet::vault::owners_hash(array![carol].span(), 1),
        0xe39169f0e46e8b0661213cb4d8e437e7d15d0f64b2cfb193901868ca3e4d7e,
    );
}

/// Root of a tree holding `leaves` at indexes 0.. (the rest empty), level by level.
fn root_of(leaves: Span<felt252>) -> felt252 {
    let mut level_nodes: Array<felt252> = array![];
    level_nodes.append_span(leaves);
    let mut level = 0;
    while level != euthyna_starknet::role_tree::ROLE_TREE_DEPTH {
        let nodes = level_nodes.span();
        let mut next = array![];
        let mut i = 0;
        while i < nodes.len() {
            let right = if i + 1 < nodes.len() {
                *nodes[i + 1]
            } else {
                euthyna_starknet::role_tree::zero_node(level)
            };
            next.append(euthyna_starknet::role_tree::hash_pair(*nodes[i], right));
            i += 2;
        }
        if next.is_empty() {
            next.append(euthyna_starknet::role_tree::zero_node(level + 1));
        }
        level_nodes = next;
        level += 1;
    }
    let root = level_nodes.at(0);
    *root
}

/// Values from `node client/scripts/vault_vectors.mjs` (client/vault.mjs, client/gate.mjs): wallet
/// paths, role leaves, the role tree, budget notes and the role's signed hash.
#[test]
fn test_js_wallets_and_role_tree_match_cairo() {
    assert_eq!(
        wallet_path(0x1234, 'evm/ops', 0, 8453),
        0x22990eb12b62af32f12f11acc77450ea1bd05eb982d82d0ed3e6109b85dcb42,
    );
    // One address on every EVM chain; Bitcoin keeps its own.
    assert_eq!(wallet_path(0x1234, 'evm/ops', 0, 1), wallet_path(0x1234, 'evm/ops', 0, 8453));
    assert_eq!(
        wallet_path(0x1234, 'evm/ops', 0, 'bitcoin'),
        0x46609acdd15f59ff9176dafeeb067b24f3053a7d672617c273537db9c4a57e,
    );
    assert_eq!(
        poseidon_hash_span(array!['EUTHYNA_WALLET_SECRET_V1', 0x5eed, 'bitcoin', 2].span()),
        0x4234223623382fb3b5e1ee1e6d7332d6e1edae2d9122c0eff4c92139bedb0e1,
    );
    let inner = role_inner(0x11, 0x22, 0x33, 0x44, 1);
    assert_eq!(inner, 0x6828e9ef2680f78f0ea369e6507e525332e97f7719efa2538804abc66cd1d18);
    assert_eq!(
        role_leaf(0x1234, inner), 0x23f130cc1302c541059dc7834a287140f1a95c300c813bd37ba77f7486f4042,
    );
    assert_eq!(
        root_of(array![0xaa, 0xbb, 0xcc].span()),
        0x2242a72837655c8d400ba0188b5003a4b3974ccbfd82741bf3ecba242fb2f4c,
    );
    assert_eq!(
        root_of(array![0xaa, 0, 0xcc].span()),
        0x6b683f12f26a0e38eeefd34b2766c58772e63a11ec53ab1971dc01c6e9bc15,
    );
    let gate: starknet::ContractAddress = 0x6a7e.try_into().unwrap();
    assert_eq!(
        role_note_commitment(gate, 0x44, 1, @RoleBudgetNote { window_start: 5, spent: 6, salt: 7 }),
        0x255a0447cf4f67e9ea1d27fa2cd15f5be5863c316b01d3a1eb01ab513ba8641,
    );
    assert_eq!(
        role_note_nullifier(gate, 0x44, 7),
        0x7058a719890f8e8dbdf7bec4fc8b3d0a70422ee665be3afe070499d6aff4c63,
    );
    assert_eq!(
        role_request_hash(
            'SN_SEPOLIA',
            gate,
            0x99,
            0x7e621e2084d8ba6d19adda0aefc5c135bf7e5e69d386dd2d24dc2de9322588b7,
        ),
        0x585e4769b3190aa3a24ccfbf69d28e2a2077a1b7644280138da3575662cf229,
    );
}

/// Values from `node client/scripts/vault_vectors.mjs` (client/shielded.mjs).
#[test]
fn test_js_shielded_encoders_match_cairo() {
    let owners = array![
        Owner { kind: OWNER_ETHEREUM, id: 0x19E7E376E7C213B7E7e7e46cc70A5dD086DAff2A },
        Owner { kind: 2, id: 0x55 },
    ]
        .span();
    let config = sh::VaultConfig {
        owners,
        threshold: 1,
        guardians: array![Owner { kind: 0, id: 0x66 }].span(),
        guardian_threshold: 1,
        admin_delay: 172800,
        recovery_delay: 604800,
    };
    let state = sh::VaultState {
        id: 0x1d,
        seed: 0x5eed,
        config,
        nonce: 3,
        change: 0x77,
        change_after: 1800000000,
        recovery: 0x88,
        recovery_after: 1800000001,
    };
    assert_eq!(
        sh::state_commitment(@state),
        0x203456128255b9ee5810fa660bcc87e9b54f9d1256a52cb06f6ecdaf8ab11d8,
    );
    assert_eq!(
        sh::state_nullifier(0x5eed, 0x1d, 3),
        0x5db6a58a970121e2e9afa14bd3803fbcd24c26d4d71c49b8dab4a0f4079c81c,
    );
    assert_eq!(
        sh::vault_id(0x5eed, @config),
        0x3a370267bdcf74b867ccba687885b48e036388a134ee3cb182be825d9c2c186,
    );
    assert_eq!(
        sh::state_commitment(@sh::first_state(0x5eed, config)),
        0x59b063658adc0294b8522feb236b3db0d01f93623699e661c3425340addebee,
    );
    assert_eq!(
        sh::config_hash(@config), 0x93d13c8433882bcfe9725bb610380995479d632f7f3b052e032502d92f934d,
    );
    assert_eq!(
        sh::recovery_hash(owners, 1),
        0x7a2deac7762624cbcc54c90078c47b292c1f772bcaed1d223c73d5c93298070,
    );
    let mut payload: ByteArray = Default::default();
    payload.append_word(0x7e621e2084d8ba6d19adda0aefc5c135, 16);
    payload.append_word(0xbf7e5e69d386dd2d24dc2de9322588b7, 16);
    let actions = array![
        sh::ShieldedAction::SignForeign((0x11, 0, 8453, payload)),
        sh::ShieldedAction::RegisterRole((0x22, 0x33, 0x44)),
        sh::ShieldedAction::SetRole((5, 0x44, 0, 0)), sh::ShieldedAction::ProposeConfig(config),
        sh::ShieldedAction::ProposeRecovery((owners, 1)), sh::ShieldedAction::CancelChange,
        sh::ShieldedAction::CancelRecovery, sh::ShieldedAction::ApplyConfig(config),
        sh::ShieldedAction::ApplyRecovery((owners, 1)),
    ];
    let expected = array![
        0x4c5a15a36824ed78487b3e6a1c0a2ce15eec97c5419c51ccb23d1536caca341,
        0x469c72c2121dcda7da72c6e0bd09dd67889b9527824cca5a96db92dd5d97065,
        0x791eecbc227d8a75f5b13bf5b89e72615182242cdd1fce75de37e50b869f594,
        0x46b560a5fda3615a88e5ffb0467cc3510e9e251243566209ec5f6f1c36565a4,
        0x3b4b74806e3bb651a304d21e15fbcb3115fc461ef6f5ac8178470b27486d26b,
        0x69cb653e285f1b1d79ad049724e0d2e5726631db8396cb5eaf9d8f535d3a593,
        0x2e9a936dfaddba1ada6ad6ffdc45cb22db250a6d83ac753d693d32c0c7c4a15,
        0x6e418f539343a94ccebe696c7f1d1c93e51f2f50c4d14cb87a2474ace710c2,
        0x77a23444668dee21bdd1e097dd9bc964b85b2d7cf3b45f86cc71a12b10553a0,
    ];
    let mut i = 0;
    while i != 9 {
        assert_eq!(sh::action_hash(actions.at(i)), *expected.at(i));
        i += 1;
    }
    assert_eq!(
        sh::approval_digest('SN_SEPOLIA', 0x1234.try_into().unwrap(), 0x99, 0xaa),
        0x5a60fd311b063f89baf2551e3beb493552bf1d3a8d82a4e303fd5d055b0502c,
    );
    assert_eq!(
        sh::leaf_owner_tag(0x5eed, 0x44),
        0x2b114a50fb34d1f3406edb8849c962d53e0ad2f1ef6eb5022f5eeed751892b7
    );
}

#[test]
fn test_js_dummy_entry_matches_cairo() {
    // client/gate.mjs dummyEntry({ seed: "pad-1", root: 5, chainId: 8453 })
    let e = euthyna_starknet::shared_gate::dummy_entry(
        @euthyna_starknet::shared_gate::DummyRequest {
            seed: 'pad-1', root: 5, domain: 0, chain: 8453,
        },
    );
    assert_eq!(e.path_id, 0x7b66537c14cc50c2425897ab3e5c747156a7b671d48114bc20743ce95631fa7);
    assert_eq!(e.payload_hash, 0xa5962188069d15a331a26338463b3e901b80cfca09147200c9219eca9b00cc67);
    assert_eq!(
        e.budget_nullifier, 0x358c124148c8368a5fe7a7f91304c3587c89194f857befa53f2ff43152e7f6e,
    );
    assert_eq!(
        e.new_budget_note, 0x42a2a5666f9070f5ea054cec36ffbdb795740069af45e33f5939be282319a59,
    );
}

#[test]
fn test_js_disclosure_matches_cairo() {
    // client/disclosure.mjs propertyStatement(5, 1800000000, [[1, 2], [7, 9]]), disclosureTag(3, 4)
    assert_eq!(
        euthyna_starknet::shielded_vaults::property_statement(
            5, 1800000000, array![(1, 2), (7, 9)].span(),
        ),
        0x3968ecc9f114e0764f0aa78dd32a1d7b49759535307e0a11b2a0f96ddb8208b,
    );
    assert_eq!(
        euthyna_starknet::shielded_vaults::disclosure_tag(3, 4),
        0x59912208dab10234e968767036f57a172e822e00095b320e554c8fba735b9c5
    );
}

#[test]
fn test_js_role_disclosure_matches_cairo() {
    // client/disclosure.mjs roleStatement(5, 9, [[1, 2]]), roleDisclosureTag(1, 2, 3)
    let body = euthyna_starknet::shared_gate::role_properties_body(5, 9, array![(1, 2)].span());
    assert_eq!(
        core::poseidon::poseidon_hash_span(body.span()),
        0x40c10c02d664bcc593cd2b048315564067beeb5227f354e9cde01ad2f6b32c2
    );
    assert_eq!(
        euthyna_starknet::shared_gate::role_disclosure_tag(1, 2, 3),
        0x6d8c9e2fe77c0b51a3fbd12c38530c505ea166e93a56cf43da066bff24900e
    );
}
