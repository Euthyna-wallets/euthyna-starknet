//! Roles as leaves of a Merkle tree, and the wallet paths derived from them.
//!
//! A role is a leaf `H(LEAF_TAG, vault, inner)`, `inner = H(INNER_TAG, role key, policy commitment,
//! wallet secret, role secret, epoch)`. The shared gate computes the leaf from the vault that
//! inserts it (the caller), so a vault can only create roles for itself. A request proves, inside
//! the virtual execution, that it opens some leaf of a recent root: the public sees the root, never
//! the leaf, its index or its vault.
//!
//! A wallet is `wallet_path(vault, wallet secret, curve, chain)`: the NEAR signer derives the key
//! from `euthyna/<path>` alone. The vault is inside the hash, so a path names no vault, and another
//! vault cannot reach this vault's wallets (its leaves carry its own address).
//!
//! One address on every EVM chain: on secp256k1, an EVM chain id (below 2^53) counts as the chain
//! `'evm'`, so the same wallet secret gives the same address on Ethereum, Base, Arbitrum,
//! Hyperliquid... (EVM signatures carry their chain id: a transaction signed for one chain cannot
//! be replayed on another). Other secp256k1 chains are named with at least 7 bytes (`'bitcoin'`,
//! `'bitcoin-testnet'`), above 2^53, and keep their own wallet; Solana is on ed25519.
use core::poseidon::poseidon_hash_span;

pub const ROLE_TREE_DEPTH: u32 = 20;
pub const LEAF_TAG: felt252 = 'EUTHYNA_ROLE_LEAF_V1';
pub const INNER_TAG: felt252 = 'EUTHYNA_ROLE_INNER_V1';
pub const WALLET_TAG: felt252 = 'EUTHYNA_WALLET_V1';
/// The chain of every EVM wallet.
pub const EVM_WALLETS: felt252 = 'evm';
const EVM_CHAIN_ID_BOUND: u256 = 0x20000000000000; // 2^53

pub mod errors {
    pub const BAD_PROOF_PATH: felt252 = 'BAD_PROOF_PATH';
    pub const TREE_FULL: felt252 = 'TREE_FULL';
}

/// The wallet of `vault` named `wallet_secret`, on one curve and one chain. `vault`: a vault
/// contract's address, or a shielded vault's id (`shielded_vaults::vault_id`, a hash).
pub fn wallet_path(vault: felt252, wallet_secret: felt252, domain: u64, chain: felt252) -> felt252 {
    poseidon_hash_span(
        array![WALLET_TAG, vault, wallet_secret, domain.into(), wallet_chain(domain, chain)].span(),
    )
}

/// The chain a wallet lives on: `'evm'` for every EVM chain id, the chain itself otherwise.
pub fn wallet_chain(domain: u64, chain: felt252) -> felt252 {
    if domain == 0 && chain.into() < EVM_CHAIN_ID_BOUND {
        EVM_WALLETS
    } else {
        chain
    }
}

/// What a vault inserts: everything about the role but the vault, hashed.
pub fn role_inner(
    public_key: felt252,
    policy_commitment: felt252,
    wallet_secret: felt252,
    role_secret: felt252,
    epoch: felt252,
) -> felt252 {
    poseidon_hash_span(
        array![INNER_TAG, public_key, policy_commitment, wallet_secret, role_secret, epoch].span(),
    )
}

pub fn role_leaf(vault: felt252, inner: felt252) -> felt252 {
    poseidon_hash_span(array![LEAF_TAG, vault, inner].span())
}

pub fn hash_pair(left: felt252, right: felt252) -> felt252 {
    poseidon_hash_span(array![left, right].span())
}

/// Root of the empty subtree of height `level` (level 0: an empty leaf, 0).
pub fn zero_node(level: u32) -> felt252 {
    let mut node = 0;
    let mut i = 0;
    while i != level {
        node = hash_pair(node, node);
        i += 1;
    }
    node
}

/// Root from a leaf, its index and its siblings (leaf level first).
pub fn merkle_root(leaf: felt252, index: u64, siblings: Span<felt252>) -> felt252 {
    assert(siblings.len() == ROLE_TREE_DEPTH, errors::BAD_PROOF_PATH);
    let mut node = leaf;
    let mut position = index;
    for sibling in siblings {
        node =
            if position % 2 == 0 {
                hash_pair(node, *sibling)
            } else {
                hash_pair(*sibling, node)
            };
        position /= 2;
    }
    assert(position == 0, errors::BAD_PROOF_PATH);
    node
}
