//! Euthyna private roles on Starknet.
//!
//! - `pool_types`: Serde mirror of the STRK20 privacy pool client actions (decode only).
//! - `policy`: hidden role policy for agent accounts using the privacy pool.
//! - `private_role_account`: agent account whose private-pool spending is bound to a hidden policy,
//!   checked inside the pool's virtual execution (proof), never published.
//! - `eth_tx`: EIP-1559 encoding and hashing (RLP + keccak) for the cross-chain gate.
//! - `role_gate`: co-processor that checks a hidden policy against an Ethereum transaction in a
//!   virtual execution and publishes only "authorized: hash H" on Starknet, for the NEAR MPC relay;
//!   with a private rolling budget across chains and conditions on proven Ethereum state.
//! - `vault`: the Euthyna vault (owners, threshold, admin delay); approves signatures of its
//!   wallets on other chains, Starknet calls and owner approvals of private accounts.
//! - `webauthn`: passkey (secp256r1) signatures over a challenge, for owners and guardians.
//! - `vault_hub`: vault factory, gate registry, single source of NEAR signature requests.
//! - `shared_gate`: one gate for every vault's roles, proven and published in batches by a
//!   bundler (the relayer).
//! - `fact_registry`: Herodotus Satellite interface (proven Ethereum state on Starknet).
//! - `clear_signing`: the message an Ethereum owner's wallet displays, rebuilt by the proof.
//! - `price_board`: live prices for the budgets (Pragma's oracle, copied into one slot each).
//! - `conditions`: Zodiac-style permissions (target, function, parameter conditions) in a tree.
//! - `role_tree`: roles as Merkle leaves, and wallet paths that name no vault.
//! - `shielded_vaults`: multisigs that are only commitments; owners' approvals checked in proofs.
pub mod bitcoin;
pub mod clear_signing;
pub mod conditions;
pub mod ed25519;
pub mod email;
pub mod eth_tx;
pub mod fact_registry;
pub mod gate_policy;
pub mod payloads;
pub mod policy;
pub mod pool_types;
pub mod price_board;
pub mod private_role_account;
pub mod role_gate;
pub mod role_tree;
pub mod shared_gate;
pub mod shielded_vaults;
pub mod testing;
pub mod vault;
pub mod vault_hub;
pub mod virtual_os;
pub mod wallets;
pub mod webauthn;
