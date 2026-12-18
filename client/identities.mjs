// Vault wallets and private accounts.
// - Each vault wallet on another chain is a NEAR MPC key derived from (signer arm,
//   `euthyna/<vault>/<path_id>`): EVM / Bitcoin (secp256k1) and Solana (ed25519).
// - Each agent on Starknet's privacy pool is a `PrivateRoleAccount` owned by the vault.
// Path ids are random (`walletPathId`, `rolePathId`): they are public in `SignRequested` events and
// NEAR `sign` calls. One wallet signs on one chain.
import { hash, CallData } from "starknet";
import { chainPath, rolePathId, vaultWallet, walletPath, walletPathId } from "./vault.mjs";

export { chainPath, rolePathId, vaultWallet, walletPath, walletPathId };

/** Counterfactual address of a PrivateRoleAccount deployed through the UDC (not unique). */
export function privateRoleAccountAddress({ classHash, salt, pool, owner = 0, agentPublicKey, policyCommitment, vault, deployer = 0 }) {
  const calldata = CallData.compile([pool, owner, agentPublicKey, policyCommitment, vault]);
  return hash.calculateContractAddressFromHash(salt, classHash, calldata, deployer);
}
