// Vault wallets and private accounts.
// - Each vault wallet on another chain is a NEAR MPC key derived from (signer arm,
//   `euthyna/<path>`), `path = walletPath(vault, walletSecret, curve, chain)`: EVM / Bitcoin
//   (secp256k1) and Solana (ed25519). The path names no vault; one wallet serves one chain.
// - Each agent on Starknet's privacy pool is a `PrivateRoleAccount` owned by the vault.
import { hash, CallData } from "starknet";
import { derivationPath, vaultWallet, walletPath, walletSecret } from "./vault.mjs";

export { derivationPath, vaultWallet, walletPath, walletSecret };

/** Counterfactual address of a PrivateRoleAccount deployed through the UDC (not unique). */
export function privateRoleAccountAddress({ classHash, salt, pool, owner = 0, agentPublicKey, policyCommitment, vault, deployer = 0 }) {
  const calldata = CallData.compile([pool, owner, agentPublicKey, policyCommitment, vault]);
  return hash.calculateContractAddressFromHash(salt, classHash, calldata, deployer);
}
