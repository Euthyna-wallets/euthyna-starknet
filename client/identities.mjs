// Unlinkable identities: one Ethereum-family address per (agent, path) from the NEAR MPC, and one
// Starknet PrivateRoleAccount per agent. Agent ids and path ids should be random: they are public
// in the gate's `Authorized` events and in the NEAR `sign` calls.
import { hash, CallData } from "starknet";
import { derivedEthAddress } from "./mpc.mjs";

/** Relay derivation path, as `near/starknet-gate-relay` builds it. */
export const gatePath = (agentId, pathId) =>
  `euthyna-sn-gate/${BigInt(agentId).toString(16).padStart(64, "0")}/${BigInt(pathId).toString(16).padStart(64, "0")}`;

export async function agentEvmAddress({ provider, mpc, relay, agentId, pathId }) {
  return derivedEthAddress({ provider, mpc, predecessor: relay, path: gatePath(agentId, pathId) });
}

/** Counterfactual address of a PrivateRoleAccount deployed through the UDC (not unique). */
export function privateRoleAccountAddress({ classHash, salt, pool, owner, agentPublicKey, policyCommitment, deployer = 0 }) {
  const calldata = CallData.compile([pool, owner, agentPublicKey, policyCommitment]);
  return hash.calculateContractAddressFromHash(salt, classHash, calldata, deployer);
}
