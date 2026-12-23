// Disclosure (phase 7): what owners can show to an auditor, and nothing more.
// - Property proofs: "the vault behind tag T has threshold >= 2, an admin delay >= 2 days..." proven
//   and attested on chain (`ShieldedVaults.prove_properties` / `attest_properties`); the tag
//   `H(vault id, challenge)` means something only to who knows the vault id.
// - Viewing keys by scope: all future states (add the auditor's box key to the recipients of
//   `sealState`); past states over a period (`discloseStates` re-seals them, the auditor checks each
//   against its on-chain commitment); one wallet (`walletDisclosure`: its path, so the auditor
//   follows that wallet's public signature requests and transactions, and no other).
// - Receipts: a payment's transaction, the entry that authorized it and the proof the entry's
//   wallet is the vault's (`paymentReceipt` / `verifyReceipt`).
import { hash, shortString } from "starknet";
import { openState, sealState } from "./state_box.mjs";
import { encodeState, firstState, stateCommitment } from "./shielded.mjs";
import { walletPath } from "./vault.mjs";
import { payloadTargets } from "./role_payloads.mjs";
import { encodePolicy } from "./gate.mjs";

const tag = (s) => BigInt(shortString.encodeShortString(s));
const poseidon = (items) => BigInt(hash.computePoseidonHashOnElements(items.map(BigInt)));
export const DISCLOSE_TAG = tag("EUTHYNA_DISCLOSE_V1");
export const PROPERTY_TAG = tag("EUTHYNA_PROPERTIES_V1");
export const PROP = { THRESHOLD_GTE: 1, OWNERS_LTE: 2, OWNERS_GTE: 3, ADMIN_DELAY_GTE: 4, RECOVERY_DELAY_GTE: 5, GUARDIANS_GTE: 6, IS_OWNER: 7, NO_PENDING: 8, IS_GUARDIAN: 9 };
export const PROVE_PROPERTIES_SELECTOR = BigInt(hash.getSelectorFromName("prove_properties"));

export const disclosureTag = (id, challenge) => poseidon([DISCLOSE_TAG, id, challenge]);
export const ownerHash = (o) => poseidon([o.kind, o.id]);
export const propertiesBody = (t, at, properties) => [PROPERTY_TAG, BigInt(t), BigInt(at), BigInt(properties.length), ...properties.flatMap(([k, b]) => [BigInt(k), BigInt(b)])];
export const propertyStatement = (t, at, properties) => poseidon(propertiesBody(t, at, properties));

/** Calldata of the virtual `__execute__` proving `properties` of `state` for `challenge`. */
export function provePropertiesCalldata(contract, state, challenge, properties) {
  const calldata = [...encodeState(state), BigInt(challenge), BigInt(properties.length), ...properties.flatMap(([k, b]) => [BigInt(k), BigInt(b)])];
  return [1n, BigInt(contract), PROVE_PROPERTIES_SELECTOR, BigInt(calldata.length), ...calldata];
}

/** What the auditor checks: the tag is the vault it was told about, and the statement was attested
 *  (`attestedAt(statement)`, the contract's `attested_at`). */
export async function verifyProperties({ vaultId: id, challenge, at, properties, attestedAt }) {
  const statement = propertyStatement(disclosureTag(id, challenge), at, properties);
  const block = Number(await attestedAt(statement));
  return { statement, attested: block > 0, block };
}

/** Past states re-sealed to an auditor: those this owner opens among `events` (oldest first) whose
 *  block is in [fromBlock, toBlock]. */
export async function discloseStates({ events, boxKey, auditorPub, fromBlock = 0, toBlock = Infinity }) {
  const out = [];
  for (const e of events) {
    if (e.block < fromBlock || e.block > toBlock) continue;
    const opened = await openState({ blob: e.blob, boxKey });
    if (!opened) continue;
    out.push({ commitment: BigInt(e.commitment), block: e.block, blob: await sealState({ ...opened, recipients: [auditorPub] }) });
  }
  return out;
}

/** The auditor's side: opens each item, checks it is a state of the chain: out of a proven action
 *  (`isState`), or a first state that is the one its seed and configuration give. */
export async function verifyDisclosedStates({ items, auditorKey, isState }) {
  const states = [];
  const real = async (st, commitment) => (BigInt(st.nonce) === 0n ? stateCommitment(firstState(st)) === commitment : isState(commitment));
  for (const item of items) {
    const opened = await openState({ blob: item.blob, boxKey: auditorKey });
    if (!opened || stateCommitment(opened.state) !== item.commitment || !(await real(opened.state, item.commitment))) throw new Error(`item at block ${item.block} does not match the chain`);
    states.push({ ...opened, block: item.block });
  }
  return states;
}

/** One wallet, nothing else: the auditor recomputes the path and follows it. */
export const walletDisclosure = ({ vaultId, walletSecret, domain = 0n, chain }) => ({
  vaultId: BigInt(vaultId), walletSecret: BigInt(walletSecret), domain: BigInt(domain), chain, path: walletPath({ vault: vaultId, walletSecret, domain, chain }),
});
export const verifyWalletDisclosure = (d) => walletPath({ vault: d.vaultId, walletSecret: d.walletSecret, domain: d.domain, chain: d.chain }) === BigInt(d.path);

/** A receipt for one payment: the payload, its entry (from the batch or the hub's
 *  `SignRequested`), and the wallet disclosure of its path. */
export const paymentReceipt = ({ payload, entry, wallet }) => ({ payload, entry, wallet });
export function verifyReceipt({ payload, entry, wallet }) {
  const { targets } = payloadTargets(payload);
  return verifyWalletDisclosure(wallet) && BigInt(entry.path) === BigInt(wallet.path) && targets.some((t) => t.hash === BigInt(entry.payloadHash));
}

// ------------------------------------------------------------------ roles (shared gate)

export const ROLE_DISCLOSE_TAG = tag("EUTHYNA_ROLE_DISCLOSE_V1");
export const ROLE_PROPERTY_TAG = tag("EUTHYNA_ROLE_PROPERTIES_V1");
export const RPROP = { BUDGET_LTE: 1, EXPIRES_BEFORE: 2, MAX_VALUE_LTE: 3, FINAL_ABOVE_LTE: 4, ONLY_CHAIN: 5 };
export const PROVE_ROLE_PROPERTIES_SELECTOR = BigInt(hash.getSelectorFromName("prove_role_properties"));

/** Tag of a role for an auditor who knows its vault and its key. */
export const roleDisclosureTag = (vault, publicKey, challenge) => poseidon([ROLE_DISCLOSE_TAG, vault, publicKey, challenge]);
export const roleStatement = (t, at, properties) =>
  poseidon([ROLE_PROPERTY_TAG, BigInt(t), BigInt(at), BigInt(properties.length), ...properties.flatMap(([k, b]) => [BigInt(k), BigInt(b)])]);

/** Calldata of the gate's virtual `__execute__` proving `properties` of a role (`roleRequest`'s
 *  `opening` and the role's policy). */
export function proveRolePropertiesCalldata(gate, opening, policy, challenge, properties) {
  const calldata = [
    BigInt(opening.vault), BigInt(opening.publicKey), BigInt(opening.walletSecret), BigInt(opening.roleSecret), BigInt(opening.epoch ?? 0n), BigInt(opening.index),
    BigInt(opening.siblings.length), ...opening.siblings.map(BigInt),
    ...encodePolicy(policy), BigInt(challenge), BigInt(properties.length), ...properties.flatMap(([k, b]) => [BigInt(k), BigInt(b)]),
  ];
  return [1n, BigInt(gate), PROVE_ROLE_PROPERTIES_SELECTOR, BigInt(calldata.length), ...calldata];
}
