// Shielded vaults client: a multisig that is only a commitment (`cairo/src/shielded_vaults.cairo`).
// The owners keep the vault's state (encrypted copies are published with each action); each action
// is proven by the bundler and published without naming the vault, its owners or who approved.
// A state follows from the one before and the action alone: whoever has both computes it, so nobody
// depends on the copy that was published.
// Checked against Cairo in cairo/tests/test_client_vectors.cairo.
import { hash, shortString } from "starknet";
import { encodeByteArray, chainTag, requestPayloadHash } from "./vault.mjs";
import { encodeTx, ethSigningHash } from "./gate.mjs";

const tag = (s) => BigInt(shortString.encodeShortString(s));
const poseidon = (items) => BigInt(hash.computePoseidonHashOnElements(items.map((x) => BigInt(x))));

export const STATE_TAG = tag("EUTHYNA_SHIELDED_STATE_V2");
export const NF_TAG = tag("EUTHYNA_SHIELDED_NF_V2");
export const ID_TAG = tag("EUTHYNA_SHIELDED_ID_V2");
export const APPROVAL_TAG = tag("EUTHYNA_SHIELDED_APPROVE_V2");
export const ACTION_TAG = tag("EUTHYNA_SHIELDED_ACTION_V2");
export const CONFIG_TAG = tag("EUTHYNA_SHIELDED_CONFIG_V2");
export const OWNER_TAG_TAG = tag("EUTHYNA_LEAF_OWNER_V1");
export const BATCH_TAG = tag("EUTHYNA_SHIELDED_BATCH_V1");
export const ENTRY_LEN = 10;
export const AUTHORIZE_ACTIONS_SELECTOR = BigInt(hash.getSelectorFromName("authorize_actions"));
export const EFFECT = { none: 0n, sign: 1n, insertRole: 2n, setRole: 3n };
const ACTIONS = ["SignForeign", "RegisterRole", "SetRole", "ProposeConfig", "ProposeRecovery", "CancelChange", "CancelRecovery", "ApplyConfig", "ApplyRecovery", "SignEvm"];

const span = (items, enc) => [BigInt(items.length), ...items.flatMap(enc)];
const encodeOwner = (o) => [BigInt(o.kind), BigInt(o.id)];

/** `{ owners, threshold, guardians, guardianThreshold, adminDelay, recoveryDelay }` */
export const encodeConfig = (c) => [
  ...span(c.owners, encodeOwner), BigInt(c.threshold),
  ...span(c.guardians ?? [], encodeOwner), BigInt(c.guardianThreshold ?? 0),
  BigInt(c.adminDelay ?? 0), BigInt(c.recoveryDelay ?? 0),
];

/** `{ id, seed, config, nonce, change, changeAfter, recovery, recoveryAfter }`: `change` (the
 *  owners') and `recovery` (the guardians') are hashes of what waits, 0 when nothing does. */
export const encodeState = (st) => [
  BigInt(st.id), BigInt(st.seed), ...encodeConfig(st.config), BigInt(st.nonce ?? 0),
  BigInt(st.change ?? 0), BigInt(st.changeAfter ?? 0), BigInt(st.recovery ?? 0), BigInt(st.recoveryAfter ?? 0),
];

export const configHash = (c) => poseidon([CONFIG_TAG, ...encodeConfig(c)]);
export const recoveryHash = (owners, threshold) =>
  poseidon([CONFIG_TAG, tag("recovery"), ...span(owners, encodeOwner), BigInt(threshold)]);
/** The vault's id: its seed and its first configuration (another configuration, another vault). */
export const vaultId = (seed, firstConfig) => poseidon([ID_TAG, BigInt(seed), configHash(firstConfig)]);
/** The only first state a seed and a configuration give. */
export const firstState = ({ seed, config }) => ({ id: vaultId(seed, config), seed: BigInt(seed), config, nonce: 0n, change: 0n, changeAfter: 0n, recovery: 0n, recoveryAfter: 0n });
export const stateCommitment = (st) => poseidon([STATE_TAG, ...encodeState(st)]);
export const stateNullifier = ({ seed, id, nonce }) => poseidon([NF_TAG, BigInt(seed), BigInt(id), BigInt(nonce)]);
export const leafOwnerTag = (id, salt) => poseidon([OWNER_TAG_TAG, id, salt]);

/** `{ SignEvm: { walletSecret, tx } }` (an EVM transaction, hashed by the contract: owners can read
 *  it in their wallet, `clear_signing.mjs`), `{ SignForeign: { walletSecret, domain, chain, payload
 *  } }` (any other hash or message), `{ RegisterRole: { inner,
 *  budgetNote, ownerSalt } }`, `{ SetRole: { index, ownerSalt, inner, budgetNote } }` (inner 0:
 *  revoke), `{ ProposeConfig: config }`, `{ ProposeRecovery: { owners, threshold } }`,
 *  `{ CancelChange: true }`, `{ CancelRecovery: true }`, `{ ApplyConfig: config }`,
 *  `{ ApplyRecovery: { owners, threshold } }`. */
export function encodeAction(action) {
  const [[name, v]] = Object.entries(action);
  const index = BigInt(ACTIONS.indexOf(name));
  if (index < 0n) throw new Error(`unknown action ${name}`);
  switch (name) {
    case "SignForeign":
      return [index, BigInt(v.walletSecret), BigInt(v.domain), chainTag(v.chain), ...encodeByteArray(v.payload)];
    case "SignEvm":
      return [index, BigInt(v.walletSecret), ...encodeTx(v.tx)];
    case "RegisterRole":
      return [index, BigInt(v.inner), BigInt(v.budgetNote ?? 0), BigInt(v.ownerSalt)];
    case "SetRole":
      return [index, BigInt(v.index), BigInt(v.ownerSalt), BigInt(v.inner ?? 0), BigInt(v.budgetNote ?? 0)];
    case "ProposeConfig":
    case "ApplyConfig":
      return [index, ...encodeConfig(v)];
    case "ProposeRecovery":
    case "ApplyRecovery":
      return [index, ...span(v.owners, encodeOwner), BigInt(v.threshold)];
    default:
      return [index];
  }
}

/** What an action has NEAR sign: `{ walletSecret, domain, chain, hash }`, or null. */
export function signatureOf(action) {
  if (action.SignEvm) {
    const { walletSecret, tx } = action.SignEvm;
    return { walletSecret, domain: 0n, chain: Number(tx.chainId), hash: ethSigningHash(tx) };
  }
  if (action.SignForeign) {
    const { walletSecret, domain, chain, payload } = action.SignForeign;
    return { walletSecret, domain: BigInt(domain), chain, hash: BigInt(requestPayloadHash(domain, payload)) };
  }
  return null;
}

export const actionHash = (action) => poseidon([ACTION_TAG, ...encodeAction(action)]);

/** What each owner (or guardian) signs: `action` on the state `commitment`. */
export const approvalDigest = ({ chainId, contract, commitment, actionHash: h }) =>
  poseidon([APPROVAL_TAG, chainId, contract, commitment, h]);

const sameGuardians = (a, b) => {
  const enc = (c) => [...span(c.guardians ?? [], encodeOwner), BigInt(c.guardianThreshold ?? 0), BigInt(c.recoveryDelay ?? 0)].join();
  return enc(a) === enc(b);
};

/** The state after an action proven at `now` (seconds), as the contract computes it. */
export function nextState(state, action, { now = 0n } = {}) {
  const next = { ...state, nonce: BigInt(state.nonce ?? 0) + 1n };
  const [[name, v]] = Object.entries(action);
  if (name === "ProposeConfig") Object.assign(next, { change: configHash(v), changeAfter: BigInt(now) + BigInt(state.config.adminDelay ?? 0) });
  if (name === "ProposeRecovery") Object.assign(next, { recovery: recoveryHash(v.owners, v.threshold), recoveryAfter: BigInt(now) + BigInt(state.config.recoveryDelay ?? 0) });
  if (name === "CancelChange") Object.assign(next, { change: 0n, changeAfter: 0n });
  if (name === "CancelRecovery") Object.assign(next, { recovery: 0n, recoveryAfter: 0n });
  if (name === "ApplyConfig") {
    // A recovery asked by other guardians goes with them.
    if (!sameGuardians(state.config, v)) Object.assign(next, { recovery: 0n, recoveryAfter: 0n });
    Object.assign(next, { config: v, change: 0n, changeAfter: 0n });
  }
  if (name === "ApplyRecovery") Object.assign(next, { config: { ...state.config, owners: v.owners, threshold: v.threshold }, change: 0n, changeAfter: 0n, recovery: 0n, recoveryAfter: 0n });
  return next;
}

/** `approvals: [{ signer: owner, signature: felts }]`; `blobHash`: Poseidon of the encrypted state. */
export const encodeRequest = (q) => [
  ...encodeState(q.state), ...encodeAction(q.action),
  ...span(q.approvals ?? [], (a) => [...encodeOwner(a.signer), ...span(a.signature, (x) => [BigInt(x)])]),
  BigInt(q.blobHash),
];

/** Calldata of the virtual `__execute__`: one call to `authorize_actions(Span<ShieldedRequest>)`. */
export function authorizeActionsCalldata(contract, requests) {
  const calldata = [BigInt(requests.length), ...requests.flatMap(encodeRequest)];
  return [1n, BigInt(contract), AUTHORIZE_ACTIONS_SELECTOR, BigInt(calldata.length), ...calldata];
}

export function decodeBatchMessage(payload) {
  const felts = payload.map(BigInt);
  if (felts[1] !== BATCH_TAG) throw new Error("not a shielded batch message");
  const n = Number(felts[2]);
  if (felts.length !== 3 + ENTRY_LEN * n) throw new Error("malformed shielded batch message");
  const entries = [];
  for (let i = 0; i < n; i++) {
    const [nullifier, newCommitment, effect, a, b, c, d, low, high, blobHash] = felts.slice(3 + ENTRY_LEN * i, 3 + ENTRY_LEN * (i + 1));
    entries.push({ nullifier, newCommitment, effect, a, b, c, d, hashLow: low, hashHigh: high, blobHash });
  }
  return entries;
}

/** Calldata of `publish_batch(entries, blobs)`. */
export const publishBatchCalldata = (entries, blobs) => [
  BigInt(entries.length),
  ...entries.flatMap((e) => [e.nullifier, e.newCommitment, e.effect, e.a, e.b, e.c, e.d, e.hashLow, e.hashHigh, e.blobHash]),
  BigInt(blobs.length),
  ...blobs.flatMap((b) => span(b, (x) => [BigInt(x)])),
];

export const blobHash = (blob) => poseidon(blob);
