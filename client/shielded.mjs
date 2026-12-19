// Shielded vaults client: a multisig that is only a commitment (`cairo/src/shielded_vaults.cairo`).
// The owners keep the vault's state (encrypted copies are published with each action); each action
// is proven by the bundler and published without naming the vault, its owners or who approved.
// Checked against Cairo in cairo/tests/test_client_vectors.cairo.
import { hash, shortString } from "starknet";
import { encodeByteArray, chainTag } from "./vault.mjs";

const tag = (s) => BigInt(shortString.encodeShortString(s));
const poseidon = (items) => BigInt(hash.computePoseidonHashOnElements(items.map((x) => BigInt(x))));

export const STATE_TAG = tag("EUTHYNA_SHIELDED_STATE_V1");
export const NF_TAG = tag("EUTHYNA_SHIELDED_NF_V1");
export const ID_TAG = tag("EUTHYNA_SHIELDED_ID_V1");
export const APPROVAL_TAG = tag("EUTHYNA_SHIELDED_APPROVE_V1");
export const ACTION_TAG = tag("EUTHYNA_SHIELDED_ACTION_V1");
export const CONFIG_TAG = tag("EUTHYNA_SHIELDED_CONFIG_V1");
export const OWNER_TAG_TAG = tag("EUTHYNA_LEAF_OWNER_V1");
export const BATCH_TAG = tag("EUTHYNA_SHIELDED_BATCH_V1");
export const ENTRY_LEN = 10;
export const AUTHORIZE_ACTIONS_SELECTOR = BigInt(hash.getSelectorFromName("authorize_actions"));
export const PENDING = { none: 0n, config: 1n, recovery: 2n };
export const EFFECT = { none: 0n, sign: 1n, insertRole: 2n, setRole: 3n };
const ACTIONS = ["SignForeign", "RegisterRole", "SetRole", "ProposeConfig", "ProposeRecovery", "CancelPending", "ApplyPending"];

const span = (items, enc) => [BigInt(items.length), ...items.flatMap(enc)];
const encodeOwner = (o) => [BigInt(o.kind), BigInt(o.id)];

/** `{ owners, threshold, guardians, guardianThreshold, adminDelay, recoveryDelay }` */
export const encodeConfig = (c) => [
  ...span(c.owners, encodeOwner), BigInt(c.threshold),
  ...span(c.guardians ?? [], encodeOwner), BigInt(c.guardianThreshold ?? 0),
  BigInt(c.adminDelay ?? 0), BigInt(c.recoveryDelay ?? 0),
];

/** `{ idSeed, config, nonce, pendingKind, pendingHash, pendingAfter, salt }` */
export const encodeState = (st) => [
  BigInt(st.idSeed), ...encodeConfig(st.config), BigInt(st.nonce ?? 0),
  BigInt(st.pendingKind ?? 0), BigInt(st.pendingHash ?? 0), BigInt(st.pendingAfter ?? 0), BigInt(st.salt),
];

export const vaultId = (idSeed) => poseidon([ID_TAG, idSeed]);
export const stateCommitment = (st) => poseidon([STATE_TAG, ...encodeState(st)]);
export const stateNullifier = (idSeed, nonce) => poseidon([NF_TAG, idSeed, BigInt(nonce)]);
export const configHash = (c) => poseidon([CONFIG_TAG, ...encodeConfig(c)]);
export const recoveryHash = (owners, threshold) =>
  poseidon([CONFIG_TAG, tag("recovery"), ...span(owners, encodeOwner), BigInt(threshold)]);
export const leafOwnerTag = (id, salt) => poseidon([OWNER_TAG_TAG, id, salt]);

/** `{ SignForeign: { walletSecret, domain, chain, payload } }`, `{ RegisterRole: { inner,
 *  budgetNote, ownerSalt } }`, `{ SetRole: { index, ownerSalt, inner, budgetNote } }` (inner 0:
 *  revoke), `{ ProposeConfig: config }`, `{ ProposeRecovery: { owners, threshold } }`,
 *  `{ CancelPending: true }`, `{ ApplyPending: config }`. */
export function encodeAction(action) {
  const [[name, v]] = Object.entries(action);
  const index = BigInt(ACTIONS.indexOf(name));
  if (index < 0n) throw new Error(`unknown action ${name}`);
  switch (name) {
    case "SignForeign":
      return [index, BigInt(v.walletSecret), BigInt(v.domain), chainTag(v.chain), ...encodeByteArray(v.payload)];
    case "RegisterRole":
      return [index, BigInt(v.inner), BigInt(v.budgetNote ?? 0), BigInt(v.ownerSalt)];
    case "SetRole":
      return [index, BigInt(v.index), BigInt(v.ownerSalt), BigInt(v.inner ?? 0), BigInt(v.budgetNote ?? 0)];
    case "ProposeConfig":
    case "ApplyPending":
      return [index, ...encodeConfig(v)];
    case "ProposeRecovery":
      return [index, ...span(v.owners, encodeOwner), BigInt(v.threshold)];
    default:
      return [index];
  }
}

export const actionHash = (action) => poseidon([ACTION_TAG, ...encodeAction(action)]);

/** What each owner (or guardian) signs: `action` on the state `commitment`. */
export const approvalDigest = ({ chainId, contract, commitment, actionHash: h }) =>
  poseidon([APPROVAL_TAG, chainId, contract, commitment, h]);

/** The state after an action (the owners keep it; its commitment is what goes on chain). */
export function nextState(state, action, { newSalt, now }) {
  const next = { ...state, nonce: BigInt(state.nonce ?? 0) + 1n, salt: BigInt(newSalt) };
  const [[name, v]] = Object.entries(action);
  if (name === "ProposeConfig") Object.assign(next, { pendingKind: PENDING.config, pendingHash: configHash(v), pendingAfter: BigInt(now) + BigInt(state.config.adminDelay ?? 0) });
  if (name === "ProposeRecovery") Object.assign(next, { pendingKind: PENDING.recovery, pendingHash: recoveryHash(v.owners, v.threshold), pendingAfter: BigInt(now) + BigInt(state.config.recoveryDelay ?? 0) });
  if (name === "CancelPending") Object.assign(next, { pendingKind: 0n, pendingHash: 0n, pendingAfter: 0n });
  if (name === "ApplyPending") {
    next.config = BigInt(state.pendingKind) === PENDING.config ? v : { ...state.config, owners: v.owners, threshold: v.threshold };
    Object.assign(next, { pendingKind: 0n, pendingHash: 0n, pendingAfter: 0n });
  }
  return next;
}

/** `approvals: [{ signer: owner, signature: felts }]`; `blobHash`: Poseidon of the encrypted state. */
export const encodeRequest = (q) => [
  ...encodeState(q.state), ...encodeAction(q.action),
  ...span(q.approvals ?? [], (a) => [...encodeOwner(a.signer), ...span(a.signature, (x) => [BigInt(x)])]),
  BigInt(q.newSalt), BigInt(q.blobHash),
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
