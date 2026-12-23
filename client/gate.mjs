// Encoders mirroring the Cairo Serde layout of `euthyna_starknet` (Eip1559Tx, GatePolicy,
// BudgetWitness) and the gate hashes. Checked against Cairo in cairo/tests/test_client_vectors.cairo.
import { ec, hash, shortString } from "starknet";
import { keccak256, serializeTransaction } from "viem";
import { encodePayload, payloadTargets } from "./role_payloads.mjs";
import { bytesToBigInt, hexToBytes, randomBytes } from "./bytes.mjs";

const tag = (s) => BigInt(shortString.encodeShortString(s));
export const GATE_POLICY_TAG = tag("EUTHYNA_GATE_POLICY_V5");
export const PERMISSION_TAG = tag("EUTHYNA_PERMISSION_V3");
export const AGENT_SIG_TAG = tag("EUTHYNA_GATE_SIG_V1");
export const BUDGET_NOTE_TAG = tag("EUTHYNA_BUDGET_NOTE_V1");
export const BUDGET_NULLIFIER_TAG = tag("EUTHYNA_BUDGET_NF_V1");
export const AUTHORIZE_SELECTOR = BigInt(hash.getSelectorFromName("authorize"));
const MASK128 = (1n << 128n) - 1n;
const poseidon = (items) => BigInt(hash.computePoseidonHashOnElements(items));

export const u256 = (v) => [BigInt(v) & MASK128, BigInt(v) >> 128n];
const span = (items, enc = (x) => [BigInt(x)]) => [BigInt(items.length), ...items.flatMap(enc)];

/** Cairo ByteArray Serde: [full_words_len, ...bytes31 words, pending_word, pending_word_len]. */
export function byteArray(hex) {
  const bytes = hexToBytes(hex);
  const words = [];
  let i = 0;
  for (; i + 31 <= bytes.length; i += 31) words.push(bytesToBigInt(bytes.subarray(i, i + 31)));
  const pending = bytes.subarray(i);
  return [BigInt(words.length), ...words, pending.length ? bytesToBigInt(pending) : 0n, BigInt(pending.length)];
}

export const encodeTx = (tx) => [
  BigInt(tx.chainId),
  BigInt(tx.nonce),
  BigInt(tx.maxPriorityFeePerGas),
  BigInt(tx.maxFeePerGas),
  BigInt(tx.gas),
  BigInt(tx.to),
  ...u256(tx.value),
  ...byteArray(tx.data ?? "0x"),
];

/** `{ expiresAt, chains: [{ id, native }], maxValue, maxGasCost, budget: { period, limit },
 *  prices: [{ pair, reference }], permissionsRoot, … }`: `native` is the chain's coin, an index in
 *  `prices`; `pair` its live price on Starknet ("ETH/USD", null: none), `reference` the owners'
 *  price (micro-USD per whole coin), used when there is no recent live one. */
export const encodePolicy = (p) => [
  BigInt(p.expiresAt),
  ...span(p.chains, (c) => [chainFelt(c.id), BigInt(c.native)]),
  ...u256(p.maxValue),
  ...u256(p.maxGasCost),
  ...span(p.allowedTargets),
  ...span(p.erc20Limits, (l) => [BigInt(l.token), ...u256(l.maxAmount), l.countsInBudget ? 1n : 0n, BigInt(l.decimals)]),
  ...span(p.erc20Recipients),
  BigInt(p.budget?.period ?? 0),
  ...u256(p.budget?.limit ?? 0),
  ...span(p.prices ?? [], (x) => [x.pair ? tag(x.pair) : 0n, BigInt(x.reference)]),
  ...span(p.conditions ?? [], (c) => [
    ...u256(c.chainId),
    BigInt(c.account),
    ...u256(c.slot),
    ...u256(c.minValue),
    ...u256(c.maxValue),
    BigInt(c.maxAge),
  ]),
  BigInt(p.permissionsRoot ?? 0),
  BigInt(p.permissionsDepth ?? 0),
  BigInt(p.selfAddress ?? 0),
  ...u256(p.finalAbove ?? 0),
  BigInt(p.salt),
];

// ------------------------------------------------------------------ Zodiac-style permissions
//
// (`cairo/src/conditions.cairo`) `kind` selects the permission:
// - "evm" (default): `{ chainId, target, call, selector, maxValue, keepsValue, conditions }`; `call`:
//   "function" (`selector`, default), "any" (any calldata) or "transfer" (none: the chain's coin);
//   the native value counts in the budget unless `keepsValue` (it wraps ETH: it stays)
// - "typed": `{ chainId, domainSeparator, typeHash, conditions }` (EIP-712)
// - "personal": `{ chainId, messageHash }` (personal_sign; 0: any message)
// - "solana": `{ cluster, program, dataPrefix (hex), selfKey, conditions }` (one instruction)
// - "bitcoin": `{ network, selfPubkeyHash, recipients (sha256 of scripts), maxAmount, maxFee }`
// Conditions: `[{ parent, op, param, value }]`. A role's permissions are the leaves of a Merkle
// tree; its policy keeps the root (`permissionsRoot`, `permissionsDepth`), a request opens only
// the ones it uses.

export const OP = {
  PASS: 0, AND: 1, OR: 2, NOR: 3, EQ: 10, GT: 11, LT: 12, EQ_SELF: 13, BITMASK: 14, ALLOWANCE: 15, VALUE_LTE: 16,
  ALLOWANCE_PRICED: 17, EQ_BYTES: 18, LEN_LTE: 19, ARRAY_SOME: 20, ARRAY_EVERY: 21, MATCHES: 22, EQ_ADDRESS: 24,
};
/** What an EVM permission lets through (`call`). */
export const CALLS = ["function", "any", "transfer"];
/** Solana `param` reading the instruction's account `i`: `SOLANA_ACCOUNT + i`. */
export const SOLANA_ACCOUNT = 0x10000;
/** Solana `param` reading the u64 `n` bytes from the end of the data: `SOLANA_FROM_END + n`. */
export const SOLANA_FROM_END = 0x8000;
/** `BITMASK` value: `(word >> 8 * shift) & mask == expected` (mask and expected: 120 bits). */
export const bitmask = ({ shift = 0, mask, expected }) => (BigInt(shift) << 240n) | (BigInt(mask) << 120n) | BigInt(expected);
/** `ALLOWANCE_PRICED` value: an index in the policy's prices. */
export const priced = ({ price, decimals }) => (BigInt(price) << 8n) | BigInt(decimals);

const encodeConditions = (cs) => span(cs ?? [], (c) => [BigInt(c.parent ?? 0), BigInt(c.op), BigInt(c.param ?? 0), ...u256(c.value ?? 0)]);
const chainFelt = (c) => (typeof c === "string" && !/^(0x[0-9a-f]+|[0-9]+)$/i.test(c) ? tag(c) : BigInt(c));
export const PERMISSION_KINDS = ["evm", "typed", "personal", "solana", "bitcoin", "delegation"];

export function encodePermission(p) {
  const kind = p.kind ?? "evm";
  const k = BigInt(PERMISSION_KINDS.indexOf(kind));
  switch (kind) {
    case "evm":
      if (!CALLS.includes(p.call ?? "function")) throw new Error(`unknown call ${p.call}`);
      return [k, BigInt(p.chainId), BigInt(p.target), BigInt(CALLS.indexOf(p.call ?? "function")), BigInt(p.selector ?? 0), ...u256(p.maxValue ?? 0), p.keepsValue ? 1n : 0n, ...encodeConditions(p.conditions)];
    case "typed":
      return [k, BigInt(p.chainId), ...u256(p.domainSeparator), ...u256(p.typeHash), ...encodeConditions(p.conditions)];
    case "personal":
      return [k, BigInt(p.chainId), ...u256(p.messageHash ?? 0)];
    case "solana":
      return [k, chainFelt(p.cluster), ...u256(p.program), ...byteArray(p.dataPrefix ?? "0x"), ...u256(p.selfKey ?? 0), ...encodeConditions(p.conditions)];
    case "delegation":
      return [k, BigInt(p.chainId), BigInt(p.address)];
    case "bitcoin":
      return [k, chainFelt(p.network), ...u256(p.selfPubkeyHash), ...span(p.recipients ?? [], (r) => u256(r)), BigInt(p.maxAmount), BigInt(p.maxFee)];
    default:
      throw new Error(`unknown permission kind ${kind}`);
  }
}

export const permissionLeaf = (p) => poseidon([PERMISSION_TAG, ...encodePermission(p)]);

/** The role's permission tree: `{ root, depth, witness(i) }` (`witness` is what a request carries). */
export function permissionTree(permissions) {
  const leaves = permissions.map(permissionLeaf);
  let depth = 0;
  while (1 << depth < Math.max(leaves.length, 1)) depth++;
  const levels = [leaves.concat(Array((1 << depth) - leaves.length).fill(0n))];
  for (let d = 0; d < depth; d++) {
    const prev = levels[d];
    const next = [];
    for (let i = 0; i < prev.length; i += 2) next.push(hashPair(prev[i], prev[i + 1]));
    levels.push(next);
  }
  return {
    root: levels[depth][0],
    depth,
    witness(index) {
      const siblings = [];
      let position = index;
      for (let d = 0; d < depth; d++) {
        siblings.push(levels[d][position ^ 1]);
        position >>= 1;
      }
      return { permission: permissions[index], index: BigInt(index), siblings };
    },
  };
}

export const encodePermissionWitness = (w) => [...encodePermission(w.permission), BigInt(w.index), ...span(w.siblings)];

export const policyCommitment = (p) => poseidon([GATE_POLICY_TAG, ...encodePolicy(p)]);

export const ethSigningHash = (tx) =>
  BigInt(keccak256(serializeTransaction({ type: "eip1559", accessList: [], ...tx })));

export function agentRequestHash({ chainId, gate, agentId, payloadHash }) {
  return poseidon([AGENT_SIG_TAG, BigInt(chainId), BigInt(gate), BigInt(agentId), ...u256(payloadHash)]);
}

// ------------------------------------------------------------------ private rolling budget

export const budgetNoteCommitment = ({ gate, agentId, epoch = 0n, note }) =>
  poseidon([
    BUDGET_NOTE_TAG,
    BigInt(gate),
    BigInt(agentId),
    BigInt(epoch),
    BigInt(note.windowStart),
    ...u256(note.spent),
    BigInt(note.salt),
  ]);

export const budgetNullifier = ({ gate, agentId, salt }) =>
  poseidon([BUDGET_NULLIFIER_TAG, BigInt(gate), BigInt(agentId), BigInt(salt)]);

/** Mirrors `next_budget_note` (the agent keeps this state off chain). */
export function nextBudgetNote({ note, period, limit, amount, now, newSalt }) {
  const rolled = BigInt(now) >= BigInt(note.windowStart) + BigInt(period);
  const next = rolled
    ? { windowStart: BigInt(now), spent: BigInt(amount), salt: BigInt(newSalt) }
    : { windowStart: BigInt(note.windowStart), spent: BigInt(note.spent) + BigInt(amount), salt: BigInt(newSalt) };
  if (next.spent > BigInt(limit)) throw new Error("budget exceeded");
  return next;
}

export const randomSalt = () => bytesToBigInt(randomBytes(31));

/** Calldata of the gate's `authorize` (virtual call). */
export function authorizeCalldata({ chainId, gate, agentId, tx, policy, budget, stateBlocks = [], agentPrivateKey }) {
  const payloadHash = ethSigningHash(tx);
  const requestHash = agentRequestHash({ chainId, gate, agentId, payloadHash });
  const sig = ec.starkCurve.sign(`0x${requestHash.toString(16)}`, agentPrivateKey);
  const note = budget?.note ?? { windowStart: 0n, spent: 0n, salt: 0n };
  const witness = [BigInt(note.windowStart), ...u256(note.spent), BigInt(note.salt), BigInt(budget?.newSalt ?? 0n)];
  return {
    payloadHash,
    calldata: [
      BigInt(agentId),
      ...encodeTx(tx),
      ...encodePolicy(policy),
      ...witness,
      ...span(stateBlocks, (b) => u256(b)),
      sig.r,
      sig.s,
    ],
  };
}

// ------------------------------------------------------------------ shared gate (bundled roles)
//
// Roles are leaves of a Merkle tree (`role_tree`): `leaf = H(LEAF, vault, inner)`,
// `inner = H(INNER, role key, policy commitment, wallet secret, role secret, epoch)`. A request
// opens its leaf inside the proof; what is published names no vault and no role.

export const BATCH_TAG = tag("EUTHYNA_GATE_BATCH_V5");
export const ENTRY_LEN = 9;
export const ROLE_TREE_DEPTH = 20;
export const LEAF_TAG = tag("EUTHYNA_ROLE_LEAF_V1");
export const INNER_TAG = tag("EUTHYNA_ROLE_INNER_V1");
export const ROLE_SIG_TAG = tag("EUTHYNA_ROLE_SIG_V2");
export const ROLE_NOTE_TAG = tag("EUTHYNA_ROLE_NOTE_V1");
export const ROLE_NF_TAG = tag("EUTHYNA_ROLE_NF_V1");
export const AUTHORIZE_BATCH_SELECTOR = BigInt(hash.getSelectorFromName("authorize_batch"));

export const roleInner = ({ publicKey, policyCommitment: commitment, walletSecret, roleSecret, epoch = 0n }) =>
  poseidon([INNER_TAG, BigInt(publicKey), BigInt(commitment), BigInt(walletSecret), BigInt(roleSecret), BigInt(epoch)]);

export const roleLeaf = (vault, inner) => poseidon([LEAF_TAG, BigInt(vault), BigInt(inner)]);

export const hashPair = (left, right) => poseidon([BigInt(left), BigInt(right)]);

const ZEROS = (() => {
  const zeros = [0n];
  for (let i = 0; i < ROLE_TREE_DEPTH; i++) zeros.push(hashPair(zeros[i], zeros[i]));
  return zeros;
})();

/** Mirror of the shared gate's role tree, rebuilt from its `RoleLeaf { index, leaf, root }`
 *  events (public: the vault inserting a leaf is the caller anyway). */
export class RoleTree {
  constructor() {
    this.nodes = new Map(); // `${level}:${index}` -> node
    this.size = 0;
  }

  node(level, index) {
    return this.nodes.get(`${level}:${index}`) ?? ZEROS[level];
  }

  /** Inserts or replaces (revoke: leaf 0) the leaf at `index`; returns the new root. */
  set(index, leaf) {
    let position = BigInt(index);
    let node = BigInt(leaf);
    this.nodes.set(`0:${position}`, node);
    for (let level = 0; level < ROLE_TREE_DEPTH; level++) {
      const sibling = this.node(level, position ^ 1n);
      node = position % 2n === 0n ? hashPair(node, sibling) : hashPair(sibling, node);
      position /= 2n;
      this.nodes.set(`${level + 1}:${position}`, node);
    }
    this.size = Math.max(this.size, Number(index) + 1);
    return node;
  }

  get root() {
    return this.node(ROLE_TREE_DEPTH, 0n);
  }

  siblings(index) {
    const out = [];
    let position = BigInt(index);
    for (let level = 0; level < ROLE_TREE_DEPTH; level++) {
      out.push(this.node(level, position ^ 1n));
      position /= 2n;
    }
    return out;
  }

  /** From `RoleLeaf` events in order (`{ index, leaf }`). */
  static fromEvents(events) {
    const tree = new RoleTree();
    for (const e of events) tree.set(e.index, e.leaf);
    return tree;
  }
}

/** Root from a leaf, its index and its siblings (`role_tree::merkle_root`). */
export function merkleRoot(leaf, index, siblings) {
  if (siblings.length !== ROLE_TREE_DEPTH) throw new Error("bad Merkle path");
  let node = BigInt(leaf);
  let position = BigInt(index);
  for (const sibling of siblings) {
    node = position % 2n === 0n ? hashPair(node, sibling) : hashPair(sibling, node);
    position /= 2n;
  }
  return node;
}

export const roleRequestHash = ({ chainId, gate, leaf, payloadHash }) =>
  poseidon([ROLE_SIG_TAG, BigInt(chainId), BigInt(gate), BigInt(leaf), ...u256(payloadHash)]);

export const roleNoteCommitment = ({ gate, roleSecret, epoch = 0n, note }) =>
  poseidon([ROLE_NOTE_TAG, BigInt(gate), BigInt(roleSecret), BigInt(epoch), BigInt(note.windowStart), ...u256(note.spent), BigInt(note.salt)]);

export const roleNoteNullifier = ({ gate, roleSecret, salt }) =>
  poseidon([ROLE_NF_TAG, BigInt(gate), BigInt(roleSecret), BigInt(salt)]);

/** What a vault inserts for a role (`register_role(inner, first note)`), and what the role keeps.
 *  `roleKey`: the role's Stark private key. */
export function newRole({ gate, vault, roleKey, publicKey: givenKey, policy, walletSecret, roleSecret = randomSalt(), epoch = 0n, firstNote = { windowStart: 0n, spent: 0n, salt: randomSalt() } }) {
  // `publicKey` alone: the member keeps the private key (it signs each request itself).
  const publicKey = roleKey ? BigInt(ec.starkCurve.getStarkKey(roleKey)) : BigInt(givenKey);
  const inner = roleInner({ publicKey, policyCommitment: policyCommitment(policy), walletSecret, roleSecret, epoch });
  return {
    vault: BigInt(vault), roleKey, publicKey, policy, walletSecret: BigInt(walletSecret), roleSecret: BigInt(roleSecret), epoch: BigInt(epoch),
    inner, leaf: roleLeaf(vault, inner), note: firstNote,
    firstNoteCommitment: roleNoteCommitment({ gate, roleSecret, epoch, note: firstNote }),
  };
}

/** A role request, signed by the role's key (agent or employee); sent to the bundler only.
 *  `role`: from `newRole`, with its leaf `index`; `tree`: the current `RoleTree`. `payload`: see
 *  `role_payloads.mjs` (`tx` alone: an EVM transaction). `permission`: one witness, or a list (one
 *  per Solana instruction). */
export function roleRequest({ chainId, gate, role, index, tree, siblings, tx, payload, note, newSalt, stateBlocks = [], permission, signature }) {
  const p = payload ?? { evm: tx };
  const { targets, digest } = payloadTargets(p);
  const leaf = roleLeaf(role.vault, roleInner({ ...role, policyCommitment: policyCommitment(role.policy) }));
  // `signature` ({ r, s }): made by the member over `roleRequestHash` (the service never holds its key).
  const sig = signature ? { r: BigInt(signature.r), s: BigInt(signature.s) } : ec.starkCurve.sign(`0x${roleRequestHash({ chainId, gate, leaf, payloadHash: digest }).toString(16)}`, role.roleKey);
  const path = siblings ?? tree.siblings(index);
  const permissions = permission === undefined ? [] : Array.isArray(permission) ? permission : [permission];
  return {
    opening: { vault: role.vault, publicKey: role.publicKey, walletSecret: role.walletSecret, roleSecret: role.roleSecret, epoch: role.epoch, index: BigInt(index), siblings: path },
    leaf, root: merkleRoot(leaf, index, path),
    payload: p, tx: p.evm, targets, policy: role.policy, permission: permissions[0], permissions, note, newSalt: BigInt(newSalt ?? 0n), stateBlocks, r: sig.r, s: sig.s,
    payloadHash: targets[0].hash, digest,
  };
}

const encodeRoleRequest = (q) => [
  q.opening.vault, q.opening.publicKey, q.opening.walletSecret, q.opening.roleSecret, q.opening.epoch, q.opening.index,
  ...span(q.opening.siblings),
  ...encodePayload(q.payload ?? { evm: q.tx }),
  ...encodePolicy(q.policy),
  ...span(q.permissions ?? (q.permission ? [q.permission] : []), encodePermissionWitness),
  BigInt(q.note?.windowStart ?? 0n), ...u256(q.note?.spent ?? 0n), BigInt(q.note?.salt ?? 0n), BigInt(q.newSalt ?? 0n),
  ...span(q.stateBlocks, (b) => u256(b)),
  BigInt(q.r),
  BigInt(q.s),
];

export const DUMMY_PATH_TAG = tag("EUTHYNA_DUMMY_PATH_V1");
export const DUMMY_HASH_TAG = tag("EUTHYNA_DUMMY_HASH_V1");
export const DUMMY_NF_TAG = tag("EUTHYNA_DUMMY_NF_V1");
export const DUMMY_NOTE_TAG = tag("EUTHYNA_DUMMY_NOTE_V1");

/** The entry a padding request `{ seed, root, domain, chain }` publishes (`dummy_entry` in Cairo). */
export function dummyEntry({ seed, root, domain = 0n, chain, chainId }) {
  const h = (t, ...x) => poseidon([t, BigInt(seed), ...x]);
  const c = BigInt(chain ?? chainId);
  return {
    root: BigInt(root), path: h(DUMMY_PATH_TAG), domain: BigInt(domain), chain: c, chainId: c,
    payloadHash: ((h(DUMMY_HASH_TAG, 1n) & MASK128) << 128n) | (h(DUMMY_HASH_TAG) & MASK128),
    budgetNullifier: h(DUMMY_NF_TAG), newBudgetNote: h(DUMMY_NOTE_TAG), finalL1: false,
  };
}

/** Calldata of the virtual `__execute__`: one call to `authorize_batch(requests, dummies, layout)`;
 *  `layout[i]`: entry i is the next dummy (true) or the next request's entries. Default: requests
 *  only. */
export function authorizeBatchExecuteCalldata(gate, requests, { dummies = [], layout } = {}) {
  const order = layout ?? requests.map(() => false);
  if (order.length !== requests.length + dummies.length) throw new Error("bad layout");
  const calldata = [
    BigInt(requests.length), ...requests.flatMap(encodeRoleRequest),
    BigInt(dummies.length), ...dummies.flatMap((d) => [BigInt(d.seed), BigInt(d.root), BigInt(d.domain ?? 0n), BigInt(d.chain ?? d.chainId)]),
    BigInt(order.length), ...order.map((x) => (x ? 1n : 0n)),
  ];
  return [1n, BigInt(gate), AUTHORIZE_BATCH_SELECTOR, BigInt(calldata.length), ...calldata];
}

/** Entries of a batch L2->L1 message payload [class_hash, TAG, n, ENTRY_LEN felts per entry]:
 *  root, wallet path, curve, chain, hash, budget nullifier, new budget note, L1 finality. */
export function decodeBatchMessage(payload) {
  const felts = payload.map(BigInt);
  if (felts[1] !== BATCH_TAG) throw new Error("not a batch message");
  const n = Number(felts[2]);
  if (felts.length !== 3 + ENTRY_LEN * n) throw new Error("malformed batch message");
  const entries = [];
  for (let i = 0; i < n; i++) {
    const [root, path, domain, chain, low, high, budgetNullifier, newBudgetNote, finalL1] = felts.slice(3 + ENTRY_LEN * i, 3 + ENTRY_LEN * (i + 1));
    entries.push({ root, path, domain, chain, chainId: chain, payloadHash: (high << 128n) | low, budgetNullifier, newBudgetNote, finalL1: finalL1 === 1n });
  }
  return entries;
}

/** Calldata of `publish_batch(Span<BatchEntry>)`. */
export const publishBatchCalldata = (entries) => [
  BigInt(entries.length),
  ...entries.flatMap((e) => [e.root, e.path, BigInt(e.domain ?? 0n), BigInt(e.chain ?? e.chainId), ...u256(e.payloadHash), e.budgetNullifier, e.newBudgetNote, e.finalL1 ? 1n : 0n]),
];
