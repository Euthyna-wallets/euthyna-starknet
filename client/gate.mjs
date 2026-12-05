// Encoders mirroring the Cairo Serde layout of `euthyna_starknet` (Eip1559Tx, GatePolicy,
// BudgetWitness) and the gate hashes. Checked against Cairo in cairo/tests/test_client_vectors.cairo.
import { ec, hash, shortString } from "starknet";
import { keccak256, serializeTransaction } from "viem";

const tag = (s) => BigInt(shortString.encodeShortString(s));
export const GATE_POLICY_TAG = tag("EUTHYNA_GATE_POLICY_V2");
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
  const bytes = Buffer.from(hex.replace(/^0x/, ""), "hex");
  const words = [];
  let i = 0;
  for (; i + 31 <= bytes.length; i += 31) words.push(BigInt(`0x${bytes.subarray(i, i + 31).toString("hex")}`));
  const pending = bytes.subarray(i);
  return [BigInt(words.length), ...words, pending.length ? BigInt(`0x${pending.toString("hex")}`) : 0n, BigInt(pending.length)];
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

export const encodePolicy = (p) => [
  BigInt(p.expiresAt),
  ...span(p.chainIds),
  ...u256(p.maxValue),
  ...u256(p.maxGasCost),
  ...span(p.allowedTargets),
  ...span(p.erc20Limits, (l) => [BigInt(l.token), ...u256(l.maxAmount), l.countsInBudget ? 1n : 0n, BigInt(l.decimals)]),
  ...span(p.erc20Recipients),
  BigInt(p.budget?.period ?? 0),
  ...u256(p.budget?.limit ?? 0),
  ...span(p.conditions ?? [], (c) => [
    ...u256(c.chainId),
    BigInt(c.account),
    ...u256(c.slot),
    ...u256(c.minValue),
    ...u256(c.maxValue),
    BigInt(c.maxAge),
  ]),
  BigInt(p.salt),
];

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

export const randomSalt = () => BigInt(`0x${Buffer.from(crypto.getRandomValues(new Uint8Array(31))).toString("hex")}`);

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
