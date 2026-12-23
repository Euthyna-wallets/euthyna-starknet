// Prints reference values used by cairo/tests/test_client_vectors.cairo.
import { hash, shortString } from "starknet";
import * as g from "../gate.mjs";

const s = (x) => BigInt(shortString.encodeShortString(x));
const USDC = 1_000_000n;
export const policy = {
  expiresAt: 1_800_003_600,
  chains: [{ id: 11155111, native: 0 }, { id: 84532, native: 0 }],
  maxValue: 0,
  maxGasCost: 10_000_000_000_000_000n,
  allowedTargets: [],
  erc20Limits: [{ token: "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238", maxAmount: 10n * USDC, countsInBudget: true, decimals: 6 }],
  erc20Recipients: ["0x2222222222222222222222222222222222222222"],
  budget: { period: 86400, limit: 15n * USDC },
  prices: [{ pair: "ETH/USD", reference: 3000n * 10n ** 18n }, { pair: null, reference: 385n * 10n ** 10n }],
  conditions: [
    {
      chainId: 1,
      account: "0x4444444444444444444444444444444444444444",
      slot: 0x1234,
      minValue: 50_000n * USDC,
      maxValue: (1n << 256n) - 1n,
      maxAge: 3600,
    },
  ],
  salt: s("secret-salt-123"),
};
export const tx = {
  chainId: 11155111,
  nonce: 7,
  maxPriorityFeePerGas: 1_500_000_000n,
  maxFeePerGas: 30_000_000_000n,
  gas: 60000n,
  to: "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238",
  value: 0n,
  data: "0xa9059cbb" + "00".repeat(12) + "22".repeat(20) + (5_000_000).toString(16).padStart(64, "0"),
};
const hex = (v) => `0x${BigInt(v).toString(16)}`;
const gate = 0x1234n;
const agentId = s("agent-treasury-1");
const note = { windowStart: 1_800_000_000n, spent: 6n * USDC, salt: s("s1") };

if (import.meta.url === `file://${process.argv[1]}`) {
  console.log("policy_commitment", hex(g.policyCommitment(policy)));
  console.log("tx_serialized_hash", hex(hash.computePoseidonHashOnElements(g.encodeTx(tx))), "len", g.encodeTx(tx).length);
  console.log("payload_hash", hex(g.ethSigningHash(tx)));
  console.log("request_hash", hex(g.agentRequestHash({ chainId: s("TEST"), gate, agentId, payloadHash: g.ethSigningHash(tx) })));
  console.log("budget_note", hex(g.budgetNoteCommitment({ gate, agentId, epoch: 0n, note })));
  console.log("budget_nullifier", hex(g.budgetNullifier({ gate, agentId, salt: s("s1") })));
}
