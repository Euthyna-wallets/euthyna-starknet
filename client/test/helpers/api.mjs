// The API over HTTP with mocked chains, for the tests: Starknet, the prover, NEAR, Base Sepolia and
// Noah answer as they would. `setup()` starts one on its own port.
import assert from "node:assert/strict";
import http from "node:http";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { hexToBytes, keccak256, toHex } from "viem";
import { base58Encode } from "../../protocols/solana.mjs";
import { ec as starkEc } from "starknet";
import * as g from "../../gate.mjs";
import * as sh from "../../shielded.mjs";
import { precheck } from "../../relayer/bundler.mjs";
import { ShieldedService } from "../../relayer/shielded_service.mjs";
import { randomBoxKey } from "../../state_box.mjs";
import { createApp } from "../../api/app.mjs";
import { Auth, verifyStark } from "../../api/auth.mjs";
import { chainsFrom } from "../../api/chains.mjs";
import { Events } from "../../api/events.mjs";
import { Intents } from "../../api/intents.mjs";
import { Store } from "../../api/store.mjs";
import { VaultApi } from "../../api/vault_api.mjs";
import { Noah, VaultBank } from "../../api/bank.mjs";
import { EmailGuardians } from "../../api/email_guardians.mjs";
import { modulus as testModulus } from "../../scripts/email_vector.mjs";
import { starknetApprovalHash } from "../../wallet_owners.mjs";

export const STARK_ACCOUNTS = new Map();
export const USDC = "0x036CbD53842c5426634e7929541eC2318f3dCF7e"; // Base Sepolia
export const NOW = 1_800_000_000;
export const wait = async (fn, ms = 3000) => {
  const end = Date.now() + ms;
  for (;;) {
    const v = await fn();
    if (v) return v;
    if (Date.now() > end) throw new Error("timeout");
    await new Promise((r) => setTimeout(r, 10));
  }
};

export async function setup({ evm = {}, solanaApi = null } = {}) {
  const store = Store.memory();
  const published = Object.assign([], { states: new Set() });
  const created = [];
  const starknet = {
    chainId: async () => 0x534e5f5345504f4c4941n,
    provingBlock: async () => 100,
    blockTimestamp: async () => BigInt(NOW),
    async publish(calldata) {
      published.push(calldata);
      published.states.add(BigInt(calldata[2]));
      if (starknet.loseAnswer) throw new Error("fetch failed"); // it went through, the answer is lost
      return { transactionHash: `0xabc${published.length}`, blockNumber: 101 };
    },
    async create(commitment, blob) {
      created.push({ commitment, blob });
      return { transactionHash: "0xc0ffee", blockNumber: 99 };
    },
    /** States on chain: those published here. */
    isState: async (c) => published.states.has(BigInt(c)),
  };
  let current;
  const prover = {
    async prove() {
      const next = sh.nextState(current.state, current.action, { now: BigInt(NOW) });
      return { proof: "p", proofFacts: [], messages: [{ payload: [1n, sh.BATCH_TAG, 1n, 7n, sh.stateCommitment(next), 0n, 0n, 0n, 0n, 0n, 0n, 0n, 0n] }] };
    },
  };
  const relayer = { done: new Map(), expected: [], expect(x) { this.expected.push(x); return { key: `k${this.expected.length}` }; }, expectSignature(x) { this.expected.push({ ...x, kind: "signature" }); return { key: `k${this.expected.length}` }; } };
  const shielded = new ShieldedService({ starknet, prover, relayer, contract: 0x5e1e1dn, store: store.kv("shielded"), background: true });
  const exec = shielded.execute.bind(shielded);
  shielded.execute = (id) => {
    current = shielded.proposals.get(String(id));
    return exec(id);
  };
  // The gate: leaves as the vault's proposals insert them; requests checked as the bundler would.
  const tree = new g.RoleTree();
  let nextIndex = 0;
  const submitted = [];
  const gate = {
    address: 0x9a7en,
    chainId: async () => 0x534e5f5345504f4c4941n,
    async leafIndex(_tx, leaf) {
      tree.set(nextIndex, leaf);
      return BigInt(nextIndex++);
    },
    roleTree: async () => tree,
    async submit(q) {
      const refused = precheck(q, true, NOW);
      if (refused) throw new Error(`refused: ${refused}`);
      const ok = verifyStark(q.opening.publicKey, g.roleRequestHash({ chainId: 0x534e5f5345504f4c4941n, gate: 0x9a7en, leaf: q.leaf, payloadHash: q.digest }), { r: q.r, s: q.s });
      if (!ok) throw new Error("bad member signature");
      submitted.push(q);
      return { provedAt: BigInt(NOW), transactionHash: `0xgate${submitted.length}` };
    },
    /** One proof: every request passes, each on the note the one before leaves, or none does. */
    async submitMany(build) {
      await build({ now: BigInt(NOW) - 30n });
      const list = await build({ now: BigInt(NOW), block: 100 });
      gate.proofs.push(list.length);
      if (list.length > gate.fits) throw Object.assign(new Error("prover: the small prover panicked"), { fromProver: true });
      for (const [k, q] of list.entries()) if (k) assert.ok(BigInt(q.note.spent) >= BigInt(list[k - 1].note.spent) && q.note.salt === list[k - 1].newSalt);
      let last;
      for (const q of list) last = await gate.submit(q);
      return last;
    },
    proofs: [],
    fits: 20,
    /** What the gate says prices count for (none live here, unless a test sets one). */
    live: {},
    prices: async (rules) => rules.map((r) => gate.live[r.pair] ?? BigInt(r.reference)),
    isBudgetNote: async () => false,
  };
  const chains = chainsFrom({ EVM_RPC_84532: "http://base-sepolia" });
  const chainNonce = { value: 3 };
  const client = () => ({
    getTransactionCount: async () => chainNonce.value,
    getBlock: async () => ({ baseFeePerGas: 1_000_000n }),
    request: async () => "0x10",
    estimateGas: async () => 50_000n,
    getBalance: async () => 10n ** 17n,
    readContract: async () => 5_000_000n,
    ...evm,
  });
  const events = new Events({ store, now: () => NOW * 1000, allowLocal: true });
  // Starknet wallets, mocked: an account answers for its one stark key (as an OpenZeppelin account does).
  const starknetWallets = { chainId: "SN_SEPOLIA", verify: async (account, digest, sig) => { const pub = STARK_ACCOUNTS.get(BigInt(account)); try { return Boolean(pub) && starkEc.starkCurve.verify(new starkEc.starkCurve.Signature(BigInt(sig[0]), BigInt(sig[1])), starknetApprovalHash(account, digest, "SN_SEPOLIA"), pub); } catch { return false; } } };
  const auth = new Auth({ store, secret: "s", starknet: starknetWallets, now: () => NOW * 1000 });
  let api;
  const intents = new Intents({ chains, client, payees: (vaultId, id) => api.usablePayee(vaultId, id), payeeAt: (vaultId, a) => api.payeeAt(vaultId, a) });
  // Noah's sandbox, mocked: the holder is approved at once, the IBAN settles where asked.
  const noahCalls = [];
  const noahFetch = async (url, init) => {
    const path = new URL(url).pathname.replace(/^\/v1/, "");
    const body = init.body ? JSON.parse(init.body) : null;
    noahCalls.push({ method: init.method, path, body });
    const json = (x) => new Response(JSON.stringify(x), { status: 200 });
    if (path.startsWith("/customers/") && init.method === "GET") return json({ Verifications: { Status: "Approved" } });
    if (path.startsWith("/customers/")) return json({});
    if (path === "/workflows/bank-deposit-to-onchain-address") return json({ AccountNumber: "MT30CFTE19870000000090010389733", BankCode: "CFTEMTM1", BankName: "Noah test bank", AccountHolderName: "Sandbox Test Company", PaymentMethodID: "pm_1", VirtualAccountID: "va_1", CryptoCurrency: "EURC_TEST", Network: "BaseTestSepolia", DestinationAddress: { Address: body.DestinationAddress.Address } });
    if (path.startsWith("/channels/sell")) return json({ Items: [{ ID: "ch_sepa", PaymentMethodType: "BankSepa", Limits: { MinLimit: "1" }, ProcessingSeconds: 3600, Rate: "0.95", Calculated: { TotalFee: "0.1" } }] });
    if (path === "/transactions/sell/prepare") return json({ FormSessionID: "fs_1", FiatAmount: "4.72" });
    if (path === "/workflows/onchain-deposit-to-payment-method") return json({ RuleID: "rule_1", Conditions: [{ DestinationAddress: { Address: "0x610D2cf1f1112eD72eA522E68CF5E7d812cA6BAE" } }] });
    if (path.startsWith("/transactions")) return json({ Items: [] });
    return new Response("{}", { status: 404 });
  };
  const bank = new VaultBank({ noah: new Noah({ apiUrl: "https://api.sandbox.noah.com/v1", apiKey: "k", fetch: noahFetch }), store, events, verification: "reliance" });
  api = new VaultApi({
    store, events, intents, chains, shielded, relayer, gate, bank, starknet: starknetWallets, boxKey: await randomBoxKey(), now: () => NOW * 1000, solanaApi,
    // ETH is worth 3,000 USD, SOL 150; nobody knows what EURC is worth.
    prices: { of: async (asset) => (asset.feed === "ETH/USD" ? { usd: "3000", source: "oracle", at: "2027-01-15T08:00:00.000Z" } : asset.feed === "SOL/USD" ? { usd: "150", source: "oracle", at: "2027-01-15T08:00:00.000Z" } : null) },
    // MPC wallets, mocked: an EVM address or a Solana key (base58) per path.
    wallets: { address: async (path, domain) => (BigInt(domain ?? 0) === 1n ? { address: base58Encode(hexToBytes(keccak256(toHex(BigInt(path))))) } : { address: `0x${keccak256(toHex(BigInt(path))).slice(-40)}` }) },
  });
  const guardians = new EmailGuardians({ store, events, api, fetchModulus: async () => testModulus() });
  const server = http.createServer(createApp({ api, auth, events, guardians, inboundSecret: "inbound-secret" })).listen(0);
  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  return { store, api, server, baseUrl, relayer, submitted, published, created, shielded, noahCalls, chainNonce, gate, guardians, starknet };
}

export const owners = () => [privateKeyToAccount(generatePrivateKey()), privateKeyToAccount(generatePrivateKey())];
/** A charge in dollars, without the network fee it includes (under a cent here). */
export const about = (usd) => { const n = Math.floor(Number(usd) * 100) / 100; assert.ok(Number(usd) > n && Number(usd) < n + 0.01, `${usd}: a fee under a cent`); return String(n); };
export const idle = (api) => api.shielded.queue;

