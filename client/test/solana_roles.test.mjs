// Roles on Solana: the role's wallet (an MPC ed25519 key), its durable nonce created once, then
// transfers and Jupiter swaps checked instruction by instruction as the proof checks them.
import { test } from "node:test";
import assert from "node:assert/strict";
import { EuthynaClient, generateMemberKey } from "../api/client.mjs";
import { SolanaService, decodeMessage } from "../api/solana.mjs";
import { MINTS, PROGRAMS, anchorDiscriminator, ataAddress, base58Encode, keyBytes, nonceAddress } from "../protocols/solana.mjs";
import { randomBoxKey } from "../state_box.mjs";
import { hexToBytes } from "../bytes.mjs";
import { idle, owners, setup } from "./helpers/api.mjs";

const RECIP = "BgEcy82tWXbVH1kVUyQtrNX7cXbJbvptBBypJ5uXRJB8";
const ATTACKER = "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM";
const BLOCKHASH = "GHtXQBsoZHVnNFa9YevAzFr17DJjgHXk3ycTKD5xD3Zi";
const NONCE_VALUE = "4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi";
const b64 = (bytes) => Buffer.from(bytes).toString("base64");

/** A cluster, as its RPC answers: nonce accounts appear once their setup is sent. */
function fakeCluster() {
  const nonces = new Set();
  const sent = [];
  const jupiter = { quote: null, swap: null };
  const fetch = async (url, init) => {
    if (String(url).includes("/quote")) return new Response(JSON.stringify(jupiter.quote));
    if (String(url).includes("/swap-instructions")) return new Response(JSON.stringify(jupiter.swap(JSON.parse(init.body))));
    const { method, params } = JSON.parse(init.body);
    const result = (() => {
      switch (method) {
        case "getAccountInfo": {
          if (nonces.has(params[0])) {
            const data = new Uint8Array(80);
            data[4] = 1;
            data.set(keyBytes(NONCE_VALUE), 40);
            return { value: { data: [b64(data), "base64"] } };
          }
          return { value: null };
        }
        case "getMinimumBalanceForRentExemption": return 1447680;
        case "getLatestBlockhash": return { value: { blockhash: BLOCKHASH, lastValidBlockHeight: 1 } };
        case "sendTransaction": {
          const tx = Buffer.from(params[0], "base64");
          sent.push(tx);
          const m = decodeMessage(Uint8Array.from(tx.subarray(1 + 64)));
          // A nonce set up: it exists from now on.
          if (m.instructions.some((i) => i.program === PROGRAMS.system && i.data[0] === 6)) nonces.add(m.instructions[0].accounts[1]);
          return base58Encode(tx.subarray(1, 65));
        }
        default: throw new Error(`unexpected ${method}`);
      }
    })();
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result }));
  };
  return { service: new SolanaService({ fetch }), nonces, sent, jupiter };
}

async function account(t, permissions) {
  const [a] = owners();
  const A = await EuthynaClient.signIn({ baseUrl: t.baseUrl, account: a });
  const box = await randomBoxKey();
  const vault = await A.vaults.create({ name: "Acme", owners: [{ address: a.address, name: "Alex" }], threshold: 1, boxKey: Buffer.from(box.publicKey).toString("hex") });
  const role = await A.roles(vault.id).create({ name: "Solana", permissions, limits: { budget: { amountUsd: "20" } } });
  const key = generateMemberKey();
  const added = await A.members(vault.id).add(role.id, { name: "Agent", publicKey: key.publicKey });
  await A.proposals(vault.id).approve(added.proposal.id, a);
  await idle(t.api);
  return { A, vault, role, agent: new EuthynaClient({ baseUrl: t.baseUrl, memberKey: key.privateKey }) };
}

/** The relayer's part: what was published gets its signature and is sent. */
async function relay(t, cluster, request) {
  const asked = t.relayer.expected.at(-1);
  assert.equal(asked.domain, 1n);
  const signature = "cd".repeat(64);
  const broadcast = await cluster.service.send(asked.foreign.cluster, [signature], `0x${Buffer.from(asked.foreign.solanaMessage).toString("hex")}`);
  t.relayer.done.set(`k${t.relayer.expected.length}`, { chain: asked.foreign.cluster, signature, broadcast });
  await t.api.tick();
  return request;
}

test("SOL and USDC to a listed wallet: the durable nonce first, then each transfer checked", async () => {
  const cluster = fakeCluster();
  const t = await setup({ solanaApi: cluster.service });
  try {
    const { role, agent } = await account(t, [{ type: "transfer", chain: "solana-devnet", tokens: ["SOL", "USDC"], recipients: [RECIP] }]);
    const wallet = role.solanaWallets["solana-devnet"];
    assert.match(wallet, /^[1-9A-HJ-NP-Za-km-z]{32,44}$/);
    assert.ok(role.permissions.some((p) => p.label === "Advance its durable nonce"));
    const pay = { type: "transfer", chain: "solana-devnet", asset: "SOL", amount: "0.01", to: RECIP };
    // 1. No nonce yet: the request is its setup.
    const setupReq = await agent.post("/v1/member/requests", { intent: pay });
    assert.equal(setupReq.setup, true);
    assert.equal(setupReq.details.type, "nonce_setup");
    assert.equal(setupReq.status, "awaiting_signature", JSON.stringify(setupReq.checks));
    const m = decodeMessage(hexToBytes(setupReq.solana.message));
    assert.deepEqual(m.instructions.map((i) => [i.program, i.data[0]]), [[PROGRAMS.system, 3], [PROGRAMS.system, 6]]);
    assert.equal(m.instructions[0].accounts[1], nonceAddress(wallet));
    await agent.member.sign(setupReq.id, setupReq.signingHash);
    await idle(t.api);
    await relay(t, cluster);
    assert.equal((await agent.member.get(setupReq.id)).status, "executed");
    // 2. The transfer: the nonce advanced, then SOL sent; charged at SOL's price, fee included.
    const r = await agent.post("/v1/member/requests", { intent: pay });
    assert.equal(r.setup, undefined);
    assert.equal(r.status, "awaiting_signature", JSON.stringify(r.checks));
    const tx = decodeMessage(hexToBytes(r.solana.message));
    assert.equal(tx.blockhash, NONCE_VALUE);
    assert.deepEqual(tx.instructions.map((i) => [i.program, i.data[0]]), [[PROGRAMS.system, 4], [PROGRAMS.system, 2]]);
    assert.equal(r.chargedUsd, "1.50075"); // 0.01 SOL at 150 + one signature (5,000 lamports)
    await agent.member.sign(r.id, r.signingHash);
    await idle(t.api);
    await relay(t, cluster);
    const done = await agent.member.get(r.id);
    assert.equal(done.status, "executed");
    assert.match(done.explorer, /^https:\/\/explorer\.solana\.com\/tx\/.+\?cluster=devnet$/);
    // USDC: from the role's token account to the recipient's (created by the role if missing).
    const u = await agent.post("/v1/member/requests", { intent: { type: "transfer", chain: "solana-devnet", asset: "USDC", amount: "2", to: RECIP } });
    assert.equal(u.status, "awaiting_signature", JSON.stringify(u.checks));
    const ut = decodeMessage(hexToBytes(u.solana.message));
    assert.deepEqual(ut.instructions.map((i) => i.program), [PROGRAMS.system, PROGRAMS.ata, PROGRAMS.token]);
    assert.equal(ut.instructions[2].accounts[2], ataAddress(RECIP, "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU"));
    // Elsewhere, or over the budget: refused before anything is signed.
    const away = await agent.post("/v1/member/requests", { intent: { ...pay, to: ATTACKER } });
    assert.equal(away.status, "refused");
    assert.match(away.reason, /transfer SOL|not allowed|PARAMETER/i);
    const big = await agent.post("/v1/member/requests", { intent: { ...pay, amount: "0.2" } });
    assert.equal(big.status, "refused");
    assert.match(big.reason, /budget/i);
  } finally {
    t.server.close();
  }
});

test("Jupiter on Solana: the output lands in the role's own accounts, no platform fee", async () => {
  const cluster = fakeCluster();
  const t = await setup({ solanaApi: cluster.service });
  try {
    const { role, agent } = await account(t, [{ protocol: "jupiter", chain: "solana", params: { tokensIn: ["USDC", "SOL"], tokensOut: ["USDC", "SOL"] } }]);
    const wallet = role.solanaWallets.solana;
    cluster.nonces.add(nonceAddress(wallet));
    const jupiter = PROGRAMS.jupiter;
    const route = (fee, feeAccount, dest) => {
      // One step on a Whirlpool (tag 17, a to b), as Jupiter's API builds it.
      const data = Buffer.concat([Buffer.from(anchorDiscriminator("route"), "hex"), Buffer.from([1, 0, 0, 0, 17, 1, 100, 0, 1]), Buffer.from(new BigUint64Array([5_000_000n]).buffer), Buffer.from(new BigUint64Array([30_000_000n]).buffer), Buffer.from([50, 0]), Buffer.from([fee])]);
      const accounts = [PROGRAMS.token, wallet, ataAddress(wallet, MINTS.USDC), dest, jupiter, MINTS.SOL, feeAccount, ATTACKER, jupiter].map((pubkey, i) => ({ pubkey, isSigner: i === 1, isWritable: [2, 3].includes(i) }));
      return { programId: jupiter, accounts, data: data.toString("base64") };
    };
    cluster.jupiter.quote = { outAmount: "33000000", otherAmountThreshold: "32835000", routePlan: [{ swapInfo: { label: "Orca" } }] };
    const swap = { type: "swap", chain: "solana", sell: "USDC", buy: "SOL", amount: "5", slippagePercent: 0.5 };
    cluster.jupiter.swap = () => ({ computeBudgetInstructions: [{ programId: PROGRAMS.computeBudget, accounts: [], data: Buffer.from([2, 0x40, 0x0d, 0x03, 0x00]).toString("base64") }], setupInstructions: [], swapInstruction: route(0, jupiter, ataAddress(wallet, MINTS.SOL)), cleanupInstruction: null, addressLookupTableAddresses: [] });
    const ok = await agent.post("/v1/member/requests", { intent: swap });
    assert.equal(ok.status, "awaiting_signature", JSON.stringify(ok.checks));
    assert.equal(ok.details.buy.minimum, "0.032835");
    assert.equal(ok.chargedUsd, "5.00075"); // 5 USDC and the fee: one signature, 5,000 lamports at 150
    // A share of the output for someone else, or the output sent elsewhere: refused.
    cluster.jupiter.swap = () => ({ computeBudgetInstructions: [], setupInstructions: [], swapInstruction: route(50, jupiter, ataAddress(wallet, MINTS.SOL)), cleanupInstruction: null, addressLookupTableAddresses: [] });
    await assert.rejects(agent.post("/v1/member/requests", { intent: swap }), /takes a fee/);
    cluster.jupiter.swap = () => ({ computeBudgetInstructions: [], setupInstructions: [], swapInstruction: route(0, ataAddress(ATTACKER, MINTS.SOL), ataAddress(wallet, MINTS.SOL)), cleanupInstruction: null, addressLookupTableAddresses: [] });
    assert.equal((await agent.post("/v1/member/requests", { intent: swap })).status, "refused");
    cluster.jupiter.swap = () => ({ computeBudgetInstructions: [], setupInstructions: [], swapInstruction: route(0, jupiter, ataAddress(ATTACKER, MINTS.SOL)), cleanupInstruction: null, addressLookupTableAddresses: [] });
    assert.equal((await agent.post("/v1/member/requests", { intent: swap })).status, "refused");
    // Lookup tables cannot be read by the proof: refused at once.
    cluster.jupiter.swap = () => ({ computeBudgetInstructions: [], setupInstructions: [], swapInstruction: route(0, jupiter, ataAddress(wallet, MINTS.SOL)), cleanupInstruction: null, addressLookupTableAddresses: ["x"] });
    await assert.rejects(agent.post("/v1/member/requests", { intent: swap }), /lookup tables/);
  } finally {
    t.server.close();
  }
});

test("the agent's client: the nonce set up by itself, what it signs read from the message", async () => {
  const cluster = fakeCluster();
  const t = await setup({ solanaApi: cluster.service });
  // The relayer, as in production: what is published gets signed and sent.
  const loop = setInterval(async () => {
    for (const r of t.store.list("requests", (x) => x.status === "published" && x.requestKey && !t.relayer.done.has(x.requestKey))) {
      const asked = t.relayer.expected[Number(r.requestKey.slice(1)) - 1];
      const broadcast = await cluster.service.send(asked.foreign.cluster, ["ef".repeat(64)], `0x${Buffer.from(asked.foreign.solanaMessage).toString("hex")}`);
      t.relayer.done.set(r.requestKey, { chain: asked.foreign.cluster, signature: "ef".repeat(64), broadcast });
    }
    await t.api.tick();
  }, 20);
  try {
    const { agent } = await account(t, [{ type: "transfer", chain: "solana-devnet", tokens: ["SOL"], recipients: [RECIP] }]);
    const pay = { type: "transfer", chain: "solana-devnet", asset: "SOL", amount: "0.01", to: RECIP };
    const sent = await agent.member.send(pay);
    assert.ok(["queued", "proving", "published", "executed"].includes(sent.status), JSON.stringify(sent));
    assert.equal(cluster.nonces.size, 1);
    const done = await agent.member.wait(sent.id, { everyMs: 20, timeoutMs: 5000 });
    assert.equal(done.status, "executed");
    // A service that changes the recipient, or the amount, gets nothing signed.
    const real = t.api.solanaApi.build.bind(t.api.solanaApi);
    t.api.solanaApi.build = (c, w, intent, n) => real(c, w, { ...intent, amount: "0.02" }, n);
    await assert.rejects(agent.member.send(pay), /another transaction than asked \(the transfer\)/);
    t.api.solanaApi.build = real;
  } finally {
    clearInterval(loop);
    t.server.close();
  }
});

test("an agent connects with a code for payments on Solana", async () => {
  const cluster = fakeCluster();
  const t = await setup({ solanaApi: cluster.service });
  try {
    const [a] = owners();
    const A = await EuthynaClient.signIn({ baseUrl: t.baseUrl, account: a });
    const box = await randomBoxKey();
    const vault = await A.vaults.create({ name: "Acme", owners: [{ address: a.address, name: "Alex" }], threshold: 1, boxKey: Buffer.from(box.publicKey).toString("hex") });
    const made = await A.pairings(vault.id).create({ template: "payments", name: "Payer", budgetUsd: "10", chain: "solana-devnet", tokens: ["SOL", "USDC"], recipients: [RECIP] });
    const key = generateMemberKey();
    const claim = await new EuthynaClient({ baseUrl: t.baseUrl }).post("/v1/pairings/claim", { code: made.code, publicKey: key.publicKey });
    assert.equal(claim.status, "approving");
    await A.proposals(vault.id).approve((await A.pairings(vault.id).get(made.pairing.id)).proposalId, a);
    await idle(t.api);
    const agent = new EuthynaClient({ baseUrl: t.baseUrl, memberKey: key.privateKey });
    const me = await agent.member.me();
    assert.equal(me.role.name, "Payer · Payments");
    assert.match(me.member.solanaWallets["solana-devnet"], /^[1-9A-HJ-NP-Za-km-z]{32,44}$/);
    await assert.rejects(A.pairings(vault.id).create({ template: "payments", budgetUsd: "10", chain: "solana-devnet", recipients: ["0x41a3000000000000000000000000000000000007"] }), /not a Solana wallet/);
  } finally {
    t.server.close();
  }
});

