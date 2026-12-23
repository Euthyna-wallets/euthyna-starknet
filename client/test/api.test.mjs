// The Euthyna API end to end over HTTP, with mocked chains: owners sign in with their wallets,
// create a hidden vault, servers propose with API keys, owners approve, roles go on chain with
// their members, an agent asks with its API key and signs with its own key, webhooks are signed.
import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { keccak256, toHex } from "viem";
import * as g from "../gate.mjs";
import * as sh from "../shielded.mjs";
import { precheck } from "../relayer/bundler.mjs";
import { ShieldedService } from "../relayer/shielded_service.mjs";
import { randomBoxKey } from "../state_box.mjs";
import { createApp } from "../api/app.mjs";
import { Auth, verifyStark } from "../api/auth.mjs";
import { chainsFrom } from "../api/chains.mjs";
import { Events, verifyWebhook } from "../api/events.mjs";
import { Intents } from "../api/intents.mjs";
import { Store } from "../api/store.mjs";
import { VaultApi, diffSpecs } from "../api/vault_api.mjs";
import { EuthynaClient, generateMemberKey } from "../api/client.mjs";
import { signatureOf } from "../api/abi.mjs";
import { Noah, VaultBank } from "../api/bank.mjs";
import { EmailGuardians } from "../api/email_guardians.mjs";
import { signedEmail, modulus as testModulus } from "../scripts/email_vector.mjs";
import { bitcoinAddresses, signBitcoinMessage, bitcoinMessage } from "../bitcoin_owner.mjs";
import { signSolanaMessage, solanaAddress, solanaMessage, starknetApprovalHash, textDigest } from "../wallet_owners.mjs";
import { ec as starkEc } from "starknet";
const STARK_ACCOUNTS = new Map();
import { secp256k1 } from "@noble/curves/secp256k1.js";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Client as McpClient } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { UNISWAP } from "../protocols/evm.mjs";

const USDC = "0x036CbD53842c5426634e7929541eC2318f3dCF7e"; // Base Sepolia
const NOW = 1_800_000_000;
const wait = async (fn, ms = 3000) => {
  const end = Date.now() + ms;
  for (;;) {
    const v = await fn();
    if (v) return v;
    if (Date.now() > end) throw new Error("timeout");
    await new Promise((r) => setTimeout(r, 10));
  }
};

async function setup({ evm = {} } = {}) {
  const store = Store.memory();
  const published = [];
  const starknet = {
    chainId: async () => 0x534e5f5345504f4c4941n,
    provingBlock: async () => 100,
    blockTimestamp: async () => BigInt(NOW),
    async publish(calldata) {
      published.push(calldata);
      return { transactionHash: `0xabc${published.length}`, blockNumber: 101 };
    },
    create: async () => ({ transactionHash: "0xc0ffee", blockNumber: 99 }),
  };
  let current;
  const prover = {
    async prove() {
      const next = sh.nextState(current.state, current.action, { newSalt: current.newSalt ?? 7n, now: BigInt(NOW) });
      return { proof: "p", proofFacts: [], messages: [{ payload: [1n, sh.BATCH_TAG, 1n, 7n, sh.stateCommitment(next), 0n, 0n, 0n, 0n, 0n, 0n, 0n, 0n] }] };
    },
  };
  const relayer = { done: new Map(), expected: [], expect(x) { this.expected.push(x); return { key: `k${this.expected.length}` }; } };
  const shielded = new ShieldedService({ starknet, prover, relayer, contract: 0x5e1e1dn, store: store.kv("shielded"), background: true, salt: () => 7n });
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
      build(BigInt(NOW) - 30n);
      const list = build(BigInt(NOW));
      gate.proofs.push(list.length);
      if (list.length > gate.fits) throw Object.assign(new Error("prover: the small prover panicked"), { fromProver: true });
      for (const [k, q] of list.entries()) if (k) assert.ok(BigInt(q.note.spent) >= BigInt(list[k - 1].note.spent) && q.note.salt === list[k - 1].newSalt);
      let last;
      for (const q of list) last = await gate.submit(q);
      return last;
    },
    proofs: [],
    fits: 20,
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
  const events = new Events({ store, now: () => NOW * 1000 });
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
    store, events, intents, chains, shielded, relayer, gate, bank, starknet: starknetWallets, boxKey: await randomBoxKey(), now: () => NOW * 1000,
    wallets: { address: async (path) => ({ address: `0x${keccak256(toHex(BigInt(path))).slice(-40)}` }) },
  });
  const guardians = new EmailGuardians({ store, events, api, fetchModulus: async () => testModulus() });
  const server = http.createServer(createApp({ api, auth, events, guardians, inboundSecret: "inbound-secret" })).listen(0);
  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  return { store, api, server, baseUrl, relayer, submitted, published, shielded, noahCalls, chainNonce, gate };
}

const owners = () => [privateKeyToAccount(generatePrivateKey()), privateKeyToAccount(generatePrivateKey())];
const idle = (api) => api.shielded.queue;

test("owners, API keys, proposals, roles, members and an agent, over HTTP", async () => {
  const { baseUrl, server, api, relayer, submitted, store, chainNonce } = await setup();
  try {
    const [a, b] = owners();
    const A = await EuthynaClient.signIn({ baseUrl, account: a });
    const B = await EuthynaClient.signIn({ baseUrl, account: b });
    const box = await randomBoxKey();

    // A vault: two owners, two signatures; hidden (only a commitment on chain).
    const vault = await A.vaults.create({ name: "Treasury", owners: [{ address: a.address, name: "Alex" }, { address: b.address, name: "Maya" }], threshold: 2, boxKeys: [Buffer.from(box.publicKey).toString("hex")] });
    assert.equal(vault.threshold, 2);
    assert.equal(vault.owners[1].name, "Maya");
    assert.match(vault.wallets[0].address, /^0x[0-9a-f]{40}$/);
    assert.equal((await B.vaults.list()).data.length, 1);
    const stranger = await EuthynaClient.signIn({ baseUrl, account: privateKeyToAccount(generatePrivateKey()) });
    await assert.rejects(stranger.vaults.get(vault.id), (e) => e.status === 404);
    await assert.rejects(new EuthynaClient({ baseUrl }).vaults.list(), (e) => e.status === 401);

    // A server key: proposes, never approves; a read-only key cannot propose.
    const { secret } = await A.apiKeys(vault.id).create({ name: "Back office", scopes: ["read", "propose"] });
    const reader = (await A.apiKeys(vault.id).create({ name: "Export", scopes: ["read"] })).secret;
    await assert.rejects(B.apiKeys(vault.id).create({ name: "x", scopes: ["agent"] }), (e) => e.status === 400);
    const server_ = new EuthynaClient({ baseUrl, apiKey: secret });
    const payee = await A.payees(vault.id).create({ name: "Inkwell", address: "0x41a3000000000000000000000000000000000007" });
    const p = await server_.proposals(vault.id).create({ type: "transfer", chain: 84532, asset: "USDC", amount: "2000", to: payee.id, note: "INK-2041" });
    assert.equal(p.status, "pending");
    assert.equal(p.title, "Send 2000 USDC to Inkwell");
    assert.equal(p.details.amountRaw, "2000000000");
    assert.equal(p.transaction.to, USDC);
    assert.equal(p.transaction.nonce, 3);
    assert.equal(p.waitingFor.length, 2);
    await assert.rejects(new EuthynaClient({ baseUrl, apiKey: reader }).proposals(vault.id).create({ type: "transfer", chain: 84532, asset: "ETH", amount: "1", to: payee.address }), (e) => e.status === 403 && /propose/.test(e.message));
    await assert.rejects(server_.proposals(vault.id).create({ type: "transfer", chain: 1, asset: "ETH", amount: "1", to: payee.address }), (e) => e.status === 400 && /not served/.test(e.message));
    // A proposal waiting for the owners reserves no nonce (it would hold the wallet).
    const p2 = await server_.proposals(vault.id).create({ type: "transfer", chain: 84532, asset: "ETH", amount: "0.01", to: payee.address });
    assert.equal(p2.transaction.nonce, 3);
    assert.equal(p2.title, "Send 0.01 ETH to Inkwell"); // a payee's address is named

    // Owners approve with their wallets; the server key relays nothing it could forge.
    await assert.rejects(server_.proposals(vault.id).addApproval(p.id, a.address, "0x" + "11".repeat(65)), (e) => e.status === 422);
    await A.proposals(vault.id).approve(p.id, a);
    const done = await B.proposals(vault.id).approve(p.id, b);
    assert.ok(["queued", "proving", "published"].includes(done.status));
    await idle(api);
    assert.equal((await A.proposals(vault.id).get(p.id)).status, "published");
    assert.equal((await A.vaults.get(vault.id)).nonce, 1);
    // The other payment was on the old state: it comes back, to approve again.
    const old = await A.proposals(vault.id).get(p2.id);
    assert.equal(old.status, "stale");
    assert.ok(old.replacedBy);
    const again = await A.proposals(vault.id).get(old.replacedBy);
    assert.equal(again.transaction.nonce, 3);

    // A role from JSON (a transfer allowance and a custom call), simulated, given to an agent.
    const role = await A.roles(vault.id).create({
      name: "Payments agent",
      permissions: [
        { type: "transfer", chain: 84532, tokens: ["USDC"], recipients: [payee.id] },
        { type: "call", chain: 84532, to: "0x7a25000000000000000000000000000000003f01", label: "Vendor escrow", function: "deposit(address token,uint256 amount,bytes memo)", where: { memo: { maxLength: 64 } }, $spend: { token: "token", amount: "amount", tokens: ["USDC"] } },
      ],
      limits: { budget: { amountUsd: "100", periodDays: 1 }, maxNetworkFee: "0.01" },
    });
    assert.equal(role.status, "draft");
    assert.equal(role.permissions.length, 2);
    assert.equal(role.wallet, vault.wallets[0].address);
    const sim = await A.roles(vault.id).simulate(role.id, { intent: { type: "transfer", chain: 84532, asset: "USDC", amount: "50", to: payee.id } });
    assert.equal(sim.allowed, true);
    assert.equal(sim.chargedUsd, "50");
    const over = await A.roles(vault.id).simulate(role.id, { intent: { type: "transfer", chain: 84532, asset: "USDC", amount: "150", to: payee.id } });
    assert.equal(over.allowed, false);
    assert.equal(over.checks.find((c) => !c.ok).label, "Within the budget");
    const elsewhere = await A.roles(vault.id).simulate(role.id, { intent: { type: "transfer", chain: 84532, asset: "USDC", amount: "5", to: "0xdead000000000000000000000000000000000000" } });
    assert.equal(elsewhere.allowed, false);
    await assert.rejects(A.roles(vault.id).create({ name: "bad", permissions: [{ protocol: "uniswap", chain: 84532, params: { tokensIn: ["WETH"], tokensOut: ["USDC"] } }] }), (e) => e.status === 400 && /WETH/.test(e.message));

    const added = await A.members(vault.id).add(role.id, { name: "Treasury agent", apiKey: { expiresInDays: 30 } });
    assert.ok(added.privateKey && added.apiKeySecret);
    assert.equal(added.member.status, "pending");
    await A.proposals(vault.id).approve(added.proposal.id, a);
    await B.proposals(vault.id).approve(added.proposal.id, b);
    await idle(api);
    const member = await A.members(vault.id).get(added.member.id);
    assert.equal(member.status, "active");
    assert.equal(member.budget.limitUsd, "100");
    assert.equal((await A.roles(vault.id).get(role.id)).status, "active");

    // The agent: its API key authenticates, its own key signs; refused requests never reach a proof.
    const agent = new EuthynaClient({ baseUrl, apiKey: added.apiKeySecret, memberKey: added.privateKey });
    const me = await agent.member.me();
    assert.equal(me.role.name, "Payments agent");
    await assert.rejects(agent.vaults.get(vault.id), (e) => e.status === 404);
    // Outside its rules: the owners decide (the role's default), the request follows their proposal.
    const asked = await agent.member.send({ type: "transfer", chain: 84532, asset: "USDC", amount: "5", to: "0xdead000000000000000000000000000000000000" });
    assert.equal(asked.status, "awaiting_approval");
    const escalated = await A.proposals(vault.id).get(asked.proposalId);
    assert.equal(escalated.progress.step, "approvals");
    const proved_ = (await A.proposals(vault.id).get(added.proposal.id)).progress;
    assert.equal(proved_.step, "done");
    assert.ok(proved_.took.proof !== null && proved_.took.publish !== null && proved_.took.sign === null);
    const said = await A.proposals(vault.id).explain(asked.proposalId);
    assert.deepEqual([said.type, said.headline], ["token_transfer", "Sends 5 USDC to 0xdEad…0000"]);
    assert.equal(said.why.asker, "Treasury agent");
    assert.ok(said.why.reasons.length && said.why.allowed.some((x) => /^Send USDC to Inkwell/.test(x)));
    const giving = await A.proposals(vault.id).explain(added.proposal.id);
    assert.equal(giving.headline, "Lets Treasury agent act alone, as “Payments agent”");
    assert.ok(giving.rows.some((x) => x.label === "Up to" && x.value === "$100 a day"));
    assert.equal(escalated.kind, "member.request");
    assert.match(escalated.title, /^Treasury agent asks: send 5 USDC/);
    assert.ok(escalated.details.outsideRules.length);
    assert.equal(escalated.transaction.nonce, 4); // after the owners' payment still on its way (3)
    const refused = await agent.post("/v1/member/requests", { intent: { type: "transfer", chain: 84532, asset: "USDC", amount: "5", to: "0xdead000000000000000000000000000000000000" }, escalate: false });
    assert.equal(refused.status, "refused");
    await A.proposals(vault.id).cancel(asked.proposalId);
    await api.tick();
    assert.equal((await agent.member.get(asked.id)).status, "rejected");
    const sent = await agent.member.send({ type: "transfer", chain: 84532, asset: "USDC", amount: "40", to: payee.id }, { note: "weekly" });
    assert.ok(["queued", "proving", "published"].includes(sent.status));
    await wait(() => submitted.length === 1);
    const req = await wait(async () => {
      const r = await agent.member.get(sent.id);
      return r.status === "published" && r;
    });
    assert.equal(req.chargedUsd, "40");
    // The transaction takes the nonce after the open owner payment (same wallet).
    assert.equal(req.transaction.nonce, 4); // the escalated one, still waiting, reserves nothing
    relayer.done.set(`k${relayer.expected.length}`, { broadcast: "0xfeed" });
    await api.tick();
    const executed = await agent.member.get(sent.id);
    assert.equal(executed.status, "executed");
    assert.equal(executed.transactionHash, "0xfeed");
    assert.equal((await A.members(vault.id).get(added.member.id)).budget.spentUsd, "40");
    // A wrong signature is refused.
    const pendingReq = await agent.post("/v1/member/requests", { intent: { type: "transfer", chain: 84532, asset: "USDC", amount: "1", to: payee.id } });
    await assert.rejects(agent.post(`/v1/member/requests/${pendingReq.id}/signature`, { r: "0x1", s: "0x2" }), (e) => e.status === 422);
    // Paused: refused at once.
    await A.members(vault.id).pause(added.member.id);
    await assert.rejects(agent.member.send({ type: "transfer", chain: 84532, asset: "USDC", amount: "1", to: payee.id }), (e) => e.status === 422 && e.code === "member_inactive");
    await A.members(vault.id).resume(added.member.id);

    // Role update: the draft differs, published as a proposal per member, applied on approval.
    const edited = await A.roles(vault.id).update(role.id, { limits: { budget: { amountUsd: "500", periodDays: 1 }, maxNetworkFee: "0.01" } });
    assert.equal(edited.status, "changed");
    assert.equal(edited.changes[0].what, "limits");
    const pub = await A.roles(vault.id).publish(role.id);
    assert.equal(pub.proposals.length, 1);
    // The open payment proposal is stale once this runs; approve the role update.
    await A.proposals(vault.id).approve(pub.proposals[0].id, a);
    await B.proposals(vault.id).approve(pub.proposals[0].id, b);
    await idle(api);
    const updated = await A.roles(vault.id).get(role.id);
    assert.equal(updated.status, "active");
    assert.equal(updated.limits.budgetUsd, "500");
    assert.equal(store.get("members", added.member.id).leaf.epoch, 1n);

    // Its nonce was used meanwhile (the agent's transaction): at approval it is rebuilt, to approve again.
    chainNonce.value = 4;
    const reused = await agent.member.send({ type: "transfer", chain: 84532, asset: "USDC", amount: "7", to: "0xdead000000000000000000000000000000000000" });
    chainNonce.value = reused.transaction.nonce + 2;
    await A.proposals(vault.id).approve(reused.proposalId, a);
    await B.proposals(vault.id).approve(reused.proposalId, b);
    await idle(api);
    const outdated = await A.proposals(vault.id).get(reused.proposalId);
    assert.equal(outdated.status, "stale");
    const rebuilt = await A.proposals(vault.id).get(outdated.replacedBy);
    assert.ok(rebuilt.transaction.nonce >= reused.transaction.nonce + 2);
    assert.equal(rebuilt.kind, "member.request");
    await A.proposals(vault.id).cancel(rebuilt.id);

    // Approved by the owners: an escalated request executes through their proposal.
    const big = await agent.member.send({ type: "transfer", chain: 84532, asset: "USDC", amount: "600", to: payee.id });
    assert.equal(big.status, "awaiting_approval");
    await A.proposals(vault.id).approve(big.proposalId, a);
    await B.proposals(vault.id).approve(big.proposalId, b);
    await idle(api);
    const raw = api.shielded.proposals.get(big.proposalId);
    assert.equal(raw.status, "published");
    raw.result = { broadcast: "0xb16" };
    await api.tick();
    const through = await agent.member.get(big.id);
    assert.deepEqual([through.status, through.transactionHash, through.approvedByOwners], ["executed", "0xb16", true]);
    // A role can refuse instead.
    await A.roles(vault.id).update(role.id, { outsideRules: "refuse" });
    await A.roles(vault.id).publish(role.id).then((x) => Promise.all(x.proposals.map(async (q) => { await A.proposals(vault.id).approve(q.id, a); await B.proposals(vault.id).approve(q.id, b); })));
    await idle(api);
    assert.equal((await agent.member.send({ type: "transfer", chain: 84532, asset: "USDC", amount: "600", to: payee.id })).status, "refused");

    // Activity feed.
    const feed = await A.events(vault.id, { limit: 200 });
    for (const t of ["vault.created", "proposal.created", "proposal.executed", "member.added", "request.executed", "request.refused", "request.escalated", "request.rejected", "role.updated"]) assert.ok(feed.data.some((e) => e.type === t), t);
  } finally {
    server.close();
  }
});

test("webhooks are signed; idempotent POSTs; OpenAPI; encrypted store; role diffs", async () => {
  const { baseUrl, server } = await setup();
  const got = [];
  const sink = http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      got.push({ header: req.headers["euthyna-signature"], body });
      res.end("ok");
    });
  }).listen(0);
  try {
    const [a] = owners();
    const A = await EuthynaClient.signIn({ baseUrl, account: a });
    const box = await randomBoxKey();
    const vault = await A.vaults.create({ name: "Ops", owners: [{ address: a.address }], threshold: 1, boxKeys: [Buffer.from(box.publicKey).toString("hex")] });
    const { secret, webhook } = await A.webhooks(vault.id).create({ url: `http://127.0.0.1:${sink.address().port}/hook`, events: ["payee.created"] });
    assert.match(secret, /^whsec_/);
    assert.equal(webhook.secret, undefined);
    const body = { name: "Atlas", address: "0x7000000000000000000000000000000000000009" };
    const one = await A.request("POST", `/v1/vaults/${vault.id}/payees`, body, { idempotencyKey: "abc" });
    const two = await A.request("POST", `/v1/vaults/${vault.id}/payees`, body, { idempotencyKey: "abc" });
    assert.equal(one.id, two.id);
    assert.equal((await A.payees(vault.id).list()).data.length, 1);
    await wait(() => got.length === 1);
    assert.ok(verifyWebhook({ secret, header: got[0].header, body: got[0].body, now: NOW * 1000 }));
    assert.ok(!verifyWebhook({ secret: "whsec_other", header: got[0].header, body: got[0].body, now: NOW * 1000 }));
    assert.equal(JSON.parse(got[0].body).type, "payee.created");
    const doc = await (await fetch(`${baseUrl}/v1/openapi.json`)).json();
    assert.equal(doc.openapi, "3.1.0");
    assert.ok(doc.paths["/v1/member/requests"].post);
    assert.equal(doc.paths["/v1/vaults/{vault}/proposals"].post["x-scope"], "propose");
    const catalog = await A.protocols();
    assert.ok(catalog.tokens[8453].some((t) => t.symbol === "USDC" && t.stable));
    assert.equal(catalog.chainNames[42161], "Arbitrum");
  } finally {
    server.close();
    sink.close();
  }
  const fs = await import("node:fs");
  const os = await import("node:os");
  const file = `${os.tmpdir()}/euthyna-store-${process.pid}.json`;
  const key = "11".repeat(32);
  const s = Store.open({ file, key });
  s.put("vaults", { id: "0x1", state: { salt: 5n } });
  assert.ok(fs.readFileSync(file, "utf8").startsWith("EUTHYNA_STORE_V1:"));
  assert.equal(Store.open({ file, key }).get("vaults", "0x1").state.salt, 5n);
  assert.throws(() => Store.open({ file }), /encrypted/);
  fs.unlinkSync(file);
  const d = diffSpecs({ name: "r", permissions: [{ protocol: "uniswap", chain: 8453, params: { tokensOut: ["USDC"] } }, { type: "call", chain: 1, to: "0x1", function: "f()" }] }, { name: "r", permissions: [{ protocol: "uniswap", chain: 8453, params: { tokensOut: ["USDC", "cbBTC"] } }, { protocol: "aave", chain: 8453 }] });
  assert.deepEqual(d.map((x) => x.change).sort(), ["added", "modified", "removed"]);
  assert.ok(generateMemberKey().publicKey.startsWith("0x"));
  const fn = { name: "exactInputSingle", inputs: [{ name: "params", type: "tuple", components: [{ name: "tokenIn", type: "address" }, { name: "fee", type: "uint24" }] }, { name: "path", type: "bytes[]" }] };
  assert.equal(signatureOf(fn), "exactInputSingle((address tokenIn,uint24 fee) params,bytes[] path)");
});

test("a bank account at Noah: IBAN into the vault's wallet, payouts approved by the owners, agents ask", async () => {
  const { baseUrl, server, api, noahCalls } = await setup();
  try {
    const [a] = owners();
    const A = await EuthynaClient.signIn({ baseUrl, account: a });
    const box = await randomBoxKey();
    const vault = await A.vaults.create({ name: "Ops", owners: [{ address: a.address }], threshold: 1, boxKeys: [Buffer.from(box.publicKey).toString("hex")] });
    assert.equal((await A.get(`/v1/vaults/${vault.id}/bank`)).verification, "approved"); // mocked partner answers approved
    await A.post(`/v1/vaults/${vault.id}/bank/onboarding`, { holder: "business" });
    const opened = await A.post(`/v1/vaults/${vault.id}/bank/iban`);
    assert.equal(opened.account.iban, "MT30CFTE19870000000090010389733");
    assert.equal(opened.account.destination, vault.wallets[0].address);
    assert.equal(noahCalls.find((c) => c.path === "/workflows/bank-deposit-to-onchain-address").body.DestinationAddress.Address, vault.wallets[0].address);
    const supplier = await A.payees(vault.id).create({ name: "Atelier Dupont SAS", iban: "FR76 3000 6000 0112 3456 7890 189" });
    assert.equal(supplier.rail, "sepa");
    await assert.rejects(A.proposals(vault.id).create({ type: "transfer", chain: 84532, asset: "EURC", amount: "5", to: supplier.id }), /bank account/);
    const p = await A.proposals(vault.id).create({ type: "bank_payout", payee: supplier.id, amount: "5", note: "invoice 12" });
    assert.equal(p.kind, "bank.payout");
    assert.equal(p.title, "Pay 4.72 EUR to Atelier Dupont SAS (FR76…0189)");
    assert.equal(p.details.to, "0x610D2cf1f1112eD72eA522E68CF5E7d812cA6BAE");
    assert.equal(p.transaction.to, "0x623ef90571256F905B2Fde947dC33098BdD8F4d8"); // EURC (sandbox)
    const rule = noahCalls.find((c) => c.path === "/workflows/onchain-deposit-to-payment-method").body;
    assert.equal(rule.Trigger.SourceAddress, vault.wallets[0].address);
    assert.equal(rule.Trigger.Conditions[0].AmountConditions[0].Value, "5");
    // An agent asks for a bank payout: it goes to the owners.
    const role = await A.roles(vault.id).create({ name: "Ops agent", permissions: [{ type: "transfer", chain: 84532, tokens: ["USDC"], recipients: ["0x41a3000000000000000000000000000000000007"] }], limits: { budget: { amountUsd: "100" } } });
    const added = await A.members(vault.id).add(role.id, { name: "Ops agent", apiKey: { expiresInDays: 7 } });
    await A.proposals(vault.id).approve(added.proposal.id, a);
    await idle(api);
    const agent = new EuthynaClient({ baseUrl, apiKey: added.apiKeySecret, memberKey: added.privateKey });
    const asked = await agent.member.send({ type: "bank_payout", payee: supplier.id, amount: "20" });
    assert.equal(asked.status, "awaiting_approval");
    const q = await A.proposals(vault.id).get(asked.proposalId);
    assert.equal(q.kind, "bank.payout");
    assert.match(q.title, /^Ops agent asks: pay 4.72 EUR to Atelier Dupont SAS/);
  } finally {
    server.close();
  }
});

test("Bitcoin owners sign in and approve; mailbox guardians enroll and recover the vault by email", async () => {
  const { baseUrl, server, api } = await setup();
  try {
    // A Bitcoin owner: its address, and a signature proving the key behind it.
    const sk = "22".repeat(32);
    const pub = Buffer.from(secp256k1.getPublicKey(Buffer.from(sk, "hex"), true)).toString("hex");
    const btcAddress = bitcoinAddresses(pub).segwit;
    const [a] = owners();
    const A = await EuthynaClient.signIn({ baseUrl, account: a });
    const box = await randomBoxKey();
    const vault = await A.vaults.create({ name: "Mixed", owners: [{ address: a.address, name: "Alex" }, { name: "Satoshi", bitcoin: { address: btcAddress, signature: signBitcoinMessage(sk, `Euthyna owner: ${btcAddress}`) } }], threshold: 2, boxKeys: [Buffer.from(box.publicKey).toString("hex")] });
    assert.deepEqual(vault.owners.map((o) => o.kind), ["ethereum", "bitcoin"]);
    assert.equal(vault.owners[1].address, btcAddress);
    // It signs in with its wallet (BIP-137) and sees the vault.
    const anon = new EuthynaClient({ baseUrl });
    const { message } = await anon.post("/v1/auth/challenge", { bitcoinAddress: btcAddress });
    const { token } = await anon.post("/v1/auth/token", { message, signature: signBitcoinMessage(sk, message) });
    const S = new EuthynaClient({ baseUrl, token });
    assert.equal((await S.vaults.list()).data[0].id, vault.id);
    await assert.rejects(anon.post("/v1/auth/token", { message, signature: signBitcoinMessage("33".repeat(32), message) }), (e) => e.status === 401);

    // A mailbox guardian: one email to enroll.
    const enroll = await A.post(`/v1/vaults/${vault.id}/guardians/email`);
    assert.equal(enroll.to, "proof@recover.euthyna.io");
    const inbound = (raw) => fetch(`${baseUrl}/v1/inbound/email`, { method: "POST", headers: { "content-type": "message/rfc822", "x-euthyna-inbound": "inbound-secret" }, body: raw }).then((r) => r.json());
    assert.equal((await fetch(`${baseUrl}/v1/inbound/email`, { method: "POST", body: "x" })).status, 401);
    assert.equal((await inbound(await signedEmail(0n, "Alice <alice@example.com>", enroll.subject))).status, "verified");
    const g = await A.get(`/v1/vaults/${vault.id}/guardians/email/${enroll.id}`);
    assert.deepEqual([g.status, g.mailbox, g.provider], ["verified", "a•••@example.com", "example.com"]);

    // The owners make it the guardian (Ethereum + Bitcoin approvals).
    const change = await A.owners(vault.id).change({ guardians: [{ guardian: enroll.id, name: "Lawyer" }], guardianThreshold: 1, recoveryDelayDays: 0 });
    await A.proposals(vault.id).approve(change.id, a);
    const sig = signBitcoinMessage(sk, bitcoinMessage(change.digest));
    const done = await S.post(`/v1/vaults/${vault.id}/proposals/${change.id}/approvals`, { bitcoin: { signature: sig } });
    assert.equal(done.approvals.length, 2);
    await assert.rejects(S.post(`/v1/vaults/${vault.id}/proposals/${change.id}/approvals`, { bitcoin: { signature: signBitcoinMessage("44".repeat(32), bitcoinMessage(change.digest)) } }), (e) => e.status === 422);
    await idle(api);
    await api.tick(); // applies the change (no delay)
    await idle(api);
    assert.equal((await A.vaults.get(vault.id)).guardians[0].kind, "email");

    // Keys lost: whoever recovers asks; the guardian approves by email.
    const fresh = privateKeyToAccount(generatePrivateKey());
    const rec = await anon.post("/v1/recoveries", { vault: vault.id, owners: [{ address: fresh.address }], threshold: 1 });
    assert.equal(rec.emailGuardians.subject, `euthyna approve ${rec.digest}`);
    await assert.rejects(anon.post("/v1/recoveries", { vault: vault.id, owners: [{ address: fresh.address }], threshold: 1 }), (e) => e.status === 409);
    const mallory = await inbound(await signedEmail(BigInt(rec.digest), "Mallory <mallory@example.com>", rec.emailGuardians.subject));
    assert.match(mallory.error.message, /not a guardian/);
    const approved = await inbound(await signedEmail(BigInt(rec.digest), "Alice <alice@example.com>", rec.emailGuardians.subject));
    assert.equal(approved.status, "approved");
    await idle(api);
    await api.tick();
    await idle(api);
    const after = await A.vaults.get(vault.id).catch(() => null);
    const N = await EuthynaClient.signIn({ baseUrl, account: fresh });
    assert.equal((await N.vaults.get(vault.id)).owners[0].address.toLowerCase(), fresh.address.toLowerCase());
    assert.equal(after, null); // the previous owner lost access
  } finally {
    server.close();
  }
});

test("Starknet and Solana wallets own a vault: they sign in, are added with a signed message, and approve", async () => {
  const { baseUrl, server } = await setup();
  try {
    const stark = "0x" + "5a".repeat(31);
    const account = "0x0123abc";
    STARK_ACCOUNTS.set(BigInt(account), starkEc.starkCurve.getPublicKey(stark));
    const snSign = (digest) => { const s = starkEc.starkCurve.sign(starknetApprovalHash(account, digest, "SN_SEPOLIA"), stark); return ["0x" + s.r.toString(16), "0x" + s.s.toString(16)]; };
        const solSk = "66".repeat(32);
    const sol = solanaAddress(solSk);
    const [a] = owners();
    const A = await EuthynaClient.signIn({ baseUrl, account: a });
    await assert.rejects(A.vaults.create({ owners: [{ address: a.address }, { starknet: { address: account, signature: snSign(textDigest("Euthyna owner: 0x999")) } }], threshold: 1 }), (e) => e.status === 400);
    await assert.rejects(A.vaults.create({ owners: [{ address: a.address }, { solana: { address: sol, signature: signSolanaMessage("77".repeat(32), `Euthyna owner: ${sol}`) } }], threshold: 1 }), (e) => e.status === 400);
    const vault = await A.vaults.create({ name: "Wallets", owners: [{ address: a.address }, { name: "Argent", starknet: { address: account, signature: snSign(textDigest(`Euthyna owner: ${account}`)) } }, { name: "Phantom", solana: { address: sol, signature: signSolanaMessage(solSk, `Euthyna owner: ${sol}`) } }], threshold: 3 });
    assert.deepEqual(vault.owners.map((o) => o.kind), ["ethereum", "starknet", "solana"]);
    assert.equal(vault.owners[2].address, sol);
    const anon = new EuthynaClient({ baseUrl });
    const c1 = await anon.post("/v1/auth/challenge", { starknetAddress: account });
    assert.equal(c1.typedData.primaryType, "Approval");
    const N = new EuthynaClient({ baseUrl, token: (await anon.post("/v1/auth/token", { message: c1.message, signature: snSign(textDigest(c1.message)) })).token });
    const c2 = await anon.post("/v1/auth/challenge", { solanaAddress: sol });
    const P = new EuthynaClient({ baseUrl, token: (await anon.post("/v1/auth/token", { message: c2.message, signature: signSolanaMessage(solSk, c2.message) })).token });
    assert.equal((await N.vaults.list()).data[0].id, vault.id);
    assert.equal((await P.vaults.list()).data[0].id, vault.id);
    const p = await A.owners(vault.id).change({ adminDelayHours: 1 });
    assert.deepEqual((await A.proposals(vault.id).explain(p.id)).rows, [{ label: "Delay before a change of owners", value: `${vault.adminDelayHours} h → 1 h` }]);
    await A.proposals(vault.id).approve(p.id, a);
    await assert.rejects(N.post(`/v1/vaults/${vault.id}/proposals/${p.id}/approvals`, { starknet: { address: account, signature: snSign("0x1") } }), (e) => e.status === 422);
    await N.post(`/v1/vaults/${vault.id}/proposals/${p.id}/approvals`, { starknet: { address: account, signature: snSign(p.digest) } });
    const done = await P.post(`/v1/vaults/${vault.id}/proposals/${p.id}/approvals`, { solana: { address: sol, signature: signSolanaMessage(solSk, solanaMessage(p.digest)) } });
    assert.equal(done.approvals.length, 3);
  } finally {
    server.close();
  }
});

/** A small Base Sepolia: balances, one allowance, Uniswap at 2000 USDC per ETH in the 0.05% pool. */
function fakeChain(state) {
  const pad = (a) => `0x${a.slice(2).toLowerCase().padStart(64, "0")}`;
  const word = (x) => `0x${BigInt(x).toString(16).padStart(64, "0")}`;
  const TRANSFER = keccak256(toHex("Transfer(address,address,uint256)"));
  const uni = UNISWAP[84532];
  const price = (tokenIn, amount) => (tokenIn.toLowerCase() === USDC.toLowerCase() ? (amount * 10n ** 18n) / 2_000_000_000n : (amount * 2_000_000_000n) / 10n ** 18n);
  const receipts = new Map();
  const evm = {
    getTransactionCount: async () => state.nonce,
    getBalance: async () => state.ETH,
    getTransactionReceipt: async ({ hash }) => { if (!receipts.has(hash)) throw new Error("not found"); return receipts.get(hash); },
    readContract: async ({ address, functionName, args }) => {
      if (functionName === "balanceOf") return address.toLowerCase() === USDC.toLowerCase() ? state.USDC : state.WETH;
      if (functionName === "allowance") return state.allowance[address.toLowerCase()] ?? 0n;
      if (functionName === "quoteExactInputSingle") {
        if (args[0].fee === 100) throw new Error("no pool");
        const out = price(args[0].tokenIn, args[0].amountIn);
        return [args[0].fee === 500 ? out : (out * 9n) / 10n, 0n, 0, 0n];
      }
      throw new Error(functionName);
    },
  };
  /** Mines a transaction of the wallet, as the chain would. */
  const mine = (tx, wallet) => {
    const hash = keccak256(toHex(JSON.stringify([tx, receipts.size])));
    const logs = [];
    const args = (i) => BigInt(`0x${tx.data.slice(10 + 64 * i, 74 + 64 * i)}`);
    const sel = tx.data.slice(0, 10);
    if (sel === "0xd0e30db0") { state.ETH -= BigInt(tx.value); state.WETH += BigInt(tx.value); }
    else if (sel === "0x2e1a7d4d") { state.WETH -= args(0); state.ETH += args(0); }
    else if (sel === "0x095ea7b3") state.allowance[tx.to.toLowerCase()] = args(1);
    else {
      const [tokenIn, tokenOut, , , amountIn, min] = [0, 1, 2, 3, 4, 5].map(args);
      const inn = `0x${tokenIn.toString(16).padStart(40, "0")}`;
      const got = price(inn, amountIn) - 1n; // a little less than quoted
      assert.ok(got >= min && state.allowance[inn] >= amountIn);
      const usdcIn = inn === USDC.toLowerCase();
      if (usdcIn) { state.USDC -= amountIn; state.WETH += got; } else { state.WETH -= amountIn; state.USDC += got; }
      const outAddr = `0x${tokenOut.toString(16).padStart(40, "0")}`;
      logs.push({ address: outAddr, topics: [TRANSFER, pad(uni.router), pad(wallet)], data: word(got) }, { address: inn, topics: [TRANSFER, pad(wallet), pad(uni.router)], data: word(amountIn) });
    }
    state.nonce = tx.nonce + 1;
    receipts.set(hash, { status: "success", blockNumber: 1n, logs });
    return hash;
  };
  return { evm, mine };
}

test("an agent swaps in one call; an admin agent runs the account through MCP and never past the owners", async () => {
  const state = { ETH: 10n ** 18n, WETH: 0n, USDC: 500_000_000n, allowance: {}, nonce: 0 };
  const chain = fakeChain(state);
  const { baseUrl, server, api, relayer, store, gate } = await setup({ evm: chain.evm });
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "euthyna-agents-"));
  // The relayer's part: what is published gets signed, broadcast and mined.
  const loop = setInterval(async () => {
    for (const r of store.list("requests", (x) => x.status === "published" && !relayer.done.has(x.requestKey))) relayer.done.set(r.requestKey, { broadcast: chain.mine(r.transaction, r.from) });
    await api.tick();
  }, 10);
  const opened = [];
  const mcp = async (env) => {
    const c = new McpClient({ name: "t", version: "1" });
    opened.push(c);
    await c.connect(new StdioClientTransport({ command: "node", args: [new URL("../mcp/server.mjs", import.meta.url).pathname], env: { PATH: process.env.PATH, EUTHYNA_API_URL: baseUrl, EUTHYNA_AGENTS_DIR: dir, ...env } }));
    const call = async (name, args = {}) => { const o = await c.callTool({ name, arguments: args }); if (o.isError) throw new Error(o.content[0].text); return JSON.parse(o.content[0].text); };
    return { call, tools: async () => (await c.listTools()).tools.map((t) => t.name), close: () => c.close() };
  };
  try {
    const [a] = owners();
    const A = await EuthynaClient.signIn({ baseUrl, account: a });
    const vault = await A.vaults.create({ name: "Agency", owners: [{ address: a.address }], threshold: 1 });
    const { secret } = await A.apiKeys(vault.id).create({ name: "Admin agent", scopes: ["read", "propose", "manage"] });

    // ---- the admin agent: finds the account by itself, writes the rules, asks for the member
    const admin = await mcp({ EUTHYNA_ADMIN_KEY: secret });
    assert.ok(!(await admin.tools()).includes("euthyna_swap"));
    assert.equal((await admin.call("euthyna_vault")).id, vault.id);
    assert.ok((await admin.call("euthyna_protocols", { chain: 84532 })).protocols.some((p) => p.id === "uniswap"));
    const limits = { budget: { amountUsd: "250", periodDays: 1 }, prices: { WETH: "2500" }, maxValuePerTx: "0.1", maxNetworkFee: "0.01" };
    const permissions = [{ protocol: "uniswap", chain: 84532, params: { tokensIn: ["USDC", "ETH"], tokensOut: ["USDC", "ETH"] } }];
    await assert.rejects(admin.call("euthyna_role_create", { name: "Trader", permissions, limits: { ...limits, maxValuePerTx: "0" } }), /maxValuePerTx/);
    const role = await admin.call("euthyna_role_create", { name: "Trader", permissions, limits });
    assert.ok(role.permissions.some((p) => p.label === "Wrap ETH") && role.permissions.some((p) => p.label === "Unwrap ETH"));
    const added = await admin.call("euthyna_member_add", { role: role.id, name: "Trading agent" });
    assert.equal(added.member.status, "pending"); // nothing without the owners
    const config = JSON.parse(fs.readFileSync(added.configFile, "utf8")).mcpServers.euthyna.env;
    assert.equal(fs.statSync(added.configFile).mode & 0o777, 0o600);
    assert.ok(!JSON.stringify(added).includes(config.EUTHYNA_MEMBER_KEY)); // the key stays out of the conversation
    await A.proposals(vault.id).approve(added.proposal.id, a);
    await wait(async () => (await A.members(vault.id).get(added.member.id)).status === "active");

    // A payee from the admin agent waits for an owner; a changed address too.
    const shop = await admin.call("euthyna_payee_save", { name: "Shop", address: "0x41a3000000000000000000000000000000000007" });
    assert.equal(shop.unconfirmed, true);
    const pay = { type: "transfer", chain: 84532, asset: "USDC", amount: "1", to: shop.id };
    await assert.rejects(admin.call("euthyna_propose", pay), /payee_unconfirmed/);
    const K = new EuthynaClient({ baseUrl, apiKey: secret });
    await assert.rejects(K.payees(vault.id).confirm(shop.id), (e) => e.status === 403);
    await A.payees(vault.id).confirm(shop.id);
    const p1 = await admin.call("euthyna_propose", pay);
    assert.equal(p1.details.payee.name, "Shop");
    await A.proposals(vault.id).cancel(p1.id);
    const moved = await admin.call("euthyna_payee_save", { id: shop.id, address: "0xdead000000000000000000000000000000000000" });
    assert.match(moved.address, /^0x41a3/);
    assert.match(moved.proposed.address, /^0xdead/);
    await A.payees(vault.id).reject(shop.id);
    assert.equal((await A.payees(vault.id).list()).data[0].proposed, null);

    // ---- the user agent: its key is all it has. ETH bought: approve, swap, unwrap.
    const user = await mcp(config);
    assert.ok(!(await user.tools()).includes("euthyna_propose"));
    const quote = await user.call("euthyna_swap", { chain: 84532, sell: "usdc", buy: "eth", amount: "100", quoteOnly: true });
    assert.deepEqual(quote.steps.map((s) => s.kind), ["approve", "swap", "unwrap"]);
    assert.equal(quote.poolFeePercent, 0.05);
    assert.equal(quote.buy.amount, "0.05");
    assert.equal(quote.buy.minimum, "0.04975");
    const agent = new EuthynaClient({ baseUrl, memberKey: config.EUTHYNA_MEMBER_KEY });
    const done = await agent.member.swap({ chain: 84532, sell: "USDC", buy: "ETH", amount: "100" }, { everyMs: 15 });
    assert.equal(done.status, "done", done.reason);
    assert.equal(done.bought, "0.049999999999999999 ETH");
    assert.deepEqual(gate.proofs, [3]); // approve, swap and unwrap in one proof
    assert.equal(done.asWeth, "0.000249999999999999"); // above the guaranteed minimum
    assert.deepEqual([state.USDC, state.WETH, state.ETH], [400_000_000n, 249_999_999_999_999n, 10n ** 18n + 49_750_000_000_000_000n]);
    assert.deepEqual(done.steps.map((s) => s.status), ["done", "done", "done"]);
    // Again: no approval left to give. ETH sold: wrapped first.
    assert.deepEqual((await agent.member.quoteSwap({ chain: 84532, sell: "USDC", buy: "WETH", amount: "1" })).steps.map((s) => s.kind), ["swap"]);
    const back = await agent.member.swap({ chain: 84532, sell: "ETH", buy: "USDC", amount: "0.05" }, { everyMs: 15 });
    assert.equal(back.status, "done", back.reason);
    assert.deepEqual(back.steps.map((s) => s.kind), ["wrap", "approve", "swap"]);
    assert.equal(back.bought, "99.999999 USDC");
    // The WETH left before is unwrapped with the next ETH bought; a proof too small for the three
    // steps is cut in two, and the size is remembered.
    gate.fits = 2;
    gate.proofs.length = 0;
    state.allowance = {};
    const small = await agent.member.swap({ chain: 84532, sell: "USDC", buy: "ETH", amount: "25" }, { everyMs: 15 });
    assert.equal(small.status, "done", small.reason);
    assert.deepEqual(gate.proofs, [3, 2, 1]);
    assert.equal(state.WETH, 62_499_999_999_999n); // only this swap's own surplus

    // Outside its budget ($100 + $125 + $25 of $250 used): nothing is sent, not even an approval.
    const before = store.list("requests").length;
    const over = await user.call("euthyna_swap", { chain: 84532, sell: "USDC", buy: "ETH", amount: "200" });
    assert.equal(over.status, "outside_rules");
    assert.match(over.reason, /budget/i);
    assert.equal(store.list("requests").length, before);
    assert.equal((await user.call("euthyna_swap", { chain: 84532, sell: "USDC", buy: "ETH", amount: "9999" })).status, "not_enough");

    // The account's page: one line per swap, with what it brought, whoever made it.
    const moved_ = await wait(async () => { const l = (await A.transactions(vault.id)).data.filter((x) => x.kind === "swap"); return l.length === 3 && l.every((x) => x.status === "done") && l; });
    // (the test's clock stands still: no order to check)
    assert.deepEqual(moved_.map((x) => x.title).sort(), ["0.05 ETH → 99.999999 USDC", "100 USDC → 0.0499999 ETH", "25 USDC → 0.0124999 ETH"]);
    const firstSwap = moved_.find((x) => x.title.startsWith("100 USDC"));
    assert.deepEqual(firstSwap.steps.map((x) => [x.label, x.status]), [["Token approval", "done"], ["Swap", "done"], ["Unwrap to ETH", "done"]]);
    assert.equal(firstSwap.by.name, "Trading agent");
    assert.match(firstSwap.explorer, /^https:\/\/sepolia\.basescan\.org\/tx\/0x/);
    assert.equal(firstSwap.chargedUsd, "100");
    assert.equal((await admin.call("euthyna_transactions", { limit: 2 })).data.length, 2);
    await assert.rejects(agent.transactions(vault.id), (e) => e.status === 404); // members do not see the account

    // The admin agent may stop it at once; only an owner gives it back.
    await admin.call("euthyna_member_pause", { id: added.member.id });
    await assert.rejects(K.members(vault.id).resume(added.member.id), (e) => e.status === 403);
    await assert.rejects(agent.member.swap({ chain: 84532, sell: "USDC", buy: "ETH", amount: "1" }), (e) => e.code === "member_inactive");
    await A.members(vault.id).resume(added.member.id);
    // Wider rules: a proposal, live only once approved.
    const wider = await admin.call("euthyna_role_update", { id: role.id, limits: { ...limits, budget: { amountUsd: "1000", periodDays: 1 } } });
    assert.equal(wider.proposals.length, 1);
    assert.equal((await A.members(vault.id).get(added.member.id)).budget.limitUsd, "250");
  } finally {
    clearInterval(loop);
    await Promise.all(opened.map((c) => c.close()));
    server.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
