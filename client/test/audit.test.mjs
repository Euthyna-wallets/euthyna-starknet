// The attacks of the December 2026 audit (docs/AUDIT-2026-12.md) on the API and on what owners sign:
// each one worked before the fixes and must keep failing. (The contracts' ones: cairo/tests.)
import { test } from "node:test";
import assert from "node:assert/strict";
import { EuthynaClient } from "../api/client.mjs";
import * as sh from "../shielded.mjs";
import * as v from "../vault.mjs";
import * as g from "../gate.mjs";
import { openState, randomBoxKey } from "../state_box.mjs";
import { checkApproval, checkRole, fromWire, isFirstState, isWalletOf, toWire } from "../verify.mjs";
import { compileRole, makeContext } from "../api/roles.mjs";
import { derivationPath } from "../vault.mjs";
import { deriveEthAddress } from "../mpc.mjs";
import { signedEmail } from "../scripts/email_vector.mjs";
import { Events, isLocal } from "../api/events.mjs";
import { Prices, decimal } from "../api/prices.mjs";
import { NOW, idle, owners, setup, wait } from "./helpers/api.mjs";

const hexKey = (k) => Buffer.from(k.publicKey).toString("hex");
const CHAIN = 0x534e5f5345504f4c4941n;
const CONTRACT = 0x5e1e1dn;
/** The sealed state of a `publish_batch`: [1, entry (10 felts), 1, length, blob...]. */
const blobOf = (calldata) => { const f = calldata.map(BigInt); return f.slice(13, 13 + Number(f[12])); };

async function account(ctx, more = {}) {
  const [a, g_] = owners();
  const A = await EuthynaClient.signIn({ baseUrl: ctx.baseUrl, account: a });
  const box = await randomBoxKey();
  const vault = await A.vaults.create({ name: "Victim", owners: [{ address: a.address, name: "Alex" }], threshold: 1, guardians: [{ address: g_.address, name: "Lawyer" }], guardianThreshold: 1, recoveryDelayDays: 7, boxKey: hexKey(box), ...more });
  return { a, guardian: g_, A, box, vault };
}

test("C2: asking for a recovery gives nothing and changes nothing", async () => {
  const ctx = await setup();
  try {
    const { a, guardian, A, box, vault } = await account(ctx);
    const thief = await randomBoxKey();
    const anon = new EuthynaClient({ baseUrl: ctx.baseUrl });
    // An agent, or anyone who knows the account's id, asks with its own reading key and other names.
    const ask = () => anon.post("/v1/recoveries", { vault: vault.id, owners: [{ address: a.address, name: "Renamed by a stranger" }], threshold: 1, boxKeys: [hexKey(thief)], boxKey: hexKey(thief) });
    const asked = await ask();
    assert.deepEqual(Object.keys(asked).sort(), ["digest", "emailGuardians", "proposal", "threshold"]);
    assert.equal((await A.vaults.get(vault.id)).owners[0].name, "Alex");
    // Asking again and again blocks nobody (only the latest are kept).
    for (let i = 0; i < 15; i++) await ask();
    assert.equal((await A.proposals(vault.id).list({ status: "pending" })).data.length, 10);
    const G = await EuthynaClient.signIn({ baseUrl: ctx.baseUrl, account: guardian });
    const [fresh] = owners();
    const real = await G.owners(vault.id).recover({ owners: [{ address: fresh.address, name: "Alex, new phone" }], threshold: 1 });
    await A.proposals(vault.id).cancel(real.id);
    // The owners act: the state is sealed for them, not for the stranger.
    const p = await A.owners(vault.id).change({ adminDelayHours: 1 });
    await A.proposals(vault.id).approve(p.id, a);
    await idle(ctx.api);
    const blob = blobOf(ctx.published.at(-1));
    assert.equal(await openState({ blob, boxKey: thief }), null);
    assert.equal((await openState({ blob, boxKey: box })).state.nonce, 1n);
  } finally { ctx.server.close(); }
});

test("C2: a name comes in with the change that brings it, once approved", async () => {
  const ctx = await setup();
  try {
    const { a, A, vault } = await account(ctx);
    const { secret } = await A.apiKeys(vault.id).create({ name: "Admin agent", scopes: ["read", "propose", "manage"] });
    const K = new EuthynaClient({ baseUrl: ctx.baseUrl, apiKey: secret });
    await assert.rejects(K.vaults.update(vault.id, { names: { [`eth:${a.address.toLowerCase()}`]: "Mallory" } }), (e) => e.status === 403);
    const [, thief] = owners();
    const p = await K.owners(vault.id).change({ owners: [{ address: a.address, name: "Mallory" }, { address: thief.address, name: "Alex" }] });
    assert.deepEqual((await A.vaults.get(vault.id)).owners.map((o) => o.name), ["Alex"]);
    // What Alex reads: his own name stays, the newcomer is shown with its address.
    const said = await A.proposals(vault.id).explain(p.id);
    assert.ok(said.rows.some((r) => r.label === "Adds an owner" && r.value.toLowerCase().includes(thief.address.toLowerCase())));
    await A.proposals(vault.id).approve(p.id, a);
    await idle(ctx.api);
    await ctx.api.tick();
    await idle(ctx.api);
    assert.deepEqual((await A.vaults.get(vault.id)).owners.map((o) => o.name), ["Alex", "Alex"]); // his is unchanged
    // Only one's own reading key, from one's own session.
    await assert.rejects(K.vaults.addBoxKey(vault.id, hexKey(await randomBoxKey())), (e) => e.status === 403);
  } finally { ctx.server.close(); }
});

test("C1: knowing the secret of an account is not enough: another configuration is another account", async () => {
  const ctx = await setup();
  try {
    const { vault } = await account(ctx);
    const { state } = ctx.store.get("vaults", vault.id);
    assert.ok(isFirstState(toWire(state)));
    const mine = { ...state.config, owners: [v.owner(1, 0x666n)], threshold: 1 };
    assert.notEqual(sh.firstState({ seed: state.seed, config: mine }).id, state.id);
    assert.ok(!isFirstState(toWire({ ...state, config: mine })));
    // The deposit address follows from the id: a page can check it alone.
    const mpc = "v1.signer-prod.testnet";
    const signer = "signer.example.testnet";
    const path = derivationPath(v.walletPath({ vault: state.id, walletSecret: v.walletSecret({ seed: state.seed, chain: 1, index: 0 }), domain: 0n, chain: 8453 }));
    const address = deriveEthAddress({ mpc, signer, path });
    assert.ok(isWalletOf({ state: toWire(state), address, mpc, signer }));
    assert.ok(!isWalletOf({ state: toWire({ ...state, id: state.id + 1n }), address, mpc, signer }));
    assert.ok(!isWalletOf({ state: toWire(state), address, mpc, signer: "thief.testnet" }));
  } finally { ctx.server.close(); }
});

test("H4: a server that shows one thing and has another signed is caught before signing", async () => {
  const ctx = await setup();
  try {
    const { a, A, vault } = await account(ctx);
    const pay = (amount, to) => A.proposals(vault.id).create({ type: "transfer", chain: 84532, asset: "USDC", amount, to });
    const shop = "0x41a3000000000000000000000000000000000007";
    const real = await pay("1", shop);
    const theft = await pay("5000", "0xdead000000000000000000000000000000000000");
    // The server answers with what it wants for the payment to the shop.
    const lying = (change) => {
      const fetch_ = async (url, init) => {
        const res = await fetch(url, init);
        const path = new URL(url).pathname;
        const body = change(path, await res.json());
        return new Response(JSON.stringify(body), { status: res.status });
      };
      return new EuthynaClient({ baseUrl: ctx.baseUrl, token: A.token, fetch: fetch_ });
    };
    let signed = 0;
    const wallet = { address: a.address, signTypedData: (x) => { signed++; return a.signTypedData(x); } };
    // 1. The digest of the theft, under the payment to the shop.
    const one = lying((path, b) => (path.endsWith(`/proposals/${real.id}`) ? { ...b, digest: theft.digest } : b));
    await assert.rejects(one.proposals(vault.id).approve(real.id, wallet), /not signed: The code to sign/);
    // 2. The whole theft, but the page still shows the payment to the shop.
    const its = await A.proposals(vault.id).signing(theft.id);
    const two = lying((path, b) => (path.endsWith(`/proposals/${real.id}/signing`) ? its : path.endsWith(`/proposals/${real.id}`) ? { ...b, digest: theft.digest } : b));
    await assert.rejects(two.proposals(vault.id).approve(real.id, wallet), /not signed: The transaction shown/);
    // 3. Another account's state (the same owner has two).
    const other = await A.vaults.create({ name: "Other", owners: [{ address: a.address }], threshold: 1 });
    const q = await A.proposals(other.id).create({ type: "transfer", chain: 84532, asset: "USDC", amount: "1", to: shop });
    const elsewhere = await A.proposals(other.id).signing(q.id);
    assert.ok(checkApproval({ signing: elsewhere, vault: vault.id, chainId: CHAIN, contract: CONTRACT, shown: q }).problems.includes("This is not a state of this account."));
    // 4. Another contract than the one the page knows.
    assert.ok(!checkApproval({ signing: its, vault: vault.id, chainId: CHAIN, contract: 0x666n, shown: theft }).ok);
    assert.equal(signed, 0);
    // The true one: the wallet reads the payment itself.
    let read;
    await A.proposals(vault.id).approve(real.id, { address: a.address, signTypedData: (x) => { read = x; return a.signTypedData(x); } }, { chainId: CHAIN, contract: CONTRACT });
    assert.equal(read.primaryType, "TokenPayment");
    assert.deepEqual([read.message.to.toLowerCase(), read.message.amount, read.message.network], [shop, 1_000_000n, 84532n]);
  } finally { ctx.server.close(); }
});

test("H4: a role's hash is opened: its rules, budget and prices are those shown", async () => {
  const ctx = await setup();
  try {
    const { a, A, vault } = await account(ctx);
    const role = await A.roles(vault.id).create({ name: "Trader", permissions: [{ protocol: "uniswap", chain: 84532, params: { tokensIn: ["USDC", "ETH"], tokensOut: ["USDC", "ETH"] } }], limits: { budget: { amountUsd: "100" } } });
    const added = await A.members(vault.id).add(role.id, { name: "Agent" });
    const signing = await A.proposals(vault.id).signing(added.proposal.id);
    assert.ok(checkApproval({ signing, vault: vault.id, chainId: CHAIN, contract: CONTRACT, shown: added.proposal }).ok);
    // The page compiles the role it shows, and compares.
    const compiled = (spec) => compileRole(spec, makeContext({ self: role.wallet, chains: ctx.api.chains, prices: spec.limits.prices, reference: spec.limits.reference, tokens: spec.tokens }), { now: NOW * 1000 });
    assert.deepEqual(checkRole({ leaf: signing.leaf, ...compiled(signing.spec) }), []);
    const shown = structuredClone(signing.spec);
    shown.limits.budget.amountUsd = "10";
    assert.deepEqual(checkRole({ leaf: signing.leaf, ...compiled(shown) }), ["its budget"]);
    const cheap = structuredClone(signing.spec);
    cheap.limits.reference["ETH/USD"].usd = "1";
    assert.deepEqual(checkRole({ leaf: signing.leaf, ...compiled(cheap) }), ["the prices its budget counts with"]);
    // A leaf that is not what the action's hash commits to.
    const swapped = fromWire(signing);
    swapped.leaf.policy = { ...swapped.leaf.policy, budget: { ...swapped.leaf.policy.budget, limit: 1n } };
    assert.ok(!checkApproval({ signing: toWire(swapped), vault: vault.id, chainId: CHAIN, contract: CONTRACT, shown: added.proposal }).ok);
    void a;
  } finally { ctx.server.close(); }
});

test("a member signs what it asked for", async () => {
  const ctx = await setup();
  try {
    const { a, A, vault } = await account(ctx);
    const shop = "0x41a3000000000000000000000000000000000007";
    const role = await A.roles(vault.id).create({ name: "Payments", permissions: [{ type: "transfer", chain: 84532, tokens: ["USDC", "ETH"], recipients: [shop] }], limits: { budget: { amountUsd: "100" } } });
    const added = await A.members(vault.id).add(role.id, { name: "Agent" });
    await A.proposals(vault.id).approve(added.proposal.id, a);
    await idle(ctx.api);
    const agent = new EuthynaClient({ baseUrl: ctx.baseUrl, memberKey: added.privateKey });
    const send = agent.send.bind(agent);
    // The service builds 50 instead of 5, inside the role all the same.
    agent.send = (m, path, body, o) => send(m, path, path === "/v1/member/requests" ? { ...body, intent: { ...body.intent, amount: "0.02" } } : body, o);
    await assert.rejects(agent.member.send({ type: "transfer", chain: 84532, asset: "ETH", amount: "0.002", to: shop }), /another transaction than asked \(amount\)/);
    agent.send = send;
    const r = await agent.member.send({ type: "transfer", chain: 84532, asset: "ETH", amount: "0.002", to: shop });
    assert.ok(["queued", "proving", "published"].includes(r.status));
    // The account's id is not the member's business.
    assert.ok(!JSON.stringify(await agent.member.me()).includes(vault.id));
  } finally { ctx.server.close(); }
});

test("a budget follows live prices, exactly as the gate counts", async () => {
  const ctx = await setup();
  try {
    const { a, A, vault } = await account(ctx);
    const shop = "0x41a3000000000000000000000000000000000007";
    const role = await A.roles(vault.id).create({ name: "Payments", permissions: [{ type: "transfer", chain: 84532, tokens: ["ETH"], recipients: [shop] }], limits: { budget: { amountUsd: "100" } } });
    const added = await A.members(vault.id).add(role.id, { name: "Agent" });
    await A.proposals(vault.id).approve(added.proposal.id, a);
    await idle(ctx.api);
    const agent = new EuthynaClient({ baseUrl: ctx.baseUrl, memberKey: added.privateKey });
    const ask = (amount) => agent.member.check({ type: "transfer", chain: 84532, asset: "ETH", amount, to: shop });
    assert.equal((await ask("0.03")).status, "awaiting_signature"); // 90 at the owners' 3,000
    ctx.gate.live["ETH/USD"] = 4000n * 10n ** 18n;
    assert.match((await ask("0.03")).reason, /budget/); // 120
    ctx.gate.live["ETH/USD"] = 2000n * 10n ** 18n;
    const sent = await agent.member.send({ type: "transfer", chain: 84532, asset: "ETH", amount: "0.04", to: shop });
    await wait(async () => (await agent.member.get(sent.id)).status === "published");
    assert.match((await A.members(vault.id).get(added.member.id)).budget.spentUsd, /^80\.00/);
    // The price moves between the request and its proof: decided at the proof, nothing is charged.
    const late = await agent.post("/v1/member/requests", { intent: { type: "transfer", chain: 84532, asset: "ETH", amount: "0.008", to: shop } });
    ctx.gate.live["ETH/USD"] = 9000n * 10n ** 18n;
    const { signing } = await agent.member.me();
    const { requestHash, signStark } = await import("../api/client.mjs");
    await agent.member.sign(late.id, requestHash({ type: "transfer", chain: 84532, asset: "ETH", amount: "0.008", to: shop }, late, signing));
    void signStark;
    await wait(async () => (await agent.member.get(late.id)).status === "refused");
    assert.match((await agent.member.get(late.id)).reason, /budget/);
  } finally { ctx.server.close(); }
});

test("H3, M6: mailboxes: the exact subject, a plain sender, signed by its own provider", async () => {
  const ctx = await setup();
  try {
    const { A, vault } = await account(ctx);
    const e = await A.post(`/v1/vaults/${vault.id}/guardians/email`);
    const inbound = (raw) => ctx.guardians.receive(raw);
    // Another domain signs "alice@gmail.com": refused at enrollment.
    assert.equal((await inbound(await signedEmail(0n, "Alice <alice@gmail.com>", e.subject))).status, "failed");
    assert.match((await A.get(`/v1/vaults/${vault.id}/guardians/email/${e.id}`)).error, /signed by example\.com, not by gmail\.com/);
    assert.equal((await inbound(await signedEmail(0n, "Mallory <m@example.com> (<alice@example.com>)", e.subject))).status, "failed");
    assert.equal((await inbound(await signedEmail(0n, "Alice <alice@example.com>", e.subject))).status, "verified");
    // L2: the provider replaces its key: the owners are told before they need the guardian.
    ctx.guardians.fetchModulus = async () => 12345n;
    await ctx.guardians.checkKeys({ everyMs: 0 });
    assert.equal((await A.get(`/v1/vaults/${vault.id}/guardians/email/${e.id}`)).keyChanged, true);
    assert.ok((await A.events(vault.id, { type: "guardian.key_changed" })).data.length === 1);
  } finally { ctx.server.close(); }
});

test("an answer lost after a publication: the chain says it went through", async () => {
  const ctx = await setup();
  try {
    const { a, A, vault } = await account(ctx);
    ctx.starknet.loseAnswer = true;
    const p = await A.owners(vault.id).change({ adminDelayHours: 1 });
    await A.proposals(vault.id).approve(p.id, a);
    await idle(ctx.api);
    assert.equal((await A.proposals(vault.id).get(p.id)).status, "published");
    assert.equal((await A.vaults.get(vault.id)).nonce, 1);
    // A member's request: its budget note is found on chain, the next one follows it.
    ctx.starknet.loseAnswer = false;
    const shop = "0x41a3000000000000000000000000000000000007";
    const role = await A.roles(vault.id).create({ name: "Payments", permissions: [{ type: "transfer", chain: 84532, tokens: ["USDC"], recipients: [shop] }], limits: { budget: { amountUsd: "100" } } });
    const added = await A.members(vault.id).add(role.id, { name: "Agent" });
    await A.proposals(vault.id).approve(added.proposal.id, a);
    await idle(ctx.api);
    const agent = new EuthynaClient({ baseUrl: ctx.baseUrl, memberKey: added.privateKey });
    const notes = new Set();
    const submitMany = ctx.gate.submitMany;
    ctx.gate.isBudgetNote = async (c) => notes.has(BigInt(c));
    ctx.gate.submitMany = async (build) => {
      const list = await build({ now: BigInt(NOW), block: 100 });
      const leaf = ctx.store.get("members", added.member.id).leaf;
      notes.add(g.roleNoteCommitment({ gate: ctx.gate.address, roleSecret: leaf.roleSecret, epoch: leaf.epoch, note: leaf.next }));
      void list;
      throw new Error("fetch failed");
    };
    const pay = (amount) => agent.member.send({ type: "transfer", chain: 84532, asset: "USDC", amount, to: shop });
    const one = await pay("10");
    await wait(async () => (await agent.member.get(one.id)).status === "published");
    ctx.gate.submitMany = submitMany;
    const two = await pay("20");
    await wait(async () => (await agent.member.get(two.id)).status === "published");
    assert.match((await A.members(vault.id).get(added.member.id)).budget.spentUsd, /^30\.00/);
  } finally { ctx.server.close(); }
});

test("webhooks never reach the service's own network", async () => {
  for (const h of ["localhost", "127.0.0.1", "10.1.2.3", "192.168.1.1", "172.20.0.1", "169.254.169.254", "euthyna-prover.flycast", "vm.internal", "[::1]", "::ffff:127.0.0.1", "fd00::1", "prover"]) assert.ok(isLocal(h), h);
  for (const h of ["ops.example.com", "8.8.8.8", "172.32.0.1", "2606:4700::1111"]) assert.ok(!isLocal(h), h);
  const store = { put() {}, list: () => [], get: () => null, update() {} };
  const events = new Events({ store });
  assert.throws(() => events.createWebhook("0x1", { url: "https://10.0.0.1/x" }), /public https/);
  assert.throws(() => events.createWebhook("0x1", { url: "http://ops.example.com/x" }), /public https/);
  assert.ok(events.createWebhook("0x1", { url: "https://ops.example.com/x" }).secret);
});

test("prices: the oracle, then the market, then the chain's pools; unknown stays unknown", async () => {
  const at = Math.floor(NOW);
  const coins = { "base:0xaaa": { price: 3.8520991e-6, timestamp: at, confidence: 0.99 }, "base:0xbbb": { price: 9, timestamp: at - 2 * 86400, confidence: 0.99 }, "base:0x0000000000000000000000000000000000000000": { price: 1500, timestamp: at } };
  const p = new Prices({
    now: () => NOW * 1000, oracle: async (feed) => (feed === "ETH/USD" ? { usd: "1503.6", at: NOW * 1000 } : null),
    fetch: async (url) => { const k = String(url).split("/").at(-1); return new Response(JSON.stringify({ coins: coins[k] ? { [k]: coins[k] } : {} })); },
    quote: async ({ address }) => (address === "0xccc" ? "0.5" : null),
  });
  const of = (key, address, feed, chainId = 8453) => p.of({ key, address, feed, chainId, decimals: 18 });
  assert.deepEqual([(await of("ETH/USD", null, "ETH/USD")).usd, (await of("ETH/USD", null, "ETH/USD")).source], ["1503.6", "oracle"]);
  assert.deepEqual([(await of("a", "0xaaa")).usd, (await of("a", "0xaaa")).source], ["0.0000038520991", "market"]);
  assert.equal((await of("c", "0xccc")).source, "pool");
  assert.equal(await of("b", "0xbbb"), null); // two days old
  assert.equal(await of("d", "0xddd"), null);
  assert.equal(await of("e", "0xaaa", null, 84532), null); // a test network's token is not the real one
  assert.equal(decimal(0.00000385), "0.00000385");
  assert.equal(decimal(46762.5949488), "46762.5949488");
});

test("prices: CoinGecko with its key, before the public market prices", async () => {
  const at = Math.floor(NOW);
  const asked = [];
  const p = new Prices({
    now: () => NOW * 1000, oracle: async () => null, coingecko: { key: "CG-test", plan: "pro" },
    fetch: async (url, init) => {
      asked.push({ url: String(url), key: init?.headers?.["x-cg-pro-api-key"] });
      if (String(url).includes("token_price/base")) return new Response(JSON.stringify({ "0xaaa": { usd: 0.25, last_updated_at: at } }));
      if (String(url).includes("simple/price?ids=ethereum")) return new Response(JSON.stringify({ ethereum: { usd: 1516.1, last_updated_at: at } }));
      if (String(url).includes("token_price/solana")) return new Response(JSON.stringify({ jupyiwryjfskuphf3ewpweyzxlmhlnvypn: {} }));
      return new Response(JSON.stringify({ coins: {} }));
    },
  });
  const a = await p.of({ key: "a", address: "0xAAA", chainId: 8453, decimals: 18 });
  assert.deepEqual([a.usd, a.source], ["0.25", "coingecko"]);
  assert.equal(asked[0].key, "CG-test");
  assert.match(asked[0].url, /^https:\/\/pro-api\.coingecko\.com\/api\/v3\/simple\/token_price\/base\?contract_addresses=0xAAA/);
  // The chain's own coin; a test network's coin is the real one's.
  assert.deepEqual([(await p.of({ key: "eth", address: null, chainId: 84532, symbol: "ETH", decimals: 18 })).usd], ["1516.1"]);
  // Nothing at CoinGecko: the next source is asked (here none).
  assert.equal(await p.of({ key: "z", address: "0xzzz", chainId: 8453, decimals: 18 }), null);
  // Without a key, CoinGecko is never called.
  const calls = [];
  const q = new Prices({ now: () => NOW * 1000, oracle: async () => null, fetch: async (url) => { calls.push(String(url)); return new Response(JSON.stringify({ coins: {} })); } });
  await q.of({ key: "a", address: "0xaaa", chainId: 8453, decimals: 18 });
  assert.ok(calls.every((u) => !u.includes("coingecko")));
});
