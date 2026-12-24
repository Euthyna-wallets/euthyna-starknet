// Solana protocols for roles: Orca Whirlpools, Marinade and Jupiter (direct routes), each field read
// where its program reads it, from the start of the data: bytes added at the end change nothing.
import { test } from "node:test";
import assert from "node:assert/strict";
import { EuthynaClient, generateMemberKey } from "../api/client.mjs";
import { SolanaService, decodeMessage } from "../api/solana.mjs";
import { bitmask } from "../permissions/builder.mjs";
import { checkSolana } from "../permissions/evaluate.mjs";
import { OP } from "../gate.mjs";
import { MARINADE, MINTS, PROGRAMS, anchorDiscriminator, ataAddress, base58Encode, jupiter, jupiterRoute, keyBytes, marinade, nonceAddress, orca } from "../protocols/solana.mjs";
import { randomBoxKey } from "../state_box.mjs";
import { idle, owners, setup } from "./helpers/api.mjs";

const ME = "BgEcy82tWXbVH1kVUyQtrNX7cXbJbvptBBypJ5uXRJB8";
const ATTACKER = "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM";
const DEVUSDC = "BRjpCHtyQLNCo8gqRUr8jtdAj5AjPYQaoqbvcZiHok1k";
const POOL = "3KBZiL2g8C7tiJ32hTv5v3KM7aK9htpqTw4cTXz1HvPt";
const k = (i) => base58Encode(new Uint8Array(32).fill(i));
const hexKey = (b58) => `0x${Buffer.from(keyBytes(b58)).toString("hex")}`;
const PRICES = [150n * 10n ** 18n]; // SOL at $150
const SOL = { address: MINTS.SOL, decimals: 9, price: 0 };
const u64 = (n) => Buffer.from(new BigUint64Array([BigInt(n)]).buffer);
const disc = (name) => Buffer.from(anchorDiscriminator(name), "hex");
const b64 = (bytes) => Buffer.from(bytes).toString("base64");

/** What the request check does: the first permission that allows the instruction, or null. */
function run(permissions, program, accounts, data) {
  const ix = { program: hexKey(program), accounts: accounts.map(hexKey), data: `0x${Buffer.from(data).toString("hex")}` };
  for (const p of permissions) {
    const r = checkSolana(p, ix, { prices: PRICES });
    if (r.ok) return r;
  }
  return null;
}

test("bitmask: its shift is in bytes, as the proof reads it", () => {
  assert.throws(() => bitmask({ shift: 56, mask: 0xff, expected: 0 }), /bytes, 0 to 31/);
  assert.throws(() => bitmask({ shift: 0, mask: 0x0f, expected: 0x10 }), /within the mask/);
  // A condition made by hand with a shift past the word: malformed (the proof refuses it), not "zero".
  const permission = { kind: "solana", program: BigInt(hexKey(PROGRAMS.system)), dataPrefix: "02000000", selfKey: BigInt(hexKey(ME)), conditions: [{ parent: 0, op: OP.BITMASK, param: 4, value: (56n << 240n) | (0xffn << 120n) }] };
  const r = checkSolana(permission, { program: hexKey(PROGRAMS.system), accounts: [hexKey(ME), hexKey(k(1))], data: `0x02000000${u64(1).toString("hex")}` }, { prices: [] });
  assert.equal(r.ok, false);
  assert.match(r.reason, /shift past the word/);
});

test("Orca: both token accounts the role's own, exact input, the amount sold charged", () => {
  const rules = orca({ cluster: "solana-devnet", self: ME, pools: [{ address: POOL, mintA: MINTS.SOL, mintB: DEVUSDC }], tokensIn: [SOL, { address: DEVUSDC, decimals: 6 }] });
  const accounts = (a = ataAddress(ME, MINTS.SOL), b = ataAddress(ME, DEVUSDC), pool = POOL) => [PROGRAMS.token, ME, pool, a, k(1), b, k(2), k(3), k(4), k(5), k(6)];
  const data = (amount, exactIn, aToB, tail = Buffer.alloc(0)) => Buffer.concat([disc("swap"), u64(amount), u64(0), Buffer.alloc(16, 0xff), Buffer.from([exactIn, aToB]), tail]);
  const ORCA = "whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc";
  assert.equal(run(rules, ORCA, accounts(), data(100_000_000n, 1, 1))?.charged, 15_000_000n); // 0.1 SOL at $150
  // devUSDC sold the other way: charged as devUSDC.
  assert.equal(run(rules, ORCA, accounts(), data(7_000_000n, 1, 0))?.charged, 7_000_000n);
  assert.equal(run(rules, ORCA, accounts(undefined, ataAddress(ATTACKER, DEVUSDC)), data(100_000_000n, 1, 1)), null, "the output elsewhere");
  assert.equal(run(rules, ORCA, accounts(undefined, undefined, k(9)), data(100_000_000n, 1, 1)), null, "another pool");
  assert.equal(run(rules, ORCA, accounts(), data(100_000_000n, 0, 1)), null, "exact output: the amount sold unbounded");
  // The same, with 8 bytes added that would read as "exact input" from the end: still refused.
  assert.equal(run(rules, ORCA, accounts(), data(100_000_000n, 0, 1, Buffer.from([0, 0, 0, 0, 0, 0, 1, 1]))), null);
});

test("Marinade: SOL staked into the role's own mSOL account and charged, mSOL unstaked back to it", () => {
  const rules = marinade({ cluster: "solana-devnet", self: ME, sol: { price: 0 } });
  const own = ataAddress(ME, MARINADE.msolMint);
  const deposit = (to) => [MARINADE.state, MARINADE.msolMint, k(1), k(2), k(3), k(4), ME, to, k(5), PROGRAMS.system, PROGRAMS.token];
  const unstake = (from, to) => [MARINADE.state, MARINADE.msolMint, k(1), k(2), k(3), from, ME, to, PROGRAMS.system, PROGRAMS.token];
  const stakeData = Buffer.concat([disc("deposit"), u64(50_000_000n)]);
  const unstakeData = Buffer.concat([disc("liquid_unstake"), u64(40_000_000n)]);
  assert.equal(run(rules, MARINADE.program, deposit(own), stakeData)?.charged, 7_500_000n);
  assert.equal(run(rules, MARINADE.program, deposit(ataAddress(ATTACKER, MARINADE.msolMint)), stakeData), null);
  assert.equal(run(rules, MARINADE.program, unstake(own, ME), unstakeData)?.charged ?? 0n, 0n);
  assert.equal(run(rules, MARINADE.program, unstake(own, ATTACKER), unstakeData), null);
  assert.equal(run(rules, MARINADE.program, [...deposit(own).slice(0, 0), k(7), ...deposit(own).slice(1)], stakeData), null, "another state");
});

test("Jupiter: one step on a listed AMM, read where the program reads it, no fee", () => {
  const USDC = { address: MINTS.USDC, decimals: 6 };
  const rules = jupiter({ self: ME, tokensIn: [USDC, SOL], tokensOut: [USDC, SOL] });
  const J = PROGRAMS.jupiter;
  const accounts = (dest = ataAddress(ME, MINTS.SOL), fee = J) => [PROGRAMS.token, ME, ataAddress(ME, MINTS.USDC), dest, J, MINTS.SOL, fee, k(1), J, k(2), k(3)];
  const tail = (amount, fee) => Buffer.concat([u64(amount), u64(30_000_000n), Buffer.from([50, 0, fee])]);
  const unit = (tag, amount, fee = 0, steps = 1) => Buffer.concat([disc("route"), Buffer.from([steps, 0, 0, 0, tag, 100, 0, 1]), tail(amount, fee)]);
  const whirlpool = (amount, aToB, fee = 0) => Buffer.concat([disc("route"), Buffer.from([1, 0, 0, 0, 17, aToB, 100, 0, 1]), tail(amount, fee)]);
  assert.equal(run(rules, J, accounts(), unit(26, 5_000_000n))?.charged, 5_000_000n); // Raydium CLMM
  assert.equal(run(rules, J, accounts(), whirlpool(5_000_000n, 1))?.charged, 5_000_000n);
  assert.equal(jupiterRoute(unit(26, 5_000_000n)).inAmount, 5_000_000n);
  assert.equal(run(rules, J, accounts(), unit(26, 5_000_000n, 50)), null, "a platform fee");
  assert.equal(run(rules, J, accounts(), whirlpool(5_000_000n, 1, 50)), null, "a platform fee");
  assert.equal(run(rules, J, accounts(undefined, ataAddress(ATTACKER, MINTS.USDC)), unit(26, 5_000_000n)), null, "a fee account");
  assert.equal(run(rules, J, accounts(ataAddress(ATTACKER, MINTS.SOL)), unit(26, 5_000_000n)), null, "the output elsewhere");
  assert.equal(run(rules, J, accounts(), unit(87, 5_000_000n)), null, "an AMM not listed");
  assert.equal(run(rules, J, accounts(), unit(26, 5_000_000n, 0, 2)), null, "two steps");
  // 500 USDC sold, and 19 bytes added that read as "5 USDC, no fee" from the end: the program sells
  // 500, and 500 is what is charged.
  const padded = Buffer.concat([unit(26, 500_000_000n), tail(5_000_000n, 0)]);
  assert.equal(run(rules, J, accounts(), padded)?.charged, 500_000_000n);
  assert.equal(jupiterRoute(padded), null, "the service and the agent's client refuse it outright");
});

/** A devnet as its RPC answers: an Orca pool, Marinade's state, nonces once set up. */
function fakeDevnet() {
  const nonces = new Set();
  const pool = new Uint8Array(653);
  const dv = new DataView(pool.buffer);
  dv.setUint16(41, 64, true);
  dv.setUint16(45, 2000, true);
  const sqrt = BigInt(Math.floor(Math.sqrt(0.0223) * 2 ** 32)) << 32n;
  for (let i = 0; i < 16; i++) pool[65 + i] = Number((sqrt >> BigInt(8 * i)) & 0xffn);
  dv.setInt32(81, -38023, true);
  pool.set(keyBytes(MINTS.SOL), 101);
  pool.set(keyBytes(k(1)), 133);
  pool.set(keyBytes(DEVUSDC), 181);
  pool.set(keyBytes(k(2)), 213);
  const state = new Uint8Array(2048);
  state.set(keyBytes(MARINADE.msolMint), 8);
  state.set(keyBytes(k(3)), 104);
  const fetch = async (url, init) => {
    const { method, params } = JSON.parse(init.body);
    const result = (() => {
      switch (method) {
        case "getAccountInfo": {
          if (nonces.has(params[0])) {
            const data = new Uint8Array(80);
            data[4] = 1;
            data.set(keyBytes(k(8)), 40);
            return { value: { data: [b64(data), "base64"] } };
          }
          if (params[0] === POOL) return { value: { data: [b64(pool), "base64"] } };
          if (params[0] === MARINADE.state) return { value: { data: [b64(state), "base64"] } };
          return { value: null };
        }
        case "getTokenAccountsByOwner": return { value: [{ pubkey: k(4) }] };
        case "getMinimumBalanceForRentExemption": return 1447680;
        default: throw new Error(`unexpected ${method}`);
      }
    })();
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result }));
  };
  return { service: new SolanaService({ fetch }), nonces };
}

test("an agent on devnet: an Orca swap and Marinade staking, each read by its client before signing", async () => {
  const cluster = fakeDevnet();
  const t = await setup({ solanaApi: cluster.service });
  try {
    const [a] = owners();
    const A = await EuthynaClient.signIn({ baseUrl: t.baseUrl, account: a });
    const box = await randomBoxKey();
    const vault = await A.vaults.create({ name: "Acme", owners: [{ address: a.address, name: "Alex" }], threshold: 1, boxKey: Buffer.from(box.publicKey).toString("hex") });
    const role = await A.roles(vault.id).create({ name: "DeFi", permissions: [{ protocol: "orca", chain: "solana-devnet", params: { tokensIn: ["SOL", "devUSDC"] } }, { protocol: "marinade", chain: "solana-devnet" }], limits: { budget: { amountUsd: "100" } } });
    const key = generateMemberKey();
    const added = await A.members(vault.id).add(role.id, { name: "Agent", publicKey: key.publicKey });
    await A.proposals(vault.id).approve(added.proposal.id, a);
    await idle(t.api);
    const agent = new EuthynaClient({ baseUrl: t.baseUrl, memberKey: key.privateKey });
    const wallet = role.solanaWallets["solana-devnet"];
    cluster.nonces.add(nonceAddress(wallet));
    const swap = { type: "swap", chain: "solana-devnet", protocol: "orca", sell: "SOL", buy: "devUSDC", amount: "0.1", slippagePercent: 1 };
    const quoted = await agent.post("/v1/member/requests", { intent: swap, dryRun: true });
    assert.equal(quoted.status, "awaiting_signature", JSON.stringify(quoted.checks));
    assert.equal(quoted.chargedUsd, "15.00075");
    assert.equal(quoted.details.buy.symbol, "devUSDC");
    const m = decodeMessage(Buffer.from(quoted.solana?.message?.slice(2) ?? "", "hex"));
    assert.ok(m.instructions.some((i) => i.program === "whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc"));
    assert.ok(["queued", "proving", "published", "executed"].includes((await agent.member.send(swap)).status));
    const stake = { type: "stake", chain: "solana-devnet", protocol: "marinade", amount: "0.05" };
    const staked = await agent.post("/v1/member/requests", { intent: stake, dryRun: true });
    assert.equal(staked.status, "awaiting_signature", JSON.stringify(staked.checks));
    assert.equal(staked.chargedUsd, "7.50075");
    assert.ok(["queued", "proving", "published", "executed"].includes((await agent.member.send(stake)).status));
    const unstaked = await agent.post("/v1/member/requests", { intent: { type: "unstake", chain: "solana-devnet", amount: "0.04" }, dryRun: true });
    assert.equal(unstaked.status, "awaiting_signature", JSON.stringify(unstaked.checks));
    // A service selling more than asked (within the budget, so the rules allow it): not signed.
    const real = t.api.solanaApi.build.bind(t.api.solanaApi);
    t.api.solanaApi.build = (c, w, intent, n) => real(c, w, { ...intent, amount: "0.2" }, n);
    await assert.rejects(agent.member.send(swap), /another transaction than asked \(the amount sold\)/);
    await assert.rejects(agent.member.send(stake), /another transaction than asked \(the amount\)/);
    t.api.solanaApi.build = real;
  } finally {
    t.server.close();
  }
});
