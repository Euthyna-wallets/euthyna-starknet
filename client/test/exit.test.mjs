// The way out without Euthyna's service: the owner's own key reads the account from the chain, and
// an action goes through with their own prover and Starknet account (exit/exit.mjs).
import { test } from "node:test";
import assert from "node:assert/strict";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { hash, num } from "starknet";
import { EuthynaClient } from "../api/client.mjs";
import * as sh from "../shielded.mjs";
import * as v from "../vault.mjs";
import { openState } from "../state_box.mjs";
import { ownerBoxKey, readAccounts, readersFor, run, walletOf } from "../exit/exit.mjs";
import { NOW, idle, setup } from "./helpers/api.mjs";

const hex = (x) => num.toHex(x);

/** The chain as the owner's own node shows it: `StatePublished` events, `is_state`, `is_spent`. */
function chainOf(t) {
  const blobOf = (calldata) => { const f = calldata.map(BigInt); return f.slice(13, 13 + Number(f[12])); };
  const events = () => [
    ...t.created.map((c) => ({ keys: [hex(hash.getSelectorFromName("StatePublished")), hex(c.commitment)], data: [hex(c.blob.length), ...c.blob.map(hex)] })),
    ...t.published.map((calldata) => ({ keys: [hex(hash.getSelectorFromName("StatePublished")), hex(BigInt(calldata[2]))], data: (() => { const b = blobOf(calldata); return [hex(b.length), ...b.map(hex)]; })() })),
  ];
  const spent = new Set();
  return {
    spent,
    provider: {
      getEvents: async () => ({ events: events(), continuation_token: undefined }),
      callContract: async ({ entrypoint, calldata }) => [entrypoint === "is_state" ? (t.published.states.has(BigInt(calldata[0])) ? "0x1" : "0x0") : spent.has(BigInt(calldata[0])) ? "0x1" : "0x0"],
    },
  };
}

test("an owner reads the account from the chain with their own key, and changes it with their own means", async () => {
  const t = await setup();
  try {
    const owner = privateKeyToAccount(generatePrivateKey());
    const A = await EuthynaClient.signIn({ baseUrl: t.baseUrl, account: owner });
    const boxKey = await ownerBoxKey(owner);
    const vault = await A.vaults.create({ name: "Mine", owners: [{ address: owner.address, name: "Alex" }], threshold: 1, adminDelayHours: 1, boxKey: Buffer.from(boxKey.publicKey).toString("hex") });
    const p = await A.owners(vault.id).change({ adminDelayHours: 2 });
    await A.proposals(vault.id).approve(p.id, owner);
    await idle(t.api);
    const chain = chainOf(t);
    const first = (await t.api.vault(vault.id)).state;
    // The first state was spent by the change: the chain says so.
    chain.spent.add(sh.stateNullifier({ seed: first.seed, id: first.id, nonce: 0n }));
    const [read] = await readAccounts({ provider: chain.provider, contract: "0x5e1e1d", boxKey });
    assert.equal(BigInt(read.state.id), BigInt(vault.id));
    assert.equal(read.state.nonce, 1n);
    assert.notEqual(read.state.change, 0n); // the change it asked for waits for its delay
    // Another key opens nothing.
    assert.deepEqual(await readAccounts({ provider: chain.provider, contract: "0x5e1e1d", boxKey: await ownerBoxKey(privateKeyToAccount(generatePrivateKey())) }), []);
    // The EVM wallet, computed from NEAR's key: the one the service shows.
    assert.equal(walletOf(read.state, { mpc: "v1.signer-prod.testnet", signer: "signer-v12.euthyna-sn-377231.testnet" }).address.length, 42);
    // Without the service: a change of owners, approved by the owner, proved, published.
    const [fresh] = [privateKeyToAccount(generatePrivateKey())];
    const config = { ...read.state.config, owners: [v.owner(v.OWNER_ETHEREUM, owner.address), v.owner(v.OWNER_ETHEREUM, fresh.address)] };
    const action = { ProposeConfig: config };
    const prover = { prove: async () => {
      const next = sh.nextState(read.state, action, { now: BigInt(NOW) });
      return { proof: "p", proofFacts: [], messages: [{ payload: [1n, sh.BATCH_TAG, 1n, 7n, sh.stateCommitment(next), 0n, 0n, 0n, 0n, 0n, 0n, 0n, 0n] }] };
    } };
    const before = t.published.length;
    const out = await run({ adapters: { shielded: t.starknet, prover, starknet: {}, near: {}, evm: {} }, contract: 0x5e1e1dn, hub: 1n, state: read.state, action, owners: [owner], boxKeys: [boxKey.publicKey] });
    assert.ok(out.starknetTransaction);
    assert.equal(t.published.length, before + 1);
    // What was published opens with the owner's key: the change waits for its delay.
    const blob = t.published.at(-1).map(BigInt).slice(13, 13 + Number(BigInt(t.published.at(-1)[12])));
    const next = (await openState({ blob, boxKey })).state;
    assert.equal(next.nonce, 2n);
    assert.equal(next.change, sh.configHash(config));
  } finally {
    t.server.close();
  }
});

test("acting alone keeps every reader of the account by default: the other owners, the service", () => {
  const key = (n) => new Uint8Array(32).fill(n);
  const b64 = (k) => Buffer.from(k).toString("base64");
  const chosen = { extra: { boxKeys: [b64(key(1)), b64(key(2)), b64(key(9))] } };
  const me = { publicKey: key(9) };
  assert.deepEqual(readersFor(chosen, me).map((k) => k[0]), [9, 1, 2]);
  assert.deepEqual(readersFor(chosen, me, "mine").map((k) => k[0]), [9]);
  assert.deepEqual(readersFor(chosen, me, `0x${"07".repeat(32)},${b64(key(1))}`).map((k) => k[0]), [9, 1, 2, 7]);
});

