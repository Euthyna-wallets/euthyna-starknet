// The shielded-vault service (client/relayer/shielded_service.mjs) with mocked Starknet and prover.
import { test } from "node:test";
import assert from "node:assert/strict";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { ShieldedService, approversOf, decodeStore, encodeStore } from "../relayer/shielded_service.mjs";
import * as sh from "../shielded.mjs";
import * as v from "../vault.mjs";
import { randomBoxKey } from "../state_box.mjs";

const CONTRACT = 0x5e1e1dn;

const SALT = 0x5a17n;
const NOW = 1_800_000_000n;

function setup() {
  const keys = [generatePrivateKey(), generatePrivateKey(), generatePrivateKey()];
  const owners = keys.map((k) => v.owner(v.OWNER_ETHEREUM, privateKeyToAccount(k).address));
  const state = { idSeed: 0x1dn, config: { owners, threshold: 2, guardians: [], guardianThreshold: 0, adminDelay: 0, recoveryDelay: 0 }, nonce: 0n, pendingKind: 0n, pendingHash: 0n, pendingAfter: 0n, salt: 1n };
  const published = [];
  const starknet = {
    chainId: async () => 0x534e5f5345504f4c4941n,
    provingBlock: async () => 100,
    blockTimestamp: async () => NOW,
    async publish(calldata, proof) {
      published.push({ calldata, proof });
      return { transactionHash: `0x${published.length}`, blockNumber: 101 };
    },
  };
  const proofs = [];
  const prover = {
    async prove({ virtualTx }) {
      proofs.push(virtualTx);
      // The contract would publish the next state's commitment: the mock rebuilds it.
      const next = sh.nextState(service.current.state, service.current.action, { newSalt: SALT, now: NOW });
      const payload = [1n, sh.BATCH_TAG, 1n, 7n, sh.stateCommitment(next), 0n, 0n, 0n, 0n, 0n, 0n, 0n, 0n];
      return { proof: "p", proofFacts: [], messages: [{ payload }] };
    },
  };
  const service = new ShieldedService({ starknet, prover, contract: CONTRACT, salt: () => SALT });
  const orig = service.execute.bind(service);
  service.execute = (id) => {
    service.current = service.proposals.get(String(id));
    return orig(id);
  };
  return { keys, owners, state, service, published, proofs };
}

const approval = async (key, digest) => {
  const account = privateKeyToAccount(key);
  return { signer: { kind: v.OWNER_ETHEREUM, id: account.address }, signature: v.ethSignatureFelts(await v.ethApproval({ account, digest: BigInt(digest) })) };
};

test("two of three owners approve: proved, published, next state sealed for the owners", async () => {
  const { keys, state, service, published, proofs } = setup();
  const box = await randomBoxKey();
  const action = { SignForeign: { walletSecret: 5n, domain: 0n, chain: 8453, payload: "11".repeat(32) } };
  const { id, digest, threshold } = await service.propose({ state, action, recipients: [box.publicKey] });
  assert.equal(threshold, 2);
  assert.equal(BigInt(digest), sh.approvalDigest({ chainId: 0x534e5f5345504f4c4941n, contract: CONTRACT, commitment: sh.stateCommitment(state), actionHash: sh.actionHash(action) }));
  const first = await service.approve(id, await approval(keys[0], digest));
  assert.deepEqual([first.approvals, first.status], [1, "pending"]);
  assert.equal(proofs.length, 0);
  await assert.rejects(service.approve(id, await approval(keys[0], digest)), /already approved/);
  const second = await service.approve(id, await approval(keys[2], digest));
  assert.equal(second.status, "published");
  assert.equal(published.length, 1);
  const p = service.get(id);
  assert.equal(p.next, sh.stateCommitment(sh.nextState(state, action, { newSalt: SALT, now: NOW })));
  assert.equal(p.state, undefined); // the state is not served back
});

test("refuses a stranger, a forged signature, and picks guardians for a recovery", async () => {
  const { keys, state, service } = setup();
  const box = await randomBoxKey();
  const { id, digest } = await service.propose({ state, action: { CancelPending: true }, recipients: [box.publicKey] });
  await assert.rejects(service.approve(id, await approval(generatePrivateKey(), digest)), /not one of the owners/);
  const forged = await approval(keys[1], 123n);
  await assert.rejects(service.approve(id, forged), /another key/);
  const g = { ...state, config: { ...state.config, guardians: [v.owner(v.OWNER_ETHEREUM, privateKeyToAccount(keys[2]).address)], guardianThreshold: 1, recoveryDelay: 86400 } };
  assert.deepEqual(approversOf(g, { ProposeRecovery: { owners: [], threshold: 1 } }).threshold, 1);
  assert.equal(approversOf(g, { ProposeRecovery: { owners: [], threshold: 1 } }).who, "guardians");
  await assert.rejects(service.propose({ state, action: { CancelPending: true }, recipients: [] }), /recipients/);
});

test("proposals survive a restart; a failed one runs again on retry", async () => {
  const { keys, state, service } = setup();
  let saved = null;
  service.store = { load: () => saved, save: (text) => (saved = text) };
  const box = await randomBoxKey();
  const action = { SignForeign: { walletSecret: 5n, domain: 0n, chain: 8453, payload: "22".repeat(32) } };
  const { id, digest } = await service.propose({ state, action, recipients: [box.publicKey] });
  await service.approve(id, await approval(keys[0], digest));
  // The prover dies at the threshold.
  const prove = service.prover.prove;
  service.prover.prove = async () => { throw new Error("prover restarted"); };
  await assert.rejects(service.approve(id, await approval(keys[1], digest)), /prover restarted/);
  assert.equal(service.get(id).status, "failed");
  // Restart: the proposal, its approvals and its recipients' box keys are back.
  const again = new ShieldedService({ starknet: service.starknet, prover: { prove }, contract: CONTRACT, salt: () => SALT, store: service.store });
  const p = again.proposals.get(id);
  assert.equal(p.approvals.length, 2);
  assert.deepEqual(p.recipients[0], box.publicKey);
  assert.equal(p.state.idSeed, state.idSeed);
  const orig = again.execute.bind(again);
  again.execute = (x) => { service.current = again.proposals.get(String(x)); return orig(x); };
  assert.equal((await again.retry(id)).status, "published");
  assert.equal(decodeStore(encodeStore({ a: 1n, b: new Uint8Array([1, 2]) })).a, 1n);
  // Listed by vault, whatever its state since.
  assert.equal(again.listVault(sh.vaultId(state.idSeed)).length, 1);
  assert.equal(again.listVault(123n).length, 0);
});
