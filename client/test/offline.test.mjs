// Offline tests: encoders match the Cairo vectors (cairo/tests/test_client_vectors.cairo), budget
// state machine matches `next_budget_note`, amount splitting.
import { test } from "node:test";
import assert from "node:assert/strict";
import { hash, shortString } from "starknet";
import * as g from "../gate.mjs";
import { splitAmount } from "../route.mjs";
import * as v from "../vault.mjs";
import * as pk from "../passkey.mjs";
import crypto from "node:crypto";
import { privateKeyToAccount } from "viem/accounts";
import { hashMessage, recoverAddress } from "viem";
import { policy, tx } from "../scripts/vectors.mjs";

const s = (x) => BigInt(shortString.encodeShortString(x));
const USDC = 1_000_000n;
const OWNERS_HASH = 0xe39169f0e46e8b0661213cb4d8e437e7d15d0f64b2cfb193901868ca3e4d7en; // = Cairo owners_hash([CAROL], 1)

test("policy, tx, request and budget hashes match Cairo", () => {
  assert.equal(g.policyCommitment(policy), 0x33bad2b3b92eb68b627ab20366b44e75fdd69fd1cbf84d8af7f336fdb92084bn);
  assert.equal(BigInt(hash.computePoseidonHashOnElements(g.encodeTx(tx))), 0x20a81025e40f645e8a1a654396bc14d21f96dbe750336e19b0d49466a49ade6n);
  assert.equal(g.ethSigningHash(tx), 0x7e621e2084d8ba6d19adda0aefc5c135bf7e5e69d386dd2d24dc2de9322588b7n);
  const agentId = s("agent-treasury-1");
  assert.equal(
    g.agentRequestHash({ chainId: s("TEST"), gate: 0x1234n, agentId, payloadHash: g.ethSigningHash(tx) }),
    0x6509ce384867dba9d290b7b12a1f7699df32c407024bebd4f180e5c9f51996dn,
  );
  const note = { windowStart: 1_800_000_000n, spent: 6n * USDC, salt: s("s1") };
  assert.equal(g.budgetNoteCommitment({ gate: 0x1234n, agentId, note }), 0x6f35856cf5cbad694c8a700405ec52e42dfc01f83abf779acc8f29f75de6f51n);
  assert.equal(g.budgetNullifier({ gate: 0x1234n, agentId, salt: s("s1") }), 0x37474a84960648adb6d0ab95aac1f00f900ebd514bce968bf362c3e8281aef1n);
});

test("budget note rolls over and refuses overspending", () => {
  const day = 86400n;
  const limit = 15n * USDC;
  const t0 = 1_800_000_000n;
  let note = { windowStart: 0n, spent: 0n, salt: 1n }; // initial note: opens a window on first use
  note = g.nextBudgetNote({ note, period: day, limit, amount: 6n * USDC, now: t0, newSalt: 2n });
  assert.deepEqual(note, { windowStart: t0, spent: 6n * USDC, salt: 2n });
  note = g.nextBudgetNote({ note, period: day, limit, amount: 6n * USDC, now: t0 + 60n, newSalt: 3n });
  assert.equal(note.spent, 12n * USDC);
  assert.throws(() => g.nextBudgetNote({ note, period: day, limit, amount: 6n * USDC, now: t0 + 120n, newSalt: 4n }), /budget exceeded/);
  note = g.nextBudgetNote({ note, period: day, limit, amount: 6n * USDC, now: t0 + day, newSalt: 4n });
  assert.deepEqual(note, { windowStart: t0 + day, spent: 6n * USDC, salt: 4n });
});

test("authorize calldata layout: agent, tx, policy, witness, blocks, signature", () => {
  const { calldata } = g.authorizeCalldata({
    chainId: s("TEST"),
    gate: 0x1234n,
    agentId: 7n,
    tx,
    policy,
    budget: { note: { windowStart: 1n, spent: 2n, salt: 3n }, newSalt: 4n },
    stateBlocks: [21_000_000n],
    agentPrivateKey: "0x1234567",
  });
  const head = 1 + g.encodeTx(tx).length + g.encodePolicy(policy).length;
  assert.deepEqual(calldata.slice(head, head + 5), [1n, 2n, 0n, 3n, 4n]);
  assert.deepEqual(calldata.slice(head + 5, head + 8), [1n, 21_000_000n, 0n]);
  assert.equal(calldata.length, head + 10);
});

test("split amounts are uneven and sum up", () => {
  const parts = splitAmount(1_000_000n, 3, () => 0.37);
  assert.equal(parts.reduce((a, b) => a + b, 0n), 1_000_000n);
  const random = splitAmount(1_000_000n, 4);
  assert.equal(random.length, 4);
  assert.equal(random.reduce((a, b) => a + b, 0n), 1_000_000n);
});

test("vault encoders match Cairo (cairo/tests/test_client_vectors.cairo)", () => {
  const evm = { SignForeign: { walletSecret: s("evm/treasury"), domain: 0n, chain: 8453, payload: "7e621e2084d8ba6d19adda0aefc5c135bf7e5e69d386dd2d24dc2de9322588b7" } };
  const solMessage = Buffer.from("a Solana message longer than thirty-one bytes!");
  const expected = [
    [evm, 0x16efbff6d63a10ce1db883782191b842c727c52ef3bed9804071b6314a969d8n],
    [{ SignForeign: { walletSecret: s("sol/ops"), domain: 1n, chain: "solana", payload: solMessage } }, 0x11ef96a2f38abc42406c38d44a4239a50e51d86d0458b98df2f71d45be16e0cn],
    [{ Call: [{ to: 0x1234n, selector: 0x99n, calldata: [1n, 2n] }] }, 0x5461e1c4435b7bc620c847bf1ecd762d5ca3f4c176580aa8b4e86568a3abdcdn],
    [{ AddOwner: v.owner(1, 0x19E7E376E7C213B7E7e7e46cc70A5dD086DAff2An) }, 0x29e6615894e73e47f3e71bcceae931ab3712c745d9593f7e33819359613a3d7n],
    [{ SetThreshold: 2 }, 0x5f4f7d2cce4ac473d815ab03b707b1bb79cb4fdf0ef1b10eb30cb9fc05ab361n],
    [{ ApproveHash: { account: 0x55n, hash: 0x66n } }, 0x2ae3764bcb0cf655ae81d088584dc7a9fb30b7115c9c1e4508f14be32692f75n],
  ];
  for (const [action, h] of expected) assert.equal(v.actionHash(action), h);
  const digest = v.approvalDigest({ chainId: s("SN_SEPOLIA"), vault: 0x1234n, id: 1n, actionHash: v.actionHash(evm) });
  assert.equal(digest, 0x5cad1a25179688f23de519dee62bf84fbe5633c495ec2ea553a157c8b06a0e8n);
  assert.equal(BigInt(hashMessage({ raw: v.hex32(digest) })), 0xcf887172d59c4176d6c2516f59602d2b26c1cf9b65a60e1912e6dfeba73d05b6n);
  assert.equal(v.requestPayloadHash(1, solMessage), 0xeb855726c082a4171abb22be50405b4e7b0efe3c6e1be081ee3b4c208c2eb138n);
  assert.throws(() => v.requestPayloadHash(0, "1234"), /32 bytes/);
});

test("Ethereum owner approval recovers to the owner (personal_sign)", async () => {
  const owner = privateKeyToAccount(`0x${"11".repeat(32)}`);
  const digest = 0x47177980c2f2251c0524efb6939dd7ccba1726e9a115399a5d36ae71ab9aab0n;
  const { r, s: sig, yParity } = await v.ethApproval({ account: owner, digest });
  const recovered = await recoverAddress({ hash: hashMessage({ raw: v.hex32(digest) }), signature: { r: v.hex32(r), s: v.hex32(sig), yParity: yParity ? 1 : 0 } });
  assert.equal(recovered, owner.address);
  const calldata = v.approveWithSignatureCalldata({ id: 1n, signer: v.owner(v.OWNER_ETHEREUM, owner.address), signature: v.ethSignatureFelts({ r, s: sig, yParity }) });
  assert.equal(calldata.length, 9);
  assert.equal((calldata[5] << 128n) | calldata[4], r);
});

test("wallet derivation path matches the NEAR signer arm format", () => {
  assert.equal(v.derivationPath(0x70617468n), `euthyna/${"0".repeat(56)}70617468`);
  assert.equal(v.base58Encode(Buffer.from([0, 0, 1])), "112");
});

test("recovery hashes match Cairo", () => {
  const carol = v.owner(v.OWNER_STARKNET, s("CAROL"));
  const h = v.ownersHash([carol], 1);
  assert.equal(h, OWNERS_HASH);
  assert.equal(v.encodeConfig({ owners: [carol], threshold: 1 }).length, 8);
});

test("passkey assertion: id, layout and P-256 signature (Cairo checks the same vector)", () => {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  const jwk = publicKey.export({ format: "jwk" });
  const x = BigInt(`0x${Buffer.from(jwk.x, "base64url").toString("hex")}`);
  const y = BigInt(`0x${Buffer.from(jwk.y, "base64url").toString("hex")}`);
  const digest = 0x47177980c2f2251c0524efb6939dd7ccba1726e9a115399a5d36ae71ab9aab0n;
  const a = pk.webauthnAssertion({ challenge: digest, rpId: "euthyna.app", origin: "https://euthyna.app", x, y, sign: (d) => crypto.sign("sha256", d, { key: privateKey, dsaEncoding: "ieee-p1363" }) });
  assert.match(a.clientDataJSON.toString(), /"challenge":"BHF3mAwvIlHAUk77aTndfMuhcm6aEVOZpdNq5xq5qrA"/);
  const signed = Buffer.concat([a.authenticatorData, crypto.createHash("sha256").update(a.clientDataJSON).digest()]);
  const sig = Buffer.from(a.r.toString(16).padStart(64, "0") + a.s.toString(16).padStart(64, "0"), "hex");
  assert.ok(crypto.verify("sha256", signed, { key: publicKey, dsaEncoding: "ieee-p1363" }, sig));
  const felts = pk.encodeWebauthnSignature(a);
  assert.equal(felts.length, 8 + v.encodeByteArray(a.authenticatorData).length + v.encodeByteArray(a.clientDataJSON).length);
  assert.notEqual(pk.passkeyId(x, y), 0n);
});

test("wallets, role leaves and the role tree match Cairo (cairo/tests/test_client_vectors.cairo)", () => {
  assert.equal(v.walletPath({ vault: 0x1234n, walletSecret: s("evm/ops"), domain: 0n, chain: 8453 }), 0x7c9ca654b7269ce845d0c9e9a4e4529fb3afe3b2b6baf599a520a20a9cdea08n);
  assert.equal(v.walletSecret({ seed: 0x5eedn, chain: "bitcoin", index: 2 }), 0x4234223623382fb3b5e1ee1e6d7332d6e1edae2d9122c0eff4c92139bedb0e1n);
  const inner = g.roleInner({ publicKey: 0x11n, policyCommitment: 0x22n, walletSecret: 0x33n, roleSecret: 0x44n, epoch: 1n });
  assert.equal(inner, 0x6828e9ef2680f78f0ea369e6507e525332e97f7719efa2538804abc66cd1d18n);
  assert.equal(g.roleLeaf(0x1234n, inner), 0x23f130cc1302c541059dc7834a287140f1a95c300c813bd37ba77f7486f4042n);
  const tree = new g.RoleTree();
  tree.set(0, 0xaan); tree.set(1, 0xbbn); tree.set(2, 0xccn);
  assert.equal(tree.root, 0x2242a72837655c8d400ba0188b5003a4b3974ccbfd82741bf3ecba242fb2f4cn);
  assert.equal(g.merkleRoot(0xccn, 2, tree.siblings(2)), tree.root);
  tree.set(1, 0n);
  assert.equal(tree.root, 0x6b683f12f26a0e38eeefd34b2766c58772e63a11ec53ab1971dc01c6e9bc15n);
  assert.equal(g.RoleTree.fromEvents([{ index: 0, leaf: 0xaan }, { index: 1, leaf: 0xbbn }, { index: 2, leaf: 0xccn }, { index: 1, leaf: 0n }]).root, tree.root);
});

test("wallets: one path per wallet, curve and chain; nothing readable in it", () => {
  const seed = v.randomWalletSeed();
  const vault = 0x1234n;
  const paths = ["bitcoin", "solana", 8453, 42161].flatMap((chain) =>
    [0, 1].map((index) => v.walletPath({ vault, walletSecret: v.walletSecret({ seed, chain, index }), chain })),
  );
  assert.equal(new Set(paths).size, paths.length);
  // The same secret on another chain or curve, or in another vault, is another wallet.
  const secret = v.walletSecret({ seed, chain: 8453 });
  const base = v.walletPath({ vault, walletSecret: secret, domain: 0n, chain: 8453 });
  assert.notEqual(base, v.walletPath({ vault, walletSecret: secret, domain: 0n, chain: "bitcoin" }));
  assert.notEqual(base, v.walletPath({ vault, walletSecret: secret, domain: 1n, chain: 8453 }));
  assert.notEqual(base, v.walletPath({ vault: 0x9999n, walletSecret: secret, domain: 0n, chain: 8453 }));
  assert.equal(v.derivationPath(0xabn), `euthyna/${"0".repeat(62)}ab`);
  // Chains: EVM ids as numbers, the others as short strings; a request without chain is refused.
  assert.equal(v.chainTag(8453), 8453n);
  assert.equal(v.chainTag("0x2105"), 8453n);
  assert.equal(v.chainTag("bitcoin"), BigInt(s("bitcoin")));
  assert.throws(() => v.chainTag(undefined), /names its chain/);
  assert.equal(v.domainOf("solana-devnet"), v.DOMAIN_ED25519);
  assert.equal(v.domainOf("bitcoin"), v.DOMAIN_SECP256K1);
  assert.throws(() => v.actionHash({ SignForeign: { walletSecret: 1n, domain: 0n, payload: "00".repeat(32) } }), /names its chain/);
});
