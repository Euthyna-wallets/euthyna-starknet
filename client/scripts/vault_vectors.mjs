import * as v from "../vault.mjs";
import { shortString } from "starknet";
import { hashMessage } from "viem";
const s = (x) => BigInt(shortString.encodeShortString(x));
const evm = { SignForeign: { walletSecret: s("evm/treasury"), domain: 0n, chain: 8453, payload: "7e621e2084d8ba6d19adda0aefc5c135bf7e5e69d386dd2d24dc2de9322588b7" } };
const sol = { SignForeign: { walletSecret: s("sol/ops"), domain: 1n, chain: "solana", payload: Buffer.from("a Solana message longer than thirty-one bytes!") } };
const call = { Call: [{ to: 0x1234n, selector: 0x99n, calldata: [1n, 2n] }] };
const add = { AddOwner: v.owner(1, 0x19E7E376E7C213B7E7e7e46cc70A5dD086DAff2An) };
for (const a of [evm, sol, call, add, { SetThreshold: 2 }, { ApproveHash: { account: 0x55n, hash: 0x66n } }]) console.log("0x"+v.actionHash(a).toString(16));
const d = v.approvalDigest({ chainId: s("SN_SEPOLIA"), vault: 0x1234n, id: 1n, actionHash: v.actionHash(evm) });
console.log("digest 0x"+d.toString(16), "personal", hashMessage({ raw: v.hex32(d) }));
console.log("solhash 0x"+v.requestPayloadHash(1, Buffer.from("a Solana message longer than thirty-one bytes!")).toString(16));
console.log("wallet_path 0x"+v.walletPath({ vault: 0x1234n, walletSecret: s("evm/ops"), domain: 0n, chain: 8453 }).toString(16));
console.log("wallet_secret 0x"+v.walletSecret({ seed: 0x5eedn, chain: "bitcoin", index: 2 }).toString(16));
const g = await import("../gate.mjs");
const inner = g.roleInner({ publicKey: 0x11n, policyCommitment: 0x22n, walletSecret: 0x33n, roleSecret: 0x44n, epoch: 1n });
console.log("inner 0x"+inner.toString(16), "leaf 0x"+g.roleLeaf(0x1234n, inner).toString(16));
const tree = new g.RoleTree();
tree.set(0, 0xaan); tree.set(1, 0xbbn); tree.set(2, 0xccn);
console.log("root3 0x"+tree.root.toString(16));
tree.set(1, 0n);
console.log("root3 revoked 0x"+tree.root.toString(16));
console.log("note 0x"+g.roleNoteCommitment({ gate: 0x6a7en, roleSecret: 0x44n, epoch: 1n, note: { windowStart: 5n, spent: 6n, salt: 7n } }).toString(16));
console.log("nf 0x"+g.roleNoteNullifier({ gate: 0x6a7en, roleSecret: 0x44n, salt: 7n }).toString(16));
console.log("sig 0x"+g.roleRequestHash({ chainId: s("SN_SEPOLIA"), gate: 0x6a7en, leaf: 0x99n, payloadHash: 0x7e621e2084d8ba6d19adda0aefc5c135bf7e5e69d386dd2d24dc2de9322588b7n }).toString(16));
const sh = await import("../shielded.mjs");
const owners = [v.owner(1, 0x19E7E376E7C213B7E7e7e46cc70A5dD086DAff2An), v.owner(2, 0x55n)];
const config = { owners, threshold: 1, guardians: [v.owner(0, 0x66n)], guardianThreshold: 1, adminDelay: 172800, recoveryDelay: 604800 };
const state = { id: 0x1dn, seed: 0x5eedn, config, nonce: 3, change: 0x77n, changeAfter: 1800000000, recovery: 0x88n, recoveryAfter: 1800000001 };
console.log("sh_state 0x"+sh.stateCommitment(state).toString(16));
console.log("sh_nf 0x"+sh.stateNullifier(state).toString(16), "sh_id 0x"+sh.vaultId(0x5eedn, config).toString(16));
console.log("sh_first 0x"+sh.stateCommitment(sh.firstState({ seed: 0x5eedn, config })).toString(16));
console.log("sh_config 0x"+sh.configHash(config).toString(16), "sh_recovery 0x"+sh.recoveryHash(owners, 1).toString(16));
for (const a of [
  { SignForeign: { walletSecret: 0x11n, domain: 0n, chain: 8453, payload: "7e621e2084d8ba6d19adda0aefc5c135bf7e5e69d386dd2d24dc2de9322588b7" } },
  { RegisterRole: { inner: 0x22n, budgetNote: 0x33n, ownerSalt: 0x44n } },
  { SetRole: { index: 5, ownerSalt: 0x44n, inner: 0n, budgetNote: 0n } },
  { ProposeConfig: config }, { ProposeRecovery: { owners, threshold: 1 } }, { CancelChange: true }, { CancelRecovery: true }, { ApplyConfig: config }, { ApplyRecovery: { owners, threshold: 1 } },
]) console.log("sh_action 0x"+sh.actionHash(a).toString(16));
console.log("sh_digest 0x"+sh.approvalDigest({ chainId: s("SN_SEPOLIA"), contract: 0x1234n, commitment: 0x99n, actionHash: 0xaan }).toString(16));
console.log("sh_tag 0x"+sh.leafOwnerTag(0x5eedn, 0x44n).toString(16));
const perm = { chainId: 8453, target: 0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238n, selector: 0x095ea7b3, maxValue: 0n, conditions: [
  { parent: 0, op: g.OP.AND }, { parent: 0, op: g.OP.EQ, param: 0, value: 0x2222222222222222222222222222222222222222n }, { parent: 0, op: g.OP.ALLOWANCE, param: 1, value: 6n },
] };
const anyFn = { chainId: 8453, target: 0x3333333333333333333333333333333333333333n, call: "any", maxValue: 10n ** 15n };
const ptree = g.permissionTree([perm, anyFn, perm]);
console.log("perm_leaf 0x"+g.permissionLeaf(perm).toString(16), "perm_root 0x"+ptree.root.toString(16), "depth", ptree.depth);
