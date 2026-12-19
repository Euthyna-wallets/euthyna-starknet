// The phase-2/4 attack against live data: every public felt of the deployment (hub, shared gate and
// shielded vaults events, and the calldata of every transaction that emitted them) is searched for
// what must stay private: vaults, role keys, leaves, policy commitments, secrets, owners, the
// shielded vault's id and seed.
//   node scripts/attack_live.mjs
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { RpcProvider, hash, num } from "starknet";
import { privateKeyToAccount } from "viem/accounts";
import * as g from "../gate.mjs";
import * as sh from "../shielded.mjs";

const state = JSON.parse(fs.readFileSync(path.join(os.homedir(), ".starknet-credentials", "sepolia-euthyna.json"), "utf8"), (_, x) => (typeof x === "string" && /^-?\d+n$/.test(x) ? BigInt(x.slice(0, -1)) : x));
const provider = new RpcProvider({ nodeUrl: process.env.STARKNET_RPC ?? "https://api.zan.top/public/starknet-sepolia/rpc/v0_10" });
const b3 = state.bundler;
const sv = state.shielded;

const secrets = new Map();
const add = (label, x) => x !== undefined && x !== null && BigInt(x) > 0xffffn && secrets.set(BigInt(x), label);
add("public vault (role owner)", b3.vault);
for (const [k, r] of (b3.roles ?? []).entries()) {
  add(`role ${k} key`, r.publicKey);
  add(`role ${k} leaf`, r.leaf);
  add(`role ${k} inner`, r.inner);
  add(`role ${k} policy commitment`, g.policyCommitment(r.policy));
  add(`role ${k} role secret`, r.roleSecret);
  add(`role ${k} wallet secret`, r.walletSecret);
}
if (sv) {
  add("shielded id seed", sv.state.idSeed);
  add("shielded vault id", sh.vaultId(sv.state.idSeed));
  add("shielded wallet secret", sv.walletSecret);
  for (const [k, key] of sv.keys.entries()) add(`shielded owner ${k}`, privateKeyToAccount(key).address);
}

const latest = await provider.getBlockNumber();
const from = Number(process.env.FROM_BLOCK ?? latest - 20000);
const felts = [];
const txs = new Set();
for (const address of [b3.hub, b3.gate, b3.shielded].filter(Boolean)) {
  let token;
  do {
    const page = await provider.getEvents({ address: num.toHex(address), from_block: { block_number: from }, to_block: "latest", keys: [], chunk_size: 1000, continuation_token: token });
    for (const e of page.events) {
      felts.push(...e.keys, ...e.data);
      txs.add(e.transaction_hash);
    }
    token = page.continuation_token;
  } while (token);
}
// Registrations are public by design (the vault calls register_role and its leaf is published,
// hiding the role); publications (payments, shielded actions) must hold none of the private values.
const PUBLISH = [hash.getSelectorFromName("publish_batch"), hash.getSelectorFromName("create")].map(BigInt);
const eventsByTx = new Map();
let token2;
const publications = [];
const registrations = [];
for (const t of txs) {
  const tx = await provider.getTransactionByHash(t);
  const receipt = await provider.getTransactionReceipt(t);
  const data = [...(tx.calldata ?? []), ...(tx.proof_facts ?? []), ...receipt.events.flatMap((e) => [...e.keys, ...e.data])];
  (tx.calldata ?? []).some((x) => PUBLISH.includes(BigInt(x))) ? publications.push(data) : registrations.push(data);
}
const scan = (list) => [...new Set(list.flat().map((f) => secrets.get(BigInt(f))).filter(Boolean))];
const inPublications = scan(publications);
console.log(`${txs.size} transactions (${publications.length} publications), ${secrets.size} private values checked`);
console.log("seen in role registrations (by design: the vault registers, the leaf hides the role):", scan(registrations).join(", ") || "none");
console.log(inPublications.length ? `LEAKS in publications: ${inPublications.join(", ")}` : "publications: no private value found");
process.exit(inPublications.length ? 1 : 0);
