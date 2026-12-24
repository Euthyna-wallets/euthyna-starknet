#!/usr/bin/env node
// The way out without Euthyna's service: what an owner runs with their own means (docs/EXIT.md).
//   node exit/cli.mjs state                 the accounts your key opens, read from the chain
//   node exit/cli.mjs send --chain 84532 --to 0x… --amount 0.01|all [--token 0x… --decimals 6] [--vault 0x…] [--readers mine|<keys>] [--dry]
// The next state is sealed for everyone who could read the current one (the other owners, the
// guardians, the service) and for you: `--readers mine` seals it for your key alone (the others,
// the service included, then no longer read the account); `--readers k1,k2` adds box keys.
// Settings, from the environment (or --env file):
//   OWNER_KEY (OWNER_KEYS=k1,k2… for a threshold above one)        your Ethereum owner key(s)
//   STARKNET_RPC, SHIELDED_VAULTS, HUB, FROM_BLOCK                  the chain and the contracts
//   STARKNET_KEY_FILE                                               a Starknet account that pays ({ address, private_key })
//   PROVER_URL                                                      StarkWare's transaction prover, run by you
//   NEAR_ACCOUNT, NEAR_SIGNER, NEAR_MPC, NEAR_RPC                   who asks NEAR's MPC network to sign
//   EVM_RPC_<chain id>                                              the chain the transaction goes to
import fs from "node:fs";
import { privateKeyToAccount } from "viem/accounts";
import * as sh from "../shielded.mjs";
import { makeAdapters } from "../relayer/adapters.mjs";
import { ownerBoxKey, readAccounts, readersFor, run, transferTx, walletOf } from "./exit.mjs";

const argv = process.argv.slice(2);
const flag = (name) => { const i = argv.indexOf(`--${name}`); return i < 0 ? undefined : argv[i + 1] && !argv[i + 1].startsWith("--") ? argv[i + 1] : true; };
if (flag("env")) for (const line of fs.readFileSync(flag("env"), "utf8").split("\n")) { const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*)\s*$/); if (m && process.env[m[1]] === undefined) process.env[m[1]] = m[2].replace(/^"|"$/g, ""); }
const env = process.env;
const need = (k) => { if (!env[k]) throw new Error(`${k} is required (see docs/EXIT.md)`); return env[k]; };
const say = (...x) => console.log(...x);
const log = (m) => console.log(`  ${m}`);

async function accounts(owner) {
  const boxKey = await ownerBoxKey(owner);
  const list = await readAccounts({ rpc: need("STARKNET_RPC"), contract: need("SHIELDED_VAULTS"), fromBlock: Number(env.FROM_BLOCK ?? 0), boxKey });
  return { boxKey, list };
}

async function main() {
  const [command] = argv;
  const keys = (env.OWNER_KEYS ?? env.OWNER_KEY ?? "").split(",").map((k) => k.trim()).filter(Boolean);
  if (!keys.length) throw new Error("OWNER_KEY is required: an owner's Ethereum private key");
  const owners = keys.map((k) => privateKeyToAccount(k));
  const mpc = env.NEAR_MPC ?? "v1.signer-prod.testnet";
  const signer = need("NEAR_SIGNER");
  if (command === "state") {
    const { list } = await accounts(owners[0]);
    if (!list.length) return say("No account opens with this key (its box key was never given: the console, Settings, “Add my key”).");
    for (const { state } of list) {
      const c = state.config;
      say(`Account 0x${BigInt(state.id).toString(16)} · change #${state.nonce}`);
      say(`  owners: ${c.owners.map((o) => `${["?", "Ethereum", "passkey", "email", "Bitcoin", "Starknet", "Solana"][Number(o.kind)] ?? o.kind} 0x${BigInt(o.id).toString(16)}`).join(", ")} · ${c.threshold} to sign`);
      say(`  guardians: ${c.guardians.length ? `${c.guardians.length}, ${c.guardianThreshold} needed` : "none"}`);
      say(`  EVM wallet (computed from NEAR's key): ${walletOf(state, { mpc, signer }).address}`);
      if (BigInt(state.change)) say(`  a change of owners waits until ${new Date(Number(state.changeAfter) * 1000).toISOString()}`);
      if (BigInt(state.recovery)) say(`  a recovery waits until ${new Date(Number(state.recoveryAfter) * 1000).toISOString()}`);
    }
    return;
  }
  if (command === "send") {
    const { boxKey, list } = await accounts(owners[0]);
    const chosen = flag("vault") ? list.find((s) => BigInt(s.state.id) === BigInt(flag("vault"))) : list.length === 1 ? list[0] : null;
    if (!chosen) throw new Error(list.length ? `several accounts: give --vault (${list.map((s) => `0x${BigInt(s.state.id).toString(16)}`).join(", ")})` : "no account opens with this key");
    const state = chosen.state;
    const chainId = Number(flag("chain"));
    if (!chainId) throw new Error("--chain: the EVM chain id");
    const wallet = walletOf(state, { mpc, signer });
    const tx = await transferTx({ rpcUrl: need(`EVM_RPC_${chainId}`), chainId, from: wallet.address, to: flag("to"), amount: flag("amount") ?? "all", token: flag("token") ?? null, decimals: Number(flag("decimals") ?? 18) });
    say(`From ${wallet.address} on chain ${chainId}: ${tx.shown} to ${flag("to")}`);
    const { shown: _s, ...evmTx } = tx;
    const readers = readersFor(chosen, boxKey, flag("readers"));
    say(readers.length === 1 ? "The next state is sealed for your key alone: the other owners and the service no longer read the account." : `The next state is sealed for the ${readers.length} keys that read this one (yours included).`);
    const action = { SignEvm: { walletSecret: wallet.walletSecret, tx: evmTx } };
    if (flag("dry")) return say(`action ${sh.actionHash(action)}: not sent (--dry)`);
    const adapters = await makeAdapters(env);
    const out = await run({ adapters, contract: need("SHIELDED_VAULTS"), hub: need("HUB"), state, action, foreign: { evmTx }, owners, boxKeys: readers, log });
    say(`Starknet: ${out.starknetTransaction}`);
    say(typeof out.broadcast === "string" ? `Sent: ${out.broadcast}` : `Signed, not sent (${JSON.stringify(out.broadcast)}): the signed transaction is ${out.signed}`);
    return;
  }
  say("node exit/cli.mjs state | send --chain <id> --to <0x…> --amount <x|all> [--token <0x…> --decimals <n>] [--vault <0x…>] [--dry] [--env <file>]");
}

main().catch((e) => {
  console.error(`✗ ${e.message}`);
  process.exit(1);
});
