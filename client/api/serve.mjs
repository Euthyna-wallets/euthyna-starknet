// The Euthyna service: the API (api/app.mjs), the shielded vaults' prover queue, the members'
// bundler and the relayer (NEAR signatures, broadcasts), in one process.
//
//   STARKNET_RPC=…  STARKNET_KEY_FILE=~/.starknet-credentials/…json  HUB=0x…  SHIELDED_VAULTS=0x…
//   SHARED_GATE=0x…  GATE_FROM_BLOCK=<gate deployment block>  PROVER_URL=http://127.0.0.1:3000
//   NEAR_ACCOUNT=…  NEAR_SIGNER=signer-v8.…  EVM_RPC_<chainId>=https://…  (chains served)
//   STORE_FILE=/var/lib/euthyna/store.json  STORE_KEY=<64 hex>  SESSION_SECRET=<random>
//   SERVICE_BOX_SEED=<64 hex: the service's box key, a recipient of every sealed state>
//   CORS_ORIGIN=https://app.euthyna.io  PORT=8790  SOLANA_CLUSTER=solana-devnet
//   NOAH_API_KEY=… NOAH_API_URL=https://api.sandbox.noah.com/v1 BANK_VERIFICATION=reliance (sandbox)
//   LEGACY_SHIELDED=1 (keep the unauthenticated /v1/shielded routes of the first console)
//   node api/serve.mjs
import { makeAdapters } from "../relayer/adapters.mjs";
import { Bundler } from "../relayer/bundler.mjs";
import { Relayer } from "../relayer/core.mjs";
import { serveRpc } from "../relayer/rpc_router.mjs";
import { createServer } from "../relayer/server.mjs";
import { ShieldedService } from "../relayer/shielded_service.mjs";
import { boxKeyFromSeed } from "../state_box.mjs";
import { createApp } from "./app.mjs";
import { Auth } from "./auth.mjs";
import { chainsFrom } from "./chains.mjs";
import { Events } from "./events.mjs";
import { Intents } from "./intents.mjs";
import { Store } from "./store.mjs";
import { VaultApi } from "./vault_api.mjs";
import { SolanaService } from "./solana.mjs";
import { Noah, VaultBank } from "./bank.mjs";
import { EmailGuardians } from "./email_guardians.mjs";
import { Prices } from "./prices.mjs";
import { poolPrice } from "./swap.mjs";

const env = process.env;
const log = (m) => console.log(new Date().toISOString(), m);
for (const k of ["HUB", "SHIELDED_VAULTS", "SHARED_GATE", "NEAR_ACCOUNT", "NEAR_SIGNER", "STORE_FILE"]) if (!env[k]) throw new Error(`${k} is required`);
if (!env.SESSION_SECRET) log("SESSION_SECRET not set: sessions end at restart");
if (!env.SERVICE_BOX_SEED) log("SERVICE_BOX_SEED not set: the service cannot rebuild vaults from the chain");

/** One at a time: a proof holds ~20 GB; publications share the Starknet account's nonce. */
const serial = (fn) => {
  let chain = Promise.resolve();
  return (...args) => {
    const run = chain.then(() => fn(...args));
    chain = run.catch(() => {});
    return run;
  };
};

// Two Starknet nodes behind one address, for the API and the prover (RPC_URL on the private network).
if (env.STARKNET_RPC_FAST) {
  const { port: rpcPort } = await serveRpc({ fast: env.STARKNET_RPC_FAST, full: env.STARKNET_RPC }, Number(env.RPC_PORT ?? 8791));
  log(`Starknet: reads from ${new URL(env.STARKNET_RPC_FAST).host}, the rest from ${new URL(env.STARKNET_RPC).host}`);
  env.STARKNET_RPC = `http://127.0.0.1:${rpcPort}`;
}
const adapters = await makeAdapters(env);
const prover = { gas: adapters.prover.gas, prove: serial((x) => adapters.prover.prove(x)) };
const publishLane = serial((f) => f());
const shieldedChain = { ...adapters.shielded, publish: (c, p) => publishLane(() => adapters.shielded.publish(c, p)), create: (c, b) => publishLane(() => adapters.shielded.create(c, b)) };
const gateChain = { ...adapters.gate, publish: (c, p) => publishLane(() => adapters.gate.publish(c, p)) };

// Solana: each cluster's RPC (SOLANA_RPC_DEVNET, SOLANA_RPC_MAINNET), Jupiter's API for swaps.
const solanaApi = new SolanaService({ rpc: { ...(env.SOLANA_RPC_DEVNET ? { "solana-devnet": env.SOLANA_RPC_DEVNET } : {}), ...(env.SOLANA_RPC_MAINNET ? { solana: env.SOLANA_RPC_MAINNET } : {}) }, ...(env.JUPITER_API ? { jupiter: env.JUPITER_API } : {}), log });
const relayer = new Relayer({ ...adapters, solana: solanaApi, hub: env.HUB, log });
const store = Store.open({ file: env.STORE_FILE, key: env.STORE_KEY });
const shielded = new ShieldedService({ starknet: shieldedChain, prover, relayer, contract: env.SHIELDED_VAULTS, store: store.kv("shielded"), background: true, log });
const bundler = new Bundler({ prover, starknet: gateChain, gate: env.SHARED_GATE, windowMs: Number(env.BATCH_WINDOW_MS ?? 300), log });
const chains = chainsFrom(env);
const events = new Events({ store, log });
// Starknet wallet owners: their accounts are asked over RPC (SN_SEPOLIA or SN_MAIN, STARKNET_CHAIN).
const starknetWallets = { rpcUrl: env.STARKNET_RPC, chainId: env.STARKNET_CHAIN ?? "SN_SEPOLIA" };
const auth = new Auth({ store, secret: env.SESSION_SECRET, starknet: starknetWallets });
const boxKey = env.SERVICE_BOX_SEED ? await boxKeyFromSeed(Uint8Array.from(Buffer.from(env.SERVICE_BOX_SEED, "hex"))) : null;
// NOAH_API_KEY (+ NOAH_API_URL; BANK_VERIFICATION=reliance in the sandbox): bank accounts.
const bank = env.NOAH_API_KEY ? new VaultBank({ noah: new Noah({ apiUrl: env.NOAH_API_URL ?? "https://api.noah.com/v1", apiKey: env.NOAH_API_KEY }), store, events, returnUrl: env.BANK_RETURN_URL ?? "https://app.euthyna.io/settings/bank", verification: env.BANK_VERIFICATION ?? "hosted" }) : null;
let api;
const intents = new Intents({ chains, payees: (vaultId, id) => api.usablePayee(vaultId, id), payeeAt: (vaultId, a) => api.payeeAt(vaultId, a) });
api = new VaultApi({
  store, events, intents, chains, shielded, relayer, boxKey, bank,
  // What tokens are worth when a role is made: Pragma's oracle, public prices, the chain's pools.
  prices: new Prices({ quote: (asset) => poolPrice(intents, asset), ...(env.STARKNET_MAINNET_RPC ? { starknetRpc: env.STARKNET_MAINNET_RPC } : {}), ...(env.COINGECKO_API_KEY ? { coingecko: { key: env.COINGECKO_API_KEY, plan: env.COINGECKO_PLAN ?? "demo" } } : {}), log }), solana: env.SOLANA_CLUSTER ?? "solana-devnet", solanaApi, starknet: starknetWallets, log,
  wallets: { address: (path, domain) => adapters.near.wallet(path, domain) },
  gate: { address: BigInt(env.SHARED_GATE), chainId: gateChain.chainId, leafIndex: gateChain.leafIndex, roleTree: gateChain.roleTree, blockOf: gateChain.blockOf, submitMany: (build) => bundler.submitMany(build), prices: gateChain.prices, isBudgetNote: gateChain.isBudgetNote, refreshPrices: (rules) => publishLane(() => gateChain.refreshPrices(rules)) },
});
const guardians = new EmailGuardians({ store, events, api, address: env.RECOVERY_ADDRESS ?? "proof@recover.euthyna.io", log });
const handler = createApp({ api, auth, events, guardians, inboundSecret: env.INBOUND_SECRET ?? null, recoveryAddress: env.RECOVERY_ADDRESS ?? "proof@recover.euthyna.io", cors: env.CORS_ORIGIN ?? "*", publicUrl: env.PUBLIC_URL ?? "https://api.euthyna.io" });
const port = Number(env.PORT ?? 8790);
createServer({ relayer, adapters, shielded: env.LEGACY_SHIELDED ? shielded : undefined, api: handler }).listen(port, () => log(`Euthyna API on :${port} (${Object.keys(chains).length} EVM chains, store ${env.STORE_FILE})`));

// Requests from before a restart: the published ones wait for NEAR again, the interrupted ones failed.
await api.resume();
const every = Number(env.POLL_MS ?? 1500);
const loop = async () => {
  try {
    await relayer.poll({ background: true });
    shielded.collect();
    await api.tick();
    await guardians.checkKeys();
  } catch (e) {
    log(`loop: ${e.message}`);
  }
  setTimeout(loop, every);
};
loop();
