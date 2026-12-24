// The way out, without Euthyna's service (docs/EXIT.md). An owner reads the account from the chain
// with their own key, approves an action, has it proved by a prover they run (StarkWare's, open
// source), publishes it with their own Starknet account, has it signed by NEAR's MPC network
// through the signer contract (anyone may ask it, with their own NEAR account), and sends the
// transaction. Only the chains, the open prover and NEAR are used: nothing of Euthyna's.
import { hash, num, RpcProvider } from "starknet";
import { createPublicClient, encodeFunctionData, erc20Abi, formatUnits, http, keccak256, parseUnits } from "viem";
import * as box from "../state_box.mjs";
import * as sh from "../shielded.mjs";
import * as v from "../vault.mjs";
import { approvalTypedData } from "../clear_signing.mjs";
import { deriveEthAddress } from "../mpc.mjs";
import { hexToBytes } from "../bytes.mjs";
import { ShieldedService } from "../relayer/shielded_service.mjs";
import { Relayer, evmTxHash } from "../relayer/core.mjs";

const MASK = (1n << 128n) - 1n;
/** A 65-byte Ethereum signature as the vault reads it; `typed`: of the action as typed data. */
export function ethSignatureFelts(signature, { typed = false } = {}) {
  const h = String(signature).replace(/^0x/, "");
  const r = BigInt(`0x${h.slice(0, 64)}`);
  const s = BigInt(`0x${h.slice(64, 128)}`);
  const y = parseInt(h.slice(128, 130), 16);
  return [r & MASK, r >> 128n, s & MASK, s >> 128n, BigInt(y >= 27 ? y - 27 : y), ...(typed ? [1n] : [])];
}

/** The owner's key to open the account's sealed states: from their own signature, as the console
 *  derives it (nothing new to keep). `account`: a viem account. */
export async function ownerBoxKey(account) {
  const signature = await account.signMessage({ message: box.BOX_KEY_MESSAGE });
  return box.boxKeyFromSeed(hexToBytes(keccak256(signature)));
}

/** Every account this box key opens, at its latest state on chain (`StatePublished` events).
 *  `provider`: a starknet.js RpcProvider (or what answers `getEvents` and `callContract`). */
export async function readAccounts({ rpc, provider: given, contract, fromBlock = 0, boxKey }) {
  const provider = given ?? new RpcProvider({ nodeUrl: rpc });
  const key = num.toHex(hash.getSelectorFromName("StatePublished"));
  const events = [];
  let token;
  do {
    const page = await provider.getEvents({ address: contract, keys: [[key]], from_block: { block_number: Number(fromBlock) }, to_block: "latest", chunk_size: 1000, ...(token ? { continuation_token: token } : {}) });
    for (const e of page.events) events.push({ commitment: BigInt(e.keys[1]), blob: e.data.slice(1).map(BigInt) });
    token = page.continuation_token;
  } while (token);
  const view = async (entrypoint, x) => BigInt((await provider.callContract({ contractAddress: contract, entrypoint, calldata: [num.toHex(x)] }))[0]) === 1n;
  return box.syncVault({ events, boxKey, isSpent: (nf) => view("is_spent", nf), isState: (c) => view("is_state", c) });
}

/** Who the next state is sealed for: by default every key the current one is sealed for (the other
 *  owners, the guardians, the service) and mine; `"mine"`: mine alone; `"k1,k2"` (hex or base64):
 *  those too. `chosen`: an account from readAccounts (`extra.boxKeys`: who reads it now). */
export function readersFor(chosen, boxKey, option) {
  const mine = Uint8Array.from(boxKey.publicKey);
  if (option === "mine") return [mine];
  const key = (s) => Uint8Array.from(/^(0x)?[0-9a-fA-F]{64}$/.test(s) ? Buffer.from(s.replace(/^0x/, ""), "hex") : Buffer.from(s, "base64"));
  const given = typeof option === "string" ? option.split(",").map((s) => key(s.trim())).filter((k) => k.length === 32) : [];
  const all = [mine, ...(chosen.extra?.boxKeys ?? []).map(key), ...given];
  return [...new Map(all.map((k) => [Buffer.from(k).toString("hex"), k])).values()];
}

/** The account's EVM wallet (one address on every EVM chain), computed from the MPC network's key. */
export function walletOf(state, { mpc, signer, index = 0 }) {
  const walletSecret = v.walletSecret({ seed: state.seed, chain: 1, index });
  const path = v.walletPath({ vault: state.id, walletSecret, domain: 0n, chain: 1 });
  return { walletSecret, address: deriveEthAddress({ mpc, signer, path: v.derivationPath(path) }) };
}

/** A transfer out of the account's EVM wallet, as an EIP-1559 transaction: ETH, or a token. `amount`:
 *  a decimal, or "all" (ETH: all but the fee at most). */
export async function transferTx({ rpcUrl, chainId, from, to, amount, token = null, decimals = 18 }) {
  const client = createPublicClient({ transport: http(rpcUrl) });
  const [nonce, block, tip] = await Promise.all([client.getTransactionCount({ address: from, blockTag: "pending" }), client.getBlock(), client.request({ method: "eth_maxPriorityFeePerGas" }).then(BigInt).catch(() => 1_000_000n)]);
  const maxFeePerGas = block.baseFeePerGas * 2n + tip;
  if (token) {
    const balance = await client.readContract({ address: token, abi: erc20Abi, functionName: "balanceOf", args: [from] });
    const value = amount === "all" ? balance : parseUnits(String(amount), decimals);
    const data = encodeFunctionData({ abi: erc20Abi, functionName: "transfer", args: [to, value] });
    const gas = ((await client.estimateGas({ account: from, to: token, data })) * 13n) / 10n;
    return { chainId, nonce, to: token, value: 0n, data, gas, maxFeePerGas, maxPriorityFeePerGas: tip, shown: `${formatUnits(value, decimals)} of ${token}` };
  }
  const gas = 21_000n;
  const balance = await client.getBalance({ address: from });
  const value = amount === "all" ? balance - gas * maxFeePerGas : parseUnits(String(amount), 18);
  if (value <= 0n || value + gas * maxFeePerGas > balance) throw new Error(`the wallet holds ${formatUnits(balance, 18)} ETH: not enough for this and its fee`);
  return { chainId, nonce, to, value, data: "0x", gas, maxFeePerGas, maxPriorityFeePerGas: tip, shown: `${formatUnits(value, 18)} ETH` };
}

/**
 * Proposes, approves (each owner key), proves, publishes, has NEAR sign and sends `action` on the
 * account's `state`, with the owner's own means. `adapters`: relayer/adapters.mjs makeAdapters(env)
 * (Starknet account that pays, prover, NEAR account, EVM RPCs). `boxKeys`: the next state is sealed
 * for them (the owners'). -> { starknetTransaction, signed, broadcast }
 */
export async function run({ adapters, contract, hub, state, action, foreign, owners, boxKeys, log = () => {}, everyMs = 3000, tries = 80 }) {
  const relayer = new Relayer({ ...adapters, hub, log });
  const svc = new ShieldedService({ starknet: adapters.shielded, prover: adapters.prover, relayer, contract, recipientsFor: () => boxKeys, background: false, log });
  const { id, digest } = await svc.propose({ state, action, foreign, recipients: boxKeys });
  const typed = approvalTypedData(action, digest);
  for (const account of owners) {
    const signature = await account.signTypedData(typed);
    log(`approved by ${account.address}`);
    await svc.approve(id, { signer: v.owner(v.OWNER_ETHEREUM ?? 1n, account.address), signature: ethSignatureFelts(signature, { typed: true }) });
    if (svc.proposals.get(id).status === "published") break;
  }
  const p = svc.proposals.get(id);
  if (p.status !== "published") throw new Error(`not published: ${p.status} ${p.error ?? ""}`);
  log(`published on Starknet: ${p.transactionHash}`);
  if (!sh.signatureOf(action)) return { starknetTransaction: p.transactionHash };
  relayer.cursor = p.blockNumber;
  for (let i = 0; i < tries; i++) {
    await relayer.poll();
    svc.collect();
    const result = svc.result(id);
    if (result?.broadcast || result?.signature) return { starknetTransaction: p.transactionHash, signed: result.signedTransaction ?? result.signature, broadcast: result.broadcast };
    await new Promise((r) => setTimeout(r, everyMs));
  }
  throw new Error("NEAR has not signed yet: run again later, the request stands on chain");
}

export { evmTxHash };
