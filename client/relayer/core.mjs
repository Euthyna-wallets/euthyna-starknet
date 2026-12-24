// Euthyna relayer: the only component that pays gas (Starknet, NEAR, destination chains).
// Owners and agents only sign messages; the relayer cannot do anything they did not sign:
// - Starknet: it submits signed proposals / approvals and executes approved actions (the vault
//   checks every signature and the threshold);
// - NEAR: it relays `SignRequested` events to the keyless signer arm (the MPC network verifies the
//   event on Starknet before signing);
// - destination chains: it assembles the signed transaction and broadcasts it.
// Adapters (Starknet, NEAR, EVM) are injected so the logic is tested offline.
import { hash } from "starknet";
import { keccak256, recoverAddress, serializeTransaction } from "viem";
import { buildSignPayload } from "../payload.mjs";
import * as v from "../vault.mjs";
import { isUniform } from "../privacy.mjs";
import { assembleBitcoinTx, bip143Sighashes, bitcoinTxid } from "../role_payloads.mjs";

const PROPOSED = BigInt(hash.getSelectorFromName("Proposed"));
const SIGN_REQUESTED = BigInt(hash.getSelectorFromName("SignRequested"));
const SIGN_REQUESTED_FINAL = BigInt(hash.getSelectorFromName("SignRequestedFinal"));
const hex = (x) => `0x${BigInt(x).toString(16)}`;

/** JSON (strings) -> vault action with bigints. */
export function parseAction(json) {
  const [[name, value]] = Object.entries(json);
  const big = (x) => BigInt(x);
  switch (name) {
    case "SignForeign":
      return { SignForeign: { walletSecret: big(value.walletSecret), domain: big(value.domain), chain: v.chainTag(value.chain), payload: String(value.payload).replace(/^0x/, "") } };
    case "Call":
      return { Call: value.map((c) => ({ to: big(c.to), selector: big(c.selector), calldata: c.calldata.map(big) })) };
    case "ApproveHash":
      return { ApproveHash: { account: big(value.account), hash: big(value.hash) } };
    case "AddOwner":
    case "RemoveOwner":
    case "AddGuardian":
    case "RemoveGuardian":
      return { [name]: v.owner(value.kind, value.id) };
    default:
      return { [name]: big(value) };
  }
}

export const parseEvmTx = (json) =>
  JSON.parse(typeof json === "string" ? json : JSON.stringify(json), (k, val) =>
    ["maxPriorityFeePerGas", "maxFeePerGas", "gas", "value"].includes(k) ? BigInt(val) : val,
  );

export const evmTxHash = (tx) => BigInt(keccak256(serializeTransaction({ type: "eip1559", accessList: [], ...tx })));

/** A signature request: one wallet path, one curve, one hash (the hub refuses it twice). */
export const requestKey = ({ path, domain, payloadHash }) =>
  [path, domain, payloadHash].map((x) => BigInt(x).toString(16)).join(":");

/** `SignRequested` event: keys = [selector, path], data = [domain, hash.low, hash.high]. */
export const parseSignRequested = (event) => ({
  path: BigInt(event.keys[1]),
  domain: BigInt(event.data[0]),
  payloadHash: (BigInt(event.data[2]) << 128n) | BigInt(event.data[1]),
});

export class Relayer {
  /**
   * @param starknet { invoke(calls) -> {transactionHash, receipt}, receipt(txHash), events({ address, keys, fromBlock }) -> { events, lastBlock }, finality(txHash) -> "ACCEPTED_ON_L2" | "ACCEPTED_ON_L1", rpcUrl }
   * @param near { sign(signPayload, messageHex|null) -> MPC signature, wallet(path, domain) -> { address } }
   * @param evm { broadcast(chainId, rawTx) -> txHash | null } (null: no RPC for that chain)
   */
  /** `broadcastDelayMs()`: wait before each broadcast (phase 3: a random delay, so the time a
   *  transaction appears does not point at the Starknet publication that authorized it). */
  /** `solana`: { send(cluster, signatures, messageHex) -> signature } (api/solana.mjs). */
  constructor({ starknet, near, evm, bitcoin, solana = null, hub, buildPayload = buildSignPayload, log = () => {}, broadcastDelayMs = () => 0, sleep = (ms) => new Promise((r) => setTimeout(r, ms)), requireUniform = false }) {
    Object.assign(this, { starknet, near, evm, bitcoin, solana, hub: BigInt(hub), buildPayload, log, broadcastDelayMs, sleep, requireUniform });
    this.pending = new Map(); // requestKey -> { foreign, resolve }
    this.done = new Map(); // requestKey -> result
    this.cursor = null;
    this.awaitingL1 = new Map(); // requestKey -> transaction hash of a `SignRequestedFinal`
  }

  /** Signed proposal (gasless owner) or, without signature, a proposal by the relayer account
   *  itself (only when the relayer is an owner, e.g. on test networks). */
  async propose({ vault, action, signer, signature }) {
    const actionHash = v.actionHash(action);
    const calls = signer
      ? [{ contractAddress: vault, entrypoint: "propose_with_signature", calldata: [actionHash, ...v.approveWithSignatureCalldata({ id: 0, signer, signature }).slice(1)] }]
      : [{ contractAddress: vault, entrypoint: "propose", calldata: [actionHash] }];
    const { transactionHash, receipt } = await this.starknet.invoke(calls);
    const event = receipt.events.find((e) => BigInt(e.from_address) === BigInt(vault) && BigInt(e.keys[0]) === PROPOSED);
    if (!event) throw new Error("no Proposed event");
    return { transactionHash, id: BigInt(event.keys[1]), actionHash };
  }

  async approve({ vault, id, signer, signature }) {
    const { transactionHash } = await this.starknet.invoke([
      { contractAddress: vault, entrypoint: "approve_with_signature", calldata: v.approveWithSignatureCalldata({ id, signer, signature }) },
    ]);
    return { transactionHash };
  }

  /** Executes an approved proposal. For `SignForeign`, `foreign` carries what is signed
   *  (`{ evmTx }` or `{ solanaMessage }`); the relayer checks it is exactly the payload the owners
   *  approved, gets the MPC signature and returns (and broadcasts) the signed transaction. */
  async execute({ vault, id, action, foreign }) {
    let expected = null;
    if (action.SignForeign) {
      const { walletSecret, domain, chain, payload } = action.SignForeign;
      const path = v.walletPath({ vault, walletSecret, domain, chain });
      expected = { path, domain, payloadHash: v.requestPayloadHash(domain, payload) };
      this.checkForeign(expected, foreign);
    }
    const { transactionHash } = await this.starknet.invoke([
      { contractAddress: vault, entrypoint: "execute", calldata: v.executeCalldata(id, action) },
    ]);
    if (!expected) return { transactionHash };
    const signed = await this.fulfill({ ...expected, foreign }, transactionHash);
    return { transactionHash, ...signed };
  }

  checkForeign({ domain, payloadHash }, foreign) {
    if (BigInt(domain) === v.DOMAIN_SECP256K1) {
      if (!foreign?.evmTx) throw new Error("evmTx required for a secp256k1 request");
      if (this.requireUniform && !isUniform(foreign.evmTx)) throw new Error("transaction parameters are not uniform (privacy.mjs uniformEvmTx)");
      if (evmTxHash(foreign.evmTx) !== BigInt(payloadHash)) throw new Error("evmTx does not match the approved hash");
    } else {
      if (!foreign?.solanaMessage) throw new Error("solanaMessage required for an ed25519 request");
      if (v.requestPayloadHash(1, foreign.solanaMessage) !== BigInt(payloadHash)) throw new Error("message does not match the approved hash");
    }
  }

  /** Role requests (gate `publish`): the role registers what it wants signed, the watcher
   *  fulfills it when the hub emits the matching `SignRequested`. `path` is the role's wallet on
   *  the transaction's chain (`walletPath`). */
  /** `after`: the key of the request whose transaction must be broadcast before this one (the next
   *  nonce of the same wallet): they are signed together, sent in order. */
  expect({ path, domain = 0n, foreign, after }) {
    if (this.requireUniform && BigInt(domain) === 0n && !isUniform(foreign.evmTx)) throw new Error("transaction parameters are not uniform (privacy.mjs uniformEvmTx)");
    const payloadHash = BigInt(domain) === 0n ? evmTxHash(foreign.evmTx) : v.requestPayloadHash(1, foreign.solanaMessage);
    const request = { path: BigInt(path), domain: BigInt(domain), payloadHash };
    const key = requestKey(request);
    this.pending.set(key, { ...request, foreign, ...(after ? { after } : {}) });
    return { key, payloadHash };
  }

  /** A signature only (EIP-712 typed data, personal message): `hash` is the digest the role's
   *  request named; the result carries the 65-byte signature. */
  expectSignature({ path, hash }) {
    const request = { path: BigInt(path), domain: 0n, payloadHash: BigInt(hash), kind: "signature" };
    const key = requestKey(request);
    this.pending.set(key, request);
    return { key };
  }

  /** A Bitcoin transaction (`role_payloads.mjs` bitcoin payload): one signature per input; once
   *  all are in, the relayer assembles the segwit transaction and broadcasts it
   *  (`bitcoin.broadcast(network, rawHex)`). */
  expectBitcoin({ path, payload }) {
    const hashes = bip143Sighashes(payload, payload.pubkeyHash);
    const group = { payload, signatures: Array(hashes.length).fill(null), path: BigInt(path) };
    const keys = hashes.map((h, input) => {
      const request = { path: BigInt(path), domain: 0n, payloadHash: h, kind: "bitcoin", group, input };
      const key = requestKey(request);
      this.pending.set(key, request);
      return key;
    });
    return { keys, txid: bitcoinTxid(payload) };
  }

  /** A padding entry of a batch (bundler `onDummies`): signed on NEAR like a payment, so NEAR
   *  traffic does not tell dummies apart; never broadcast. */
  expectDummy({ path, payloadHash }) {
    const request = { path: BigInt(path), domain: 0n, payloadHash: BigInt(payloadHash), dummy: true };
    const key = requestKey(request);
    this.pending.set(key, request);
    return { key };
  }

  /** One polling round over `SignRequested` events of the hub: every request found is signed at
   *  once, in parallel. `background`: do not wait for the signatures (the service polls on). */
  async poll({ background = false } = {}) {
    const jobs = [];
    const start = (...args) => {
      const [key] = args;
      this.signing ??= new Set();
      if (this.signing.has(key)) return;
      this.signing.add(key);
      jobs.push(this.tryFulfill(...args).finally(() => this.signing.delete(key)));
    };
    await this.pollOnce(start);
    if (!background) await Promise.all(jobs);
  }

  async pollOnce(start) {
    const { events, lastBlock } = await this.starknet.events({ address: this.hub, keys: [[hex(SIGN_REQUESTED), hex(SIGN_REQUESTED_FINAL)]], fromBlock: this.cursor });
    for (const event of events) {
      const key = requestKey(parseSignRequested(event));
      const pending = this.pending.get(key);
      if (!pending || this.done.has(key)) continue;
      if (BigInt(event.keys[0]) === SIGN_REQUESTED_FINAL) {
        // Large payment: the NEAR arm signs it only once its block is accepted on L1.
        pending.final = true;
        this.awaitingL1.set(key, event.transaction_hash);
        continue;
      }
      start(key, pending, event.transaction_hash);
    }
    for (const [key, txHash] of this.awaitingL1) {
      const status = await this.starknet.finality?.(txHash);
      if (status !== "ACCEPTED_ON_L1") continue;
      this.awaitingL1.delete(key);
      const pending = this.pending.get(key);
      if (pending) start(key, pending, txHash);
    }
    // Failed ones (NEAR out of gas money, an RPC down…) are tried again, less and less often.
    for (const [key, f] of this.retrying ?? []) {
      if (Date.now() < f.at) continue;
      const pending = this.pending.get(key);
      if (!pending || this.done.has(key)) {
        this.retrying.delete(key);
        continue;
      }
      start(key, pending, f.txHash, f.tries);
    }
    if (lastBlock !== undefined) this.cursor = lastBlock + 1;
  }

  /** Waits until the transaction before was broadcast (at most `ms`: past that, this one goes and
   *  the chain holds it until its turn). */
  async sentBefore(key, ms = 120_000) {
    const until = Date.now() + ms;
    while (!this.done.has(key) && this.pending.has(key) && Date.now() < until) await this.sleep(250);
  }

  async tryFulfill(key, pending, txHash, tries = 0) {
    this.retrying ??= new Map();
    try {
      await this.fulfill(pending, txHash);
      this.retrying.delete(key);
    } catch (e) {
      this.log(`request ${key} failed: ${e.message}`);
      if (tries < 12) this.retrying.set(key, { txHash, tries: tries + 1, at: Date.now() + Math.min(30_000 * 2 ** tries, 3_600_000) });
      else this.retrying.delete(key);
    }
  }

  async fulfill(request, starknetTxHash) {
    const key = requestKey(request);
    if (this.done.has(key)) return this.done.get(key);
    const selector = request.final ? SIGN_REQUESTED_FINAL : SIGN_REQUESTED;
    const { payload } = await this.buildPayload({
      rpcUrl: this.starknet.rpcUrl,
      txHash: starknetTxHash,
      finality: request.final ? "AcceptedOnL1" : "AcceptedOnL2",
      match: (e) =>
        BigInt(e.from_address) === this.hub &&
        BigInt(e.keys[0]) === selector &&
        requestKey(parseSignRequested(e)) === key,
    });
    const isEvm = BigInt(request.domain) === v.DOMAIN_SECP256K1;
    const message = isEvm ? null : Buffer.from(request.foreign.solanaMessage).toString("hex");
    const sig = await this.near.sign(payload, message);
    if (request.dummy) {
      const result = { dummy: true };
      this.done.set(key, result);
      this.pending.delete(key);
      return result;
    }
    const walletInfo = await this.near.wallet(request.path, request.domain);
    const { address: wallet } = walletInfo;
    let result;
    if (request.kind === "signature" || request.kind === "bitcoin") {
      const signature = { r: BigInt(`0x${sig.big_r.affine_point.slice(2)}`), s: BigInt(`0x${sig.s.scalar}`), yParity: sig.recovery_id };
      const signer = await recoverAddress({ hash: v.hex32(request.payloadHash), signature: { r: v.hex32(signature.r), s: v.hex32(signature.s), yParity: signature.yParity } });
      if (signer.toLowerCase() !== wallet.toLowerCase()) throw new Error(`signature from ${signer}, vault wallet is ${wallet}`);
      if (request.kind === "signature") {
        result = { wallet, signature: `${v.hex32(signature.r)}${v.hex32(signature.s).slice(2)}${(27 + signature.yParity).toString(16)}` };
      } else {
        const { group, input } = request;
        group.signatures[input] = signature;
        result = { wallet, input };
        if (group.signatures.every(Boolean)) {
          const raw = assembleBitcoinTx(group.payload, group.signatures, walletInfo.publicKey);
          const delay = this.broadcastDelayMs();
          if (delay > 0) await this.sleep(delay);
          const broadcast = this.bitcoin ? await this.bitcoin.broadcast(group.payload.network, raw).catch((e) => ({ error: String(e.message).slice(0, 200) })) : null;
          Object.assign(result, { chain: group.payload.network, signedTransaction: raw, txid: bitcoinTxid(group.payload), broadcast });
        }
      }
    } else if (isEvm) {
      const signature = { r: `0x${sig.big_r.affine_point.slice(2)}`, s: `0x${sig.s.scalar}`, yParity: sig.recovery_id };
      const signer = await recoverAddress({ hash: v.hex32(request.payloadHash), signature });
      if (signer.toLowerCase() !== wallet.toLowerCase()) throw new Error(`signature from ${signer}, vault wallet is ${wallet}`);
      const tx = request.foreign.evmTx;
      const raw = serializeTransaction({ type: "eip1559", accessList: [], ...tx }, signature);
      const delay = this.broadcastDelayMs();
      if (delay > 0) await this.sleep(delay);
      if (request.after) await this.sentBefore(request.after);
      // Broadcast failures (unfunded wallet, nonce...) do not lose the signature: it is returned.
      const broadcast = await this.evm.broadcast(tx.chainId, raw).catch((e) => ({ error: String(e.details ?? e.shortMessage ?? e.message).slice(0, 200) }));
      result = { chain: `eip155:${tx.chainId}`, wallet, signedTransaction: raw, broadcast };
    } else {
      result = { chain: "solana", wallet, signature: Buffer.from(sig.signature).toString("hex") };
      // A role's Solana transaction (its wallet the only signer): sent here, like an EVM one.
      if (request.foreign?.cluster && this.solana) {
        const delay = this.broadcastDelayMs();
        if (delay > 0) await this.sleep(delay);
        const broadcast = await this.solana.send(request.foreign.cluster, [result.signature], `0x${message}`).catch((e) => ({ error: String(e.message).slice(0, 200) }));
        Object.assign(result, { chain: request.foreign.cluster, broadcast });
      }
    }
    this.done.set(key, result);
    this.pending.delete(key);
    this.log(`signed ${key} -> ${result.wallet}`);
    return result;
  }
}

/** A random delay in [minMs, maxMs] (crypto randomness): `new Relayer({ broadcastDelayMs: randomDelay(5e3, 600e3) })`. */
export const randomDelay = (minMs, maxMs) => () => minMs + (crypto.getRandomValues(new Uint32Array(1))[0] % Math.max(maxMs - minMs + 1, 1));
