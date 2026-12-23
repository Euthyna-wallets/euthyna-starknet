// Intents -> EVM transactions. The same intents serve owners' proposals and members' requests:
//   { type: "transfer", chain, asset: "ETH" | "USDC" | 0xToken, amount: "12.5" | amountRaw, to: 0x… | pay_… }
//   { type: "call", chain, to, function: "deposit(address token,uint256 amount)", args: [...], value?: "0.01" | valueRaw, gas? }
//   { type: "call", chain, to, data: "0x…", value?, gas? }
//   { type: "transaction", chain, transaction: { to, data, value, gas?, nonce?, maxFeePerGas?, maxPriorityFeePerGas? } }
//   { type: "message", chain, message: "text" | 0x… } and { type: "typed_data", chain, typedData }: what a dApp
//   asks the account's wallet to sign (owners' proposals only, `message`)
// The service fills the nonce, gas and fees, and returns what will be signed, decoded.
import { createPublicClient, decodeFunctionData, encodeFunctionData, erc20Abi, formatUnits, http, isAddress, keccak256, parseAbiItem, parseUnits, serializeTransaction } from "viem";
import { messageHash, parseTypedData, personalMessage } from "../messages.mjs";
import { bad } from "./errors.mjs";

const big = (x, what) => {
  try {
    return BigInt(x);
  } catch {
    throw bad(`${what}: an integer (decimal or 0x string)`);
  }
};
const addr = (x, what) => {
  if (typeof x !== "string" || !isAddress(x, { strict: false })) throw bad(`${what}: an EVM address`);
  return x;
};
const units = (x, decimals, what) => {
  if (typeof x !== "string" || !/^\d+(\.\d+)?$/.test(x)) throw bad(`${what}: a decimal string, e.g. "12.5"`);
  return parseUnits(x, decimals);
};

export class Intents {
  /** `chains`: from chains.mjs; `client(chain)`: viem public client (injected in tests). */
  /** `payees(vaultId, id)`: a payee by id; `payeeAt(vaultId, address)`: by address (named in views). */
  constructor({ chains, client, payees, payeeAt }) {
    this.chains = chains;
    this.client = client ?? ((c) => createPublicClient({ transport: http(c.rpc) }));
    this.payees = payees ?? (() => null);
    this.payeeAt = payeeAt ?? (() => null);
    this.learned = new Map();
  }

  /** A message to sign: `{ type: "message", chain, message }` (personal_sign: a text or 0x bytes)
   *  or `{ type: "typed_data", chain, typedData }` (EIP-712). -> { chain, message, hash } */
  message(intent) {
    const chain = this.chain(intent.chain);
    try {
      const message = intent.type === "typed_data" ? { typed: parseTypedData(intent.typedData) } : { personal: personalMessage(intent.message).hex };
      return { chain, message, hash: messageHash(message) };
    } catch (e) {
      throw bad(e.message);
    }
  }

  /** A token outside the catalog, read on its chain: `{ symbol, decimals, address }`. */
  async tokenInfo(chainId, address) {
    const chain = this.chain(chainId);
    const key = `${chain.id}:${address.toLowerCase()}`;
    if (this.learned.has(key)) return this.learned.get(key);
    const c = this.client(chain);
    const read = (functionName) => c.readContract({ address, abi: erc20Abi, functionName });
    const decimals = await read("decimals").catch(() => null);
    if (decimals === null || !(Number(decimals) >= 0 && Number(decimals) <= 36)) throw bad(`${address} is not a token on ${chain.name}`);
    // A label anyone can choose: it never takes the name of a token we know.
    const given = String(await read("symbol").catch(() => "")).replace(/[^\x21-\x7e]/g, "").slice(0, 12);
    const symbol = !given || given === chain.symbol || chain.tokens[given] ? `${given || "token"}·${address.slice(2, 6)}` : given;
    const t = { symbol, decimals: Number(decimals), address };
    this.learned.set(key, t);
    return t;
  }

  chain(id) {
    const c = this.chains[Number(id)];
    if (!c) throw bad(`chain ${id} is not served (supported: ${Object.keys(this.chains).join(", ")})`);
    return c;
  }

  token(chain, asset) {
    if (asset === undefined || asset === chain.symbol || asset === "native") return null;
    const bySymbol = chain.tokens[asset];
    if (bySymbol) return bySymbol;
    if (typeof asset === "string" && isAddress(asset, { strict: false })) {
      const known = Object.values(chain.tokens).find((t) => t.address.toLowerCase() === asset.toLowerCase()) ?? this.learned.get(`${chain.id}:${asset.toLowerCase()}`);
      if (known) return known;
      throw bad(`${asset} is not a token on ${chain.name}`);
    }
    throw bad(`asset ${asset} unknown on ${chain.name} (known: ${[chain.symbol, ...Object.keys(chain.tokens)].join(", ")})`);
  }

  recipient(vaultId, to) {
    if (typeof to === "string" && to.startsWith("pay_")) {
      const p = this.payees(vaultId, to);
      if (!p) throw bad(`payee ${to} not found`);
      if (!p.address) throw bad(`payee ${to} is a bank account: use { "type": "bank_payout", "payee": "${to}", "amount": "…" }`);
      return { address: p.address, payee: { id: p.id, name: p.name } };
    }
    const address = addr(to, "to");
    const known = this.payeeAt(vaultId, address);
    return { address, ...(known ? { payee: { id: known.id, name: known.name } } : {}) };
  }

  /** The unsigned call of an intent (no nonce / fees yet) and its decoded view. */
  call(vaultId, intent) {
    if (!intent || typeof intent !== "object") throw bad("intent required");
    const chain = this.chain(intent.chain);
    if (intent.type === "transfer") {
      const token = this.token(chain, intent.asset);
      const { address: to, payee } = this.recipient(vaultId, intent.to);
      const decimals = token ? token.decimals : 18;
      const amount = intent.amountRaw !== undefined ? big(intent.amountRaw, "amountRaw") : units(intent.amount, decimals, "amount");
      if (amount <= 0n) throw bad("amount must be positive");
      const view = { type: "transfer", chain: chain.id, asset: token ? token.symbol : chain.symbol, token: token?.address ?? null, to, payee: payee ?? null, amount: formatUnits(amount, decimals), amountRaw: amount.toString() };
      if (!token) return { chain, call: { to, value: amount, data: "0x" }, view, gasHint: 21_000n };
      return { chain, call: { to: token.address, value: 0n, data: encodeFunctionData({ abi: erc20Abi, functionName: "transfer", args: [to, amount] }) }, view, gasHint: 80_000n };
    }
    if (intent.type === "call") {
      const to = addr(intent.to, "to");
      const value = intent.valueRaw !== undefined ? big(intent.valueRaw, "valueRaw") : intent.value !== undefined ? units(String(intent.value), 18, "value") : 0n;
      let data = intent.data;
      let fn = null;
      if (intent.function) {
        let item;
        try {
          item = parseAbiItem(`function ${intent.function.replace(/^function\s+/, "")}`);
        } catch (e) {
          throw bad(`function: ${e.shortMessage ?? e.message}`);
        }
        try {
          data = encodeFunctionData({ abi: [item], functionName: item.name, args: intent.args ?? [] });
        } catch (e) {
          throw bad(`args: ${e.shortMessage ?? e.message}`);
        }
        fn = { name: item.name, signature: intent.function, args: intent.args ?? [] };
      } else if (typeof data !== "string" || !/^0x([0-9a-fA-F]{2})*$/.test(data)) throw bad("call: give `function` + `args`, or `data` (0x hex)");
      const view = { type: "call", chain: chain.id, to, value: formatUnits(value, 18), valueRaw: value.toString(), data, function: fn };
      return { chain, call: { to, value, data }, view, gas: intent.gas !== undefined ? big(intent.gas, "gas") : undefined, gasHint: 300_000n };
    }
    if (intent.type === "transaction") {
      const t = intent.transaction ?? {};
      const to = addr(t.to, "transaction.to");
      const call = { to, value: big(t.value ?? 0, "transaction.value"), data: t.data ?? "0x" };
      const view = { type: "transaction", chain: chain.id, to, valueRaw: call.value.toString(), data: call.data };
      return { chain, call, view, gas: t.gas !== undefined ? big(t.gas, "gas") : undefined, nonce: t.nonce, fees: t.maxFeePerGas !== undefined ? { maxFeePerGas: big(t.maxFeePerGas, "maxFeePerGas"), maxPriorityFeePerGas: big(t.maxPriorityFeePerGas ?? 0, "maxPriorityFeePerGas") } : undefined, gasHint: 300_000n };
    }
    throw bad("intent.type: transfer, call or transaction");
  }

  /** The EIP-1559 transaction from `from`, priced now. `minNonce`: after the wallet's open ones. */
  async build(vaultId, intent, { from, minNonce = 0 }) {
    if (intent?.type === "transfer" && isAddress(intent.asset ?? "", { strict: false }) && !Object.values(this.chain(intent.chain).tokens).some((t) => t.address.toLowerCase() === intent.asset.toLowerCase())) await this.tokenInfo(intent.chain, intent.asset);
    const built = this.call(vaultId, intent);
    const { chain, call } = built;
    const c = this.client(chain);
    const [pending, block, tip] = await Promise.all([
      built.nonce !== undefined ? Promise.resolve(Number(built.nonce)) : c.getTransactionCount({ address: from, blockTag: "pending" }),
      c.getBlock(),
      c.request({ method: "eth_maxPriorityFeePerGas" }).then(BigInt).catch(() => 1_000_000n),
    ]);
    let gas = built.gas;
    if (gas === undefined) {
      gas = await c.estimateGas({ account: from, to: call.to, value: call.value, data: call.data }).then((g) => (g * 12n) / 10n).catch(() => built.gasHint);
    }
    const fees = built.fees ?? { maxFeePerGas: (block.baseFeePerGas ?? 1_000_000_000n) * 2n + tip, maxPriorityFeePerGas: tip };
    const tx = { chainId: chain.id, nonce: built.nonce !== undefined ? pending : Math.max(pending, minNonce), to: call.to, value: call.value, data: call.data, gas, ...fees };
    return { tx, view: { ...built.view, from }, signingHash: keccak256(serializeTransaction({ type: "eip1559", ...tx })), maxNetworkFee: formatUnits(gas * fees.maxFeePerGas, 18) };
  }
}

/** A transaction's decoded view when nothing else is known (ERC-20 transfer or raw call). */
export function describeTx(tx, chain) {
  const token = chain && Object.values(chain.tokens).find((t) => t.address.toLowerCase() === String(tx.to).toLowerCase());
  if (token && String(tx.data).startsWith("0xa9059cbb")) {
    try {
      const { args } = decodeFunctionData({ abi: erc20Abi, data: tx.data });
      return { type: "transfer", asset: token.symbol, to: args[0], amount: formatUnits(args[1], token.decimals) };
    } catch {
      /* raw */
    }
  }
  if ((tx.data ?? "0x") === "0x") return { type: "transfer", asset: chain?.symbol ?? "ETH", to: tx.to, amount: formatUnits(BigInt(tx.value), 18) };
  return { type: "call", to: tx.to, selector: String(tx.data).slice(0, 10), value: formatUnits(BigInt(tx.value ?? 0), 18) };
}
