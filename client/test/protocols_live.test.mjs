// Live checks of the protocol presets against mainnets: every target has code, and every function a
// preset allows exists in the contract's ABI (Sourcify, through EIP-1967 proxies) or is dispatched
// by its router (Pendle). Run with LIVE=1.
import { test } from "node:test";
import assert from "node:assert/strict";
import { toFunctionSelector } from "viem";
import * as P from "../protocols/index.mjs";

const RPC = { 1: "https://ethereum-rpc.publicnode.com", 8453: "https://mainnet.base.org", 42161: "https://arb1.arbitrum.io/rpc" };
const rpc = async (chain, method, params) => (await fetch(RPC[chain], { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) }).then((r) => r.json()));
const SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";
async function selectorsOf(chain, address) {
  const slot = (await rpc(chain, "eth_getStorageAt", [address, SLOT, "latest"])).result;
  const target = slot && BigInt(slot) ? `0x${slot.slice(-40)}` : address;
  const res = await fetch(`https://sourcify.dev/server/v2/contract/${chain}/${target}?fields=abi`);
  if (!res.ok) return null;
  const { abi } = await res.json();
  const sels = new Set(abi.filter((x) => x.type === "function").map((f) => Number(BigInt(toFunctionSelector(f)))));
  // Other proxies (Aragon's for Lido): follow implementation().
  if (target === address && abi.some((f) => f.name === "implementation" && f.inputs?.length === 0)) {
    const impl = (await rpc(chain, "eth_call", [{ to: address, data: "0x5c60da1b" }, "latest"])).result;
    if (impl && BigInt(impl)) {
      const more = await selectorsOf(chain, `0x${impl.slice(-40)}`);
      for (const s of more ?? []) sels.add(s);
    }
  }
  return sels;
}

test("presets point at live contracts and real functions", { skip: !process.env.LIVE, timeout: 600_000 }, async () => {
  const perms = [];
  for (const chainId of [1, 8453, 42161]) {
    const T = P.tokenList(chainId, ["USDC", "WETH"], { WETH: 3000_000_000 });
    perms.push(...P.evm.uniswap({ chainId, tokensIn: T, tokensOut: T }), ...P.evm.aave({ chainId, tokens: T, borrow: true }), ...P.evm.velora({ chainId, tokensIn: T, tokensOut: T }), ...P.evm.compound({ chainId, tokens: [T[0]] }), ...P.evm.pendle({ chainId, markets: [T[0].address], tokens: T }), ...P.evm.across({ chainId, tokens: [T[0]], destinations: [{ chainId: 1, wallet: T[0].address }] }), ...P.evm.cctp({ chainId, usdc: T[0].address, destinations: [{ domain: 0, wallet: T[0].address }] }));
  }
  perms.push(...P.evm.morpho({ chainId: 8453, tokens: P.tokenList(8453, ["USDC"]), markets: [{ loanToken: P.TOKENS[8453].USDC.address, collateralToken: P.TOKENS[8453].WETH.address, oracle: P.TOKENS[8453].USDC.address, irm: P.TOKENS[8453].USDC.address, lltv: 1n }] }), ...P.evm.lido({ maxEth: 1n, ethPriceMicroUsd: 1n }), ...P.evm.ethena());
  const checked = new Map();
  let functions = 0;
  for (const p of perms.filter((x) => x.kind === "evm")) {
    const k = `${p.chainId}:${p.target.toLowerCase()}`;
    if (!checked.has(k)) {
      const code = (await rpc(p.chainId, "eth_getCode", [p.target, "latest"])).result;
      assert.ok(code && code.length > 2, `no code at ${k}`);
      checked.set(k, await selectorsOf(p.chainId, p.target));
    }
    const sels = checked.get(k);
    if (p.target.toLowerCase() === P.evm.PENDLE_ROUTER.toLowerCase()) {
      const r = await rpc(p.chainId, "eth_call", [{ to: p.target, data: `0x${p.selector.toString(16).padStart(8, "0")}${"00".repeat(600)}` }, "latest"]);
      assert.ok(!JSON.stringify(r).includes("INVALID_SELECTOR"), `${p.label}: unknown to the Pendle router`);
      functions++;
    } else if (sels && !p.label.startsWith("approve")) {
      assert.ok(sels.has(p.selector), `${p.label} (0x${p.selector.toString(16)}) not in the ABI of ${k}`);
      functions++;
    }
  }
  assert.ok(checked.size > 20 && functions > 40, `${checked.size} contracts, ${functions} functions`);
});
