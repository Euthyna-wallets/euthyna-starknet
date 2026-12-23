// Contract ABIs for the role editor: the functions of a verified contract (Sourcify), through a
// proxy to its implementation, as signatures with parameter names (what roles are written in).
const SOURCIFY = "https://sourcify.dev/server/v2/contract";

const typeOf = (p) => {
  if (!p.type.startsWith("tuple")) return p.type;
  return `(${p.components.map(param).join(",")})${p.type.slice(5)}`;
};
const param = (p) => `${typeOf(p)}${p.name ? ` ${p.name}` : ""}`;
export const signatureOf = (fn) => `${fn.name}(${fn.inputs.map(param).join(",")})`;

/** `{ verified, name, implementation, functions: [{ name, signature, stateMutability, callable }] }` */
export async function contractAbi(chainId, address, { fetch: f = globalThis.fetch, raw = false } = {}) {
  const get = async (a) => {
    const res = await f(`${SOURCIFY}/${Number(chainId)}/${a}?fields=abi,proxyResolution,compilation`, { signal: AbortSignal.timeout(10_000) });
    if (res.status === 404) return null;
    if (!res.ok) throw new Error(`Sourcify: HTTP ${res.status}`);
    return res.json();
  };
  const top = await get(address);
  if (!top) return { verified: false, name: null, implementation: null, functions: [] };
  let abi = top.abi ?? [];
  let implementation = null;
  const impl = top.proxyResolution?.isProxy ? top.proxyResolution.implementations?.[0]?.address : null;
  if (impl) {
    const inner = await get(impl).catch(() => null);
    if (inner?.abi) {
      abi = inner.abi;
      implementation = impl;
    }
  }
  const functions = abi
    .filter((x) => x.type === "function")
    .map((fn) => ({ name: fn.name, signature: signatureOf(fn), stateMutability: fn.stateMutability, callable: !["view", "pure"].includes(fn.stateMutability) }))
    .sort((a, b) => Number(b.callable) - Number(a.callable) || a.name.localeCompare(b.name));
  return { verified: true, name: top.compilation?.name ?? null, implementation, functions, ...(raw ? { abi } : {}) };
}
