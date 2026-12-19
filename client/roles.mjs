// The shared gate's role tree, read from Starknet: `RoleLeaf { index, leaf, root }` events, in order.
// Public data (a vault inserting a leaf is the caller anyway); requests never say which leaf they
// open.
import { hash, num } from "starknet";
import { RoleTree } from "./gate.mjs";

export const ROLE_LEAF_SELECTOR = BigInt(hash.getSelectorFromName("RoleLeaf"));

/** `RoleLeaf` events of `gate` in a receipt: [{ index, leaf, root }]. */
export const roleLeavesIn = (receipt, gate) =>
  receipt.events
    .filter((e) => BigInt(e.from_address) === BigInt(gate) && BigInt(e.keys[0]) === ROLE_LEAF_SELECTOR)
    .map((e) => ({ index: BigInt(e.keys[1]), leaf: BigInt(e.data[0]), root: BigInt(e.data[1]) }));

/** Every `RoleLeaf` event of `gate` since `fromBlock`, through a starknet.js `RpcProvider`. */
export async function loadRoleLeaves(provider, gate, fromBlock = 0) {
  const out = [];
  let continuation_token;
  do {
    const page = await provider.getEvents({
      address: num.toHex(gate), keys: [[num.toHex(ROLE_LEAF_SELECTOR)]], from_block: { block_number: fromBlock }, to_block: "latest", chunk_size: 1000, continuation_token,
    });
    for (const e of page.events) out.push({ index: BigInt(e.keys[1]), leaf: BigInt(e.data[0]), root: BigInt(e.data[1]) });
    continuation_token = page.continuation_token;
  } while (continuation_token);
  return out;
}

/** The current tree; checks it ends on the gate's root. */
export async function loadRoleTree(provider, gate, fromBlock = 0) {
  const tree = RoleTree.fromEvents(await loadRoleLeaves(provider, gate, fromBlock));
  const [root] = await provider.callContract({ contractAddress: num.toHex(gate), entrypoint: "get_root", calldata: [] });
  if (BigInt(root) !== tree.root) throw new Error("role tree does not match the gate's root");
  return tree;
}
