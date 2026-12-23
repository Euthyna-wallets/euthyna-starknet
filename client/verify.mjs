// What an owner is about to approve, checked on their own device. The service answers with all an
// approval commits to (`GET …/proposals/:id/signing`); here the digest is computed again from it,
// and what the page shows is read from the action itself. A server that lies about one of them is
// caught before anything is signed. No Node module: the console runs it in the browser.
import { approvalTypedData } from "./clear_signing.mjs";
import * as g from "./gate.mjs";
import * as sh from "./shielded.mjs";
import { deriveEthAddress } from "./mpc.mjs";
import * as v from "./vault.mjs";
import { messageHash } from "./messages.mjs";

/** JSON that keeps big numbers exact. */
export const toWire = (x) => JSON.parse(JSON.stringify(x, (_, y) => (typeof y === "bigint" ? { $n: y.toString() } : y)));
export const fromWire = (x) => JSON.parse(JSON.stringify(x), (_, y) => (y && typeof y === "object" && "$n" in y ? BigInt(y.$n) : y));

const same = (a, b) => { try { return BigInt(a) === BigInt(b); } catch { return false; } };
const digestOf = (x) => `0x${BigInt(x).toString(16).padStart(64, "0")}`;

/**
 * `signing`: the service's answer; `vault`: the account's id, as the page knows it; `chainId` and
 * `contract`: Starknet's chain and the vaults contract, from the page's own configuration (never
 * from the service); `shown`: the proposal as displayed ({ digest, transaction, message }: a message
 * a dApp asks to sign, `{ personal: 0x… } | { typed: {…} }`, read on the device with readMessage).
 * -> { ok, problems, digest, typedData, action, state }. Sign `digest` (or `typedData`), nothing else.
 */
export function checkApproval({ signing, vault, chainId, contract, shown = {} }) {
  const { action, state, commitment: given, leaf, contract: said } = fromWire(signing);
  const problems = [];
  if (!same(said, contract)) problems.push("The service names another contract.");
  let commitment = given;
  if (state) {
    commitment = sh.stateCommitment(state);
    if (!same(state.id, vault)) problems.push("This is not a state of this account.");
  }
  const digest = digestOf(sh.approvalDigest({ chainId: BigInt(chainId), contract, commitment, actionHash: sh.actionHash(action) }));
  if (shown.digest && !same(shown.digest, digest)) problems.push("The code to sign is not the one of this action.");
  const tx = action.SignEvm?.tx;
  if (shown.transaction || tx) {
    const t = shown.transaction;
    const equal = t && tx && String(t.to).toLowerCase() === String(tx.to).toLowerCase() && same(t.value, tx.value) && String(t.data ?? "0x").toLowerCase() === String(tx.data ?? "0x").toLowerCase() && Number(t.chainId) === Number(tx.chainId) && same(t.gas, tx.gas) && same(t.maxFeePerGas, tx.maxFeePerGas);
    if (!equal) problems.push("The transaction shown is not the one you would approve.");
  }
  // A raw signature by the account's EVM wallet: only of the message shown.
  const raw = action.SignForeign && same(action.SignForeign.domain, 0) ? action.SignForeign : null;
  if (raw || shown.message) {
    let asked = null;
    try {
      asked = shown.message ? BigInt(messageHash(shown.message)) : null;
    } catch {
      /* unreadable: refused below */
    }
    if (!raw || asked === null || !same(`0x${String(raw.payload).replace(/^0x/, "")}`, asked)) problems.push("The message shown is not the one the account would sign.");
  }
  const hired = action.RegisterRole ?? (action.SetRole && !same(action.SetRole.inner, 0) ? action.SetRole : null);
  if (hired && state) {
    const inner = leaf && g.roleInner({ ...leaf, policyCommitment: g.policyCommitment(leaf.policy) });
    if (!leaf || !same(inner, hired.inner)) problems.push("The role's rules are not the ones you would approve.");
  }
  return { ok: !problems.length, problems, digest, typedData: approvalTypedData(action, digest), action, state };
}

/** Whether the rules shown (`permissions` and `policy`, compiled on this device from the role as
 *  displayed) are those of the leaf being approved. Returns what differs, in words. */
export function checkRole({ leaf, permissions, policy }) {
  const real = fromWire(leaf).policy;
  const tree = g.permissionTree(permissions);
  const eq = (a, b) => JSON.stringify(toWire(a)) === JSON.stringify(toWire(b));
  const prices = (p) => p.prices.map((x) => [x.pair ?? null, BigInt(x.reference).toString()]);
  const chains = (p) => p.chains.map((c) => [String(c.id), Number(c.native)]);
  return [
    [same(tree.root, real.permissionsRoot) && Number(tree.depth) === Number(real.permissionsDepth), "what it may do"],
    [same(policy.budget.limit, real.budget.limit) && same(policy.budget.period, real.budget.period), "its budget"],
    [eq(prices(policy), prices(real)), "the prices its budget counts with"],
    [eq(chains(policy), chains(real)), "its networks"],
    [same(policy.maxValue, real.maxValue) && same(policy.maxGasCost, real.maxGasCost), "its limits per transaction"],
    [same(policy.selfAddress, real.selfAddress), "the wallet it uses"],
    [same(policy.finalAbove ?? 0, real.finalAbove ?? 0), "when it waits for Ethereum"],
  ].filter(([ok]) => !ok).map(([, what]) => what);
}

/** Whether `address` is the wallet of the account in `state` (its id commits to its first owners):
 *  computed here from the MPC network's public key. `mpc`, `signer`: from the page's configuration. */
export function isWalletOf({ state, address, mpc, signer, index = 0 }) {
  const st = fromWire(state);
  const walletSecret = v.walletSecret({ seed: st.seed, chain: 1, index });
  const path = v.derivationPath(v.walletPath({ vault: st.id, walletSecret, domain: 0n, chain: 1 }));
  return deriveEthAddress({ mpc, signer, path }).toLowerCase() === String(address).toLowerCase();
}

/** Whether a state is one its id allows: at its first state, the id must be the hash of its own
 *  owners. (Later states come out of proven actions: the contract knows them, `is_state`.) */
export const isFirstState = (state) => {
  const st = fromWire(state);
  return BigInt(st.nonce) === 0n && sh.stateCommitment(sh.firstState(st)) === sh.stateCommitment(st);
};
