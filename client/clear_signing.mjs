// What an Ethereum owner reads in their wallet when they approve (`cairo/src/clear_signing.cairo`):
// EIP-712 typed data built from the action itself. The proof rebuilds it, so the wallet cannot show
// one thing while another is approved.
import { decodeFunctionData, erc20Abi } from "viem";

const hex32 = (x) => `0x${BigInt(x).toString(16).padStart(64, "0")}`;
const address = (x) => `0x${BigInt(x).toString(16).padStart(40, "0")}`;
export const DOMAIN = { name: "Euthyna", version: "1" };
const uint = (name) => ({ name, type: "uint256" });
export const TYPES = {
  Payment: [uint("network"), { name: "to", type: "address" }, uint("amount"), uint("maxNetworkFee"), { name: "approval", type: "bytes32" }],
  TokenPayment: [uint("network"), { name: "token", type: "address" }, { name: "to", type: "address" }, uint("amount"), uint("maxNetworkFee"), { name: "approval", type: "bytes32" }],
  ContractCall: [uint("network"), { name: "contract", type: "address" }, uint("value"), { name: "data", type: "bytes" }, uint("maxNetworkFee"), { name: "approval", type: "bytes32" }],
  Owners: [{ name: "owners", type: "bytes32[]" }, uint("signaturesNeeded"), { name: "guardians", type: "bytes32[]" }, uint("guardiansNeeded"), uint("delayBeforeChange"), uint("delayBeforeRecovery"), { name: "approval", type: "bytes32" }],
  Recovery: [{ name: "newOwners", type: "bytes32[]" }, uint("signaturesNeeded"), { name: "approval", type: "bytes32" }],
  AccountChange: [{ name: "change", type: "string" }, { name: "approval", type: "bytes32" }],
};

/** `{ to, amount }` when `data` is exactly an ERC-20 transfer (as the proof reads it). */
export function tokenTransfer(tx) {
  const data = String(tx.data ?? "0x").toLowerCase();
  if (BigInt(tx.value ?? 0) !== 0n || data.length !== 138 || !data.startsWith("0xa9059cbb") || BigInt(`0x${data.slice(10, 34)}`) !== 0n) return null;
  const { args } = decodeFunctionData({ abi: erc20Abi, data });
  return { to: args[0], amount: args[1] };
}

function evm({ tx }, approval) {
  const network = BigInt(tx.chainId);
  const maxNetworkFee = BigInt(tx.gas) * BigInt(tx.maxFeePerGas);
  const data = tx.data ?? "0x";
  if (data === "0x") return ["Payment", { network, to: address(tx.to), amount: BigInt(tx.value), maxNetworkFee, approval }];
  const t = tokenTransfer(tx);
  if (t) return ["TokenPayment", { network, token: address(tx.to), to: t.to, amount: t.amount, maxNetworkFee, approval }];
  return ["ContractCall", { network, contract: address(tx.to), value: BigInt(tx.value), data, maxNetworkFee, approval }];
}

const ids = (list) => (list ?? []).map((o) => hex32(o.id));
const owners = (c, approval) => ["Owners", { owners: ids(c.owners), signaturesNeeded: BigInt(c.threshold), guardians: ids(c.guardians), guardiansNeeded: BigInt(c.guardianThreshold ?? 0), delayBeforeChange: BigInt(c.adminDelay ?? 0), delayBeforeRecovery: BigInt(c.recoveryDelay ?? 0), approval }];
const recovery = (r, approval) => ["Recovery", { newOwners: ids(r.owners), signaturesNeeded: BigInt(r.threshold), approval }];
const change = (words, approval) => ["AccountChange", { change: words, approval }];

/** The typed data an Ethereum owner signs to approve `action`: `{ domain, types, primaryType,
 *  message }` (viem's signTypedData, or a wallet's eth_signTypedData_v4). */
export function approvalTypedData(action, digest) {
  const approval = hex32(digest);
  const [[name, v]] = Object.entries(action);
  const [primaryType, message] = {
    SignEvm: () => evm(v, approval),
    SignForeign: () => change("Sign raw data with the account (not readable here)", approval),
    RegisterRole: () => change("Give a role", approval),
    SetRole: () => change(BigInt(v.inner ?? 0) === 0n ? "Remove a member" : "Change what a role may do", approval),
    ProposeConfig: () => owners(v, approval),
    ApplyConfig: () => owners(v, approval),
    ProposeRecovery: () => recovery(v, approval),
    ApplyRecovery: () => recovery(v, approval),
    CancelChange: () => change("Cancel the change of owners", approval),
    CancelRecovery: () => change("Cancel the recovery", approval),
  }[name]();
  return { domain: DOMAIN, types: { [primaryType]: TYPES[primaryType] }, primaryType, message };
}
