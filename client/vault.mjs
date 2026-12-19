// Euthyna vault client: action encoding (same Serde as `cairo/src/vault.cairo`), proposal hashes,
// Ethereum owner approvals (`personal_sign`), and the vault's wallet addresses on other chains.
import { bytesToBigInt, bytesToHex, hexToBytes, randomBytes } from "./bytes.mjs";
import { hash, shortString } from "starknet";
import { keccak256, toHex } from "viem";
import { base58Decode } from "./mpc.mjs";

export const OWNER_STARKNET = 0n;
export const OWNER_ETHEREUM = 1n;
export const OWNER_PASSKEY = 2n;
export const DOMAIN_SECP256K1 = 0n;
export const DOMAIN_ED25519 = 1n;
const ACTION_TAG = BigInt(shortString.encodeShortString("EUTHYNA_VAULT_ACTION_V1"));
const APPROVAL_TAG = BigInt(shortString.encodeShortString("EUTHYNA_VAULT_APPROVAL_V1"));
const RECOVERY_TAG = BigInt(shortString.encodeShortString("EUTHYNA_VAULT_RECOVERY_V1"));
const OWNERS_TAG = BigInt(shortString.encodeShortString("EUTHYNA_VAULT_OWNERS_V1"));
const WALLET_TAG = BigInt(shortString.encodeShortString("EUTHYNA_WALLET_V1"));
const WALLET_SECRET_TAG = BigInt(shortString.encodeShortString("EUTHYNA_WALLET_SECRET_V1"));
const ACTION_INDEX = {
  SignForeign: 0n, Call: 1n, ApproveHash: 2n, AddOwner: 3n, RemoveOwner: 4n, SetThreshold: 5n, SetAdminDelay: 6n,
  AddGuardian: 7n, RemoveGuardian: 8n, SetGuardianThreshold: 9n, SetRecoveryDelay: 10n, CancelRecovery: 11n,
};

const poseidon = (felts) => BigInt(hash.computePoseidonHashOnElements(felts.map((x) => BigInt(x))));
const bytesOf = (value) => (typeof value === "string" ? hexToBytes(value) : Uint8Array.from(value));

/** Cairo `ByteArray` Serde: [full words (31 bytes)..., pending word, pending length]. */
export function encodeByteArray(bytes) {
  const buf = bytesOf(bytes);
  const full = Math.floor(buf.length / 31);
  const out = [BigInt(full)];
  for (let i = 0; i < full; i++) out.push(bytesToBigInt(buf.subarray(i * 31, i * 31 + 31)));
  const rest = buf.subarray(full * 31);
  out.push(rest.length ? bytesToBigInt(rest) : 0n, BigInt(rest.length));
  return out;
}

export const owner = (kind, id) => ({ kind: BigInt(kind), id: BigInt(id) });
const encodeOwner = (o) => [o.kind, o.id];

/** `calls: [{ to, selector, calldata }]` (selector as felt). */
const encodeCalls = (calls) => [
  BigInt(calls.length),
  ...calls.flatMap((c) => [BigInt(c.to), BigInt(c.selector), BigInt(c.calldata.length), ...c.calldata.map(BigInt)]),
];

/** `action`: `{ SignForeign: { walletSecret, domain, chain, payload } }`, `{ Call: calls }`,
 *  `{ ApproveHash: { account, hash } }`, `{ AddOwner: owner }`, `{ RemoveOwner: owner }`,
 *  `{ SetThreshold: n }`, `{ SetAdminDelay: seconds }`. */
export function encodeAction(action) {
  const [[name, value]] = Object.entries(action);
  const index = ACTION_INDEX[name];
  if (index === undefined) throw new Error(`unknown action ${name}`);
  switch (name) {
    case "SignForeign":
      return [index, BigInt(value.walletSecret), BigInt(value.domain), chainTag(value.chain), ...encodeByteArray(value.payload)];
    case "Call":
      return [index, ...encodeCalls(value)];
    case "ApproveHash":
      return [index, BigInt(value.account), BigInt(value.hash)];
    case "AddOwner":
    case "RemoveOwner":
    case "AddGuardian":
    case "RemoveGuardian":
      return [index, ...encodeOwner(value)];
    default:
      return [index, BigInt(value)];
  }
}

export const actionHash = (action) => poseidon([ACTION_TAG, ...encodeAction(action)]);

export const approvalDigest = ({ chainId, vault, id, actionHash: h }) =>
  poseidon([APPROVAL_TAG, chainId, vault, id, h]);

/** Owner set a recovery installs: `owners_hash(owners, threshold)`. */
export const ownersHash = (owners, threshold) =>
  poseidon([OWNERS_TAG, BigInt(owners.length), ...owners.flatMap(encodeOwner), BigInt(threshold)]);

export const recoveryDigest = ({ chainId, vault, id, ownersHash: h }) =>
  poseidon([RECOVERY_TAG, chainId, vault, id, h]);

/** Calldata of `VaultConfig` (constructor / `create_vault`). */
export const encodeConfig = ({ owners, threshold, adminDelay = 0n, guardians = [], guardianThreshold = 0n, recoveryDelay = 0n }) => [
  BigInt(owners.length), ...owners.flatMap(encodeOwner), BigInt(threshold), BigInt(adminDelay),
  BigInt(guardians.length), ...guardians.flatMap(encodeOwner), BigInt(guardianThreshold), BigInt(recoveryDelay),
];

export const hex32 = (value) => `0x${BigInt(value).toString(16).padStart(64, "0")}`;

/** Ethereum owner approval: `personal_sign` of the 32-byte digest (MetaMask, Rabby, Ledger...).
 *  `account`: a viem account (or wallet client with `signMessage`). Returns the vault call args. */
export async function ethApproval({ account, digest }) {
  const signature = await account.signMessage({ message: { raw: hex32(digest) } });
  const r = BigInt(signature.slice(0, 66));
  const s = BigInt(`0x${signature.slice(66, 130)}`);
  const v = parseInt(signature.slice(130, 132), 16);
  return { r, s, yParity: v === 28 || v === 1 };
}

/** Ethereum signer signature felts: `[r_low, r_high, s_low, s_high, y_parity]`. */
export const ethSignatureFelts = ({ r, s, yParity }) => {
  const mask = (1n << 128n) - 1n;
  return [r & mask, r >> 128n, s & mask, s >> 128n, yParity ? 1n : 0n];
};

/** Calldata of `approve_with_signature(id, signer, signature)` (also
 *  `approve_recovery_with_signature(id, guardian, signature)`). */
export const approveWithSignatureCalldata = ({ id, signer, signature }) =>
  [BigInt(id), ...encodeOwner(signer), BigInt(signature.length), ...signature.map(BigInt)];

/** Calldata of `execute(id, action)`. */
export const executeCalldata = (id, action) => [BigInt(id), ...encodeAction(action)];

/** Hash bound in `SignRequested`: the hash itself (secp256k1) or keccak256 of the message. */
export function requestPayloadHash(domain, payload) {
  const bytes = bytesOf(payload);
  if (BigInt(domain) === DOMAIN_SECP256K1) {
    if (bytes.length !== 32) throw new Error("secp256k1 payload must be 32 bytes");
    return bytesToBigInt(bytes);
  }
  return BigInt(keccak256(toHex(bytes)));
}

// ---------------------------------------------------------------- wallets
//
// A wallet is `walletPath(vault, walletSecret, curve, chain)` (`role_tree::wallet_path`), and the
// NEAR signer derives its key from `euthyna/<path>` alone. The path is public (hub events, NEAR
// `sign` calls) but names no vault.
// One address on every EVM chain: on secp256k1 an EVM chain id (below 2^53) is the chain "evm"
// (`walletChain`), in the path and in the secret, so a vault's wallet is the same address on
// Ethereum, Base, Arbitrum, Hyperliquid... (an EVM signature carries its chain id: no replay).
// Other secp256k1 chains are named with at least 7 bytes ("bitcoin", "bitcoin-testnet") and keep
// their own wallet; Solana is on ed25519.

/** Chain tag of a request: an EVM chain id (number / bigint) or a chain name, as a short string
 *  ("bitcoin", "bitcoin-testnet", "solana", "solana-devnet"...). */
export function chainTag(chain) {
  if (chain === undefined || chain === null || chain === "") throw new Error("a signature request names its chain");
  if (typeof chain === "bigint" || typeof chain === "number") return BigInt(chain);
  if (/^(0x[0-9a-f]+|[0-9]+)$/i.test(chain)) return BigInt(chain);
  return BigInt(shortString.encodeShortString(chain));
}

const EVM_CHAIN_ID_BOUND = 1n << 53n;
export const EVM_WALLETS = "evm";

/** The chain a wallet lives on: "evm" for every EVM chain id, the chain itself otherwise
 *  (`role_tree::wallet_chain`). */
export function walletChain(chain, domain = domainOf(chain)) {
  const t = chainTag(chain);
  if (BigInt(domain) === 0n && t < EVM_CHAIN_ID_BOUND) {
    if (typeof chain === "string" && !/^(0x[0-9a-f]+|[0-9]+)$/i.test(chain) && chain !== EVM_WALLETS) throw new Error(`a secp256k1 chain name has at least 7 bytes: ${chain}`);
    return BigInt(shortString.encodeShortString(EVM_WALLETS));
  }
  return t;
}

/** Curve of a chain: ed25519 for Solana, secp256k1 for EVM chains and Bitcoin. */
export const domainOf = (chain) => (typeof chain === "string" && chain.startsWith("solana") ? DOMAIN_ED25519 : DOMAIN_SECP256K1);

/** Random 248-bit seed: the organisation's wallets are derived from it. Kept by the owners, never
 *  published. */
export const randomSecret = () => bytesToBigInt(randomBytes(31));
export const randomWalletSeed = randomSecret;

/** Secret of the organisation's `index`-th wallet on `chain`. */
export const walletSecret = ({ seed, chain, index = 0 }) =>
  poseidon([WALLET_SECRET_TAG, BigInt(seed), walletChain(chain), BigInt(index)]);

/** The wallet's path: what the hub emits and the NEAR signer derives from. */
export const walletPath = ({ vault, walletSecret: secret, domain, chain }) =>
  poseidon([WALLET_TAG, BigInt(vault), BigInt(secret), BigInt(domain ?? domainOf(chain)), walletChain(chain, domain ?? domainOf(chain))]);

/** NEAR MPC derivation path of a wallet path, as `near/euthyna-signer` builds it. */
export const derivationPath = (path) => `euthyna/${BigInt(path).toString(16).padStart(64, "0")}`;

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
export function base58Encode(bytes) {
  let value = bytesToBigInt(Uint8Array.from(bytes));
  let out = "";
  while (value > 0n) {
    out = B58[Number(value % 58n)] + out;
    value /= 58n;
  }
  for (const b of bytes) {
    if (b !== 0) break;
    out = `1${out}`;
  }
  return out;
}

/** One wallet: the key of a wallet path on its curve. secp256k1: `address` is the EVM address
 *  (`publicKey` gives the Bitcoin one); ed25519: `address` is the Solana address (the key itself).
 *  `mpcDomains` maps the vault's curve ids to the MPC network's domain ids. */
export async function vaultWallet({ provider, mpc, signer, path: wallet, domain = DOMAIN_SECP256K1, mpcDomains = { 0: 0, 1: 1 } }) {
  const path = derivationPath(wallet);
  const curve = BigInt(domain);
  if (curve !== DOMAIN_SECP256K1 && curve !== DOMAIN_ED25519) throw new Error(`unknown curve ${domain}`);
  const key = await provider.callFunction({
    contractId: mpc, method: "derived_public_key", args: { path, predecessor: signer, domain_id: mpcDomains[Number(curve)] },
  });
  if (curve === DOMAIN_ED25519) {
    const address = key.replace("ed25519:", "");
    return { path, domain: curve, publicKey: address, address };
  }
  const raw = base58Decode(key.replace("secp256k1:", ""));
  return { path, domain: curve, publicKey: `0x04${bytesToHex(raw)}`, address: `0x${keccak256(`0x${bytesToHex(raw)}`).slice(-40)}` };
}

export const isSignRequestedFrom = (hub) => (event) =>
  BigInt(event.from_address) === BigInt(hub) &&
  BigInt(event.keys[0]) === BigInt(hash.getSelectorFromName("SignRequested"));
