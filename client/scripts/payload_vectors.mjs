// Vectors for cairo/tests/test_payloads.cairo (client/role_payloads.mjs).
import { encodeAbiParameters, encodeFunctionData, hashDomain, hashMessage, hashTypedData, keccak256, parseAbi, toHex } from "viem";
import * as rp from "../role_payloads.mjs";
import { hashTypedData as _htd } from "viem";

const out = (k, v) => console.log(k, typeof v === "bigint" ? `0x${v.toString(16)}` : v);
// BIP143 (P2WPKH example of the BIP)
const btc = {
  network: "bitcoin", version: 1, locktime: 17, pubkeyHash: "1d0f172a0ecb48aee1be1f2687d2963ae33f71a1",
  inputs: [
    { txid: "fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f", vout: 0, amount: 625000000, sequence: 0xffffffee },
    { txid: "ef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a", vout: 1, amount: 600000000, sequence: 0xffffffff },
  ],
  outputs: [
    { amount: 112340000, script: "76a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac" },
    { amount: 223450000, script: "76a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac" },
  ],
};
const sig = rp.bip143Sighashes(btc, btc.pubkeyHash);
out("btc_sighash_1", sig[1]);
out("btc_sighash_0", sig[0]);
out("btc_digest", rp.digestOf(sig));
// EIP-712 Permit
const domain = { name: "USD Coin", version: "2", chainId: 8453, verifyingContract: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" };
const types = { Permit: [{ name: "owner", type: "address" }, { name: "spender", type: "address" }, { name: "value", type: "uint256" }, { name: "nonce", type: "uint256" }, { name: "deadline", type: "uint256" }] };
const message = { owner: "0x5e1f5e1f5e1f5e1f5e1f5e1f5e1f5e1f5e1f5e1f", spender: "0x2222222222222222222222222222222222222222", value: 5000000n, nonce: 0n, deadline: 1900000000n };
const typeHash = keccak256(toHex("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)"));
const encoded = encodeAbiParameters([{ type: "bytes32" }, { type: "address" }, { type: "address" }, { type: "uint256" }, { type: "uint256" }, { type: "uint256" }], [typeHash, message.owner, message.spender, message.value, message.nonce, message.deadline]);
const ds = hashDomain({ domain, types: { EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "chainId", type: "uint256" }, { name: "verifyingContract", type: "address" }] } });
out("permit_domain_separator", BigInt(ds));
out("permit_type_hash", BigInt(typeHash));
out("permit_encoded", encoded);
out("permit_digest_viem", BigInt(hashTypedData({ domain, types, primaryType: "Permit", message })));
out("permit_digest_ours", rp.typedDigest(ds, encoded));
// personal_sign
out("personal_digest", BigInt(hashMessage("Sign in to Euthyna: 42")));
out("personal_hex", toHex("Sign in to Euthyna: 42"));
out("personal_keccak", BigInt(keccak256(toHex("Sign in to Euthyna: 42"))));
// Solana: SystemProgram transfer self -> recipient, 0.5 SOL; then SPL TransferChecked
const self = "aa".repeat(32);
const recipient = "bb".repeat(32);
const system = "00".repeat(32);
const lamports = Buffer.alloc(8);
lamports.writeBigUInt64LE(500_000_000n);
const transfer = rp.solanaMessage({ keys: [self, recipient, system], header: [1, 0, 1], instructions: [{ program: 2, accounts: [0, 1], data: `02000000${lamports.toString("hex")}` }] });
out("sol_transfer", transfer);
out("sol_transfer_v0", rp.solanaMessage({ v0: true, keys: [self, recipient, system], header: [1, 0, 1], instructions: [{ program: 2, accounts: [0, 1], data: `02000000${lamports.toString("hex")}` }] }));
out("sol_transfer_keccak", BigInt(keccak256(transfer)));
const budget = "0306466fe5211732ffecadba72c39be7bc8ce5bbc5f7126b2c439b3a40000000"; // ComputeBudget111...
const cu = Buffer.alloc(5); cu[0] = 2; cu.writeUInt32LE(200000, 1);
const two = rp.solanaMessage({ keys: [self, recipient, system, budget], header: [1, 0, 2], instructions: [{ program: 3, accounts: [], data: cu.toString("hex") }, { program: 2, accounts: [0, 1], data: `02000000${lamports.toString("hex")}` }] });
out("sol_two", two);

const abi = parseAbi(["function swap(bytes data, address[] path, uint256 flags)"]);
const A = "0x1111111111111111111111111111111111111111", B = "0x2222222222222222222222222222222222222222", C = "0x3333333333333333333333333333333333333333";
out("dyn_ok", encodeFunctionData({ abi, functionName: "swap", args: ["0xdeadbeef", [A, B, A], 0x1201n] }));
out("dyn_bad_path", encodeFunctionData({ abi, functionName: "swap", args: ["0xdeadbeef", [A, C], 0x1201n] }));
out("dyn_bad_bytes", encodeFunctionData({ abi, functionName: "swap", args: ["0xdeadbeee", [A], 0x1201n] }));
out("dyn_long_path", encodeFunctionData({ abi, functionName: "swap", args: ["0xdeadbeef", [A, B, A, B], 0x1201n] }));
out("dyn_bad_flags", encodeFunctionData({ abi, functionName: "swap", args: ["0xdeadbeef", [A], 0x1202n] }));
out("deadbeef_keccak", BigInt(keccak256("0xdeadbeef")));

// EIP-7702 and Hyperliquid
const auth = rp.payloadTargets({ delegation: { chainId: 8453, address: "0x63c0c19a282a1b52b07dd5a65b58948a07dae32b", nonce: 3 } });
out("auth_digest", auth.digest);
const hl = rp.hyperliquidApproveAgent({ agentAddress: "0x1111111111111111111111111111111111111111", agentName: "session-1", nonce: 1766000000000n, testnet: true });
out("hl_ds", hl.payload.typed.domainSeparator);
out("hl_type", hl.permission.typeHash);
out("hl_encoded", hl.payload.typed.encoded);
out("hl_digest_ours", rp.payloadTargets(hl.payload).digest);
out("hl_digest_viem", BigInt(_htd({ domain: { name: "HyperliquidSignTransaction", version: "1", chainId: 421614, verifyingContract: "0x0000000000000000000000000000000000000000" }, types: { "HyperliquidTransaction:ApproveAgent": [{ name: "hyperliquidChain", type: "string" }, { name: "agentAddress", type: "address" }, { name: "agentName", type: "string" }, { name: "nonce", type: "uint64" }] }, primaryType: "HyperliquidTransaction:ApproveAgent", message: { hyperliquidChain: "Testnet", agentAddress: "0x1111111111111111111111111111111111111111", agentName: "session-1", nonce: 1766000000000n } })));
out("hl_testnet_keccak", BigInt(keccak256(toHex("Testnet"))));
