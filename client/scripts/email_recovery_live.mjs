// Live: recovery of a shielded vault by an email guardian, proved on Sepolia. The guardian's email
// (DKIM-signed, subject holding the approval digest) is checked inside the proof; nothing of it is
// published. The DKIM key is the repository's test key (client/test/fixtures): a real provider's
// email works the same way, with that provider's key pinned in the guardian's id.
//   node scripts/email_recovery_live.mjs
import fs from "node:fs";
import nodeHttp from "node:http";
import os from "node:os";
import path from "node:path";
import { Account, RpcProvider, num } from "starknet";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import * as v from "../vault.mjs";
import * as sh from "../shielded.mjs";
import * as eg from "../email_guardian.mjs";
import { signedEmail, modulus } from "./email_vector.mjs";

const DIR = path.join(os.homedir(), ".starknet-credentials");
const state = JSON.parse(fs.readFileSync(path.join(DIR, "sepolia-euthyna.json"), "utf8"));
const RPC = process.env.STARKNET_RPC ?? "https://api.zan.top/public/starknet-sepolia/rpc/v0_10";
const PROVER = process.env.PROVER_URL ?? "http://127.0.0.1:3000";
const provider = new RpcProvider({ nodeUrl: RPC });
const key = JSON.parse(fs.readFileSync(path.join(DIR, "sepolia-deployer.json"), "utf8"));
const account = new Account({ provider, address: key.address, signer: key.private_key });
const contract = state.bundler.shielded;
const price = async () => (BigInt((await provider.getBlockWithTxHashes("latest")).l2_gas_price.price_in_fri) * 105n) / 100n;
const bounds = async (l2) => ({ resourceBounds: { l1_gas: { max_amount: 0n, max_price_per_unit: 70_000_000_000_000n }, l2_gas: { max_amount: l2, max_price_per_unit: await price() }, l1_data_gas: { max_amount: 60_000n, max_price_per_unit: 2_000_000_000n } } });
const blobOf = (st) => [sh.stateCommitment(st)]; // the sealed blob is shown by shielded_live.mjs
let lastBlock = 0;

async function prove(virtualCalldata, block) {
  const virtualTx = {
    type: "INVOKE", version: "0x3", sender_address: num.toHex(contract), calldata: virtualCalldata.map((x) => num.toHex(x)), signature: [], nonce: "0x0",
    resource_bounds: { l1_gas: { max_amount: "0x0", max_price_per_unit: "0x0" }, l2_gas: { max_amount: "0x3b9aca00", max_price_per_unit: "0x0" }, l1_data_gas: { max_amount: "0x0", max_price_per_unit: "0x0" } },
    tip: "0x0", paymaster_data: [], account_deployment_data: [], nonce_data_availability_mode: "L1", fee_data_availability_mode: "L1",
  };
  const t0 = Date.now();
  const out = await new Promise((resolve, reject) => {
    const url = new URL(PROVER);
    const req = nodeHttp.request({ hostname: url.hostname, port: url.port, method: "POST", headers: { "Content-Type": "application/json" }, timeout: 0 }, (res) => {
      let d = "";
      res.on("data", (c) => (d += c));
      res.on("end", () => resolve(JSON.parse(d)));
    });
    req.on("error", reject);
    req.end(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "starknet_proveTransaction", params: { block_id: { block_number: block }, transaction: virtualTx } }));
  });
  if (out.error) throw new Error(`prover: ${JSON.stringify(out.error).slice(0, 3000)}`);
  return { ...out.result, seconds: (Date.now() - t0) / 1000, now: BigInt((await provider.getBlockWithTxHashes(block)).timestamp) };
}

async function act(st, action, approvals) {
  const newSalt = v.randomSecret();
  // The next state depends on the proving block's time (delays): fix the block first.
  while ((await provider.getBlockNumber()) - 5 < lastBlock) await new Promise((r) => setTimeout(r, 5000));
  const block = (await provider.getBlockNumber()) - 5;
  const now = BigInt((await provider.getBlockWithTxHashes(block)).timestamp);
  const next = sh.nextState(st, action, { newSalt, now });
  const blob = blobOf(next);
  const request = { state: st, action, approvals, newSalt, blobHash: sh.blobHash(blob) };
  const proved = await prove(sh.authorizeActionsCalldata(contract, [request]), block);
  const entries = sh.decodeBatchMessage(proved.l2_to_l1_messages[0].payload);
  if (entries[0].newCommitment !== sh.stateCommitment(next)) {
    throw new Error("next state mismatch");
  }
  const { transaction_hash } = await account.execute(
    { contractAddress: contract, entrypoint: "publish_batch", calldata: sh.publishBatchCalldata(entries, [blob]).map((x) => num.toHex(x)) },
    { tip: 0n, proof: proved.proof, proofFacts: proved.proof_facts, ...(await bounds(1_200_000_000n)) },
  );
  const receipt = await provider.waitForTransaction(transaction_hash);
  if (receipt.execution_status !== "SUCCEEDED") throw new Error(`publish reverted: ${receipt.revert_reason}`);
  lastBlock = receipt.block_number;
  console.log(`${Object.keys(action)[0]}: proof ${proved.seconds.toFixed(0)} s, published ${transaction_hash}, fee ${Number(BigInt(receipt.actual_fee.amount)) / 1e18} STRK`);
  return next;
}

// A vault: one Ethereum owner, one email guardian (alice@example.com), recovery without delay.
const n = modulus();
const salt = v.randomSecret();
const guardian = v.owner(eg.SIGNER_EMAIL, eg.emailGuardianId({ address: "alice@example.com", modulus: n, salt }));
const ownerKey = generatePrivateKey();
const first = { idSeed: v.randomSecret(), config: { owners: [v.owner(v.OWNER_ETHEREUM, privateKeyToAccount(ownerKey).address)], threshold: 1, guardians: [guardian], guardianThreshold: 1, adminDelay: 0, recoveryDelay: 0 }, nonce: 0n, pendingKind: 0n, pendingHash: 0n, pendingAfter: 0n, salt: v.randomSecret() };
{
  const blob = blobOf(first);
  const { transaction_hash } = await account.execute({ contractAddress: contract, entrypoint: "create", calldata: [sh.stateCommitment(first), BigInt(blob.length), ...blob].map((x) => num.toHex(x)) }, await bounds(50_000_000n));
  lastBlock = (await provider.waitForTransaction(transaction_hash)).block_number;
  console.log("vault created", transaction_hash);
}
// The owner lost its key: the guardian sends one email naming the recovery.
const newOwner = privateKeyToAccount(generatePrivateKey());
const recovery = { ProposeRecovery: { owners: [v.owner(v.OWNER_ETHEREUM, newOwner.address)], threshold: 1 } };
const chainId = BigInt(await provider.getChainId());
const digest = sh.approvalDigest({ chainId, contract: BigInt(contract), commitment: sh.stateCommitment(first), actionHash: sh.actionHash(recovery) });
const raw = await signedEmail(digest);
const { felts } = eg.emailSignatureFelts(raw, { modulus: n, salt });
console.log(`email: subject "Euthyna recovery ${eg.approvalSubject(digest).slice(0, 14)}…", ${felts.length} felts of witness`);
const pending = await act(first, recovery, [{ signer: guardian, signature: felts }]);
const recovered = await act(pending, { ApplyPending: { ...first.config, owners: recovery.ProposeRecovery.owners, threshold: 1 } }, []);
console.log("new owner", newOwner.address, "threshold", recovered.config.threshold, "- the guardian's address and email appear nowhere on chain");
