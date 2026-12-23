// The browser SDK (client/browser.mjs): bundles for the browser without Node built-ins, and runs
// without Buffer.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { build } from "esbuild";

test("bundles for the browser (no node: imports)", async () => {
  const out = await build({ entryPoints: [new URL("../browser.mjs", import.meta.url).pathname], bundle: true, platform: "browser", format: "esm", write: false, logLevel: "silent" });
  assert.equal(out.errors.length, 0);
  const code = out.outputFiles[0].text;
  assert.ok(!/from\s*"node:/.test(code) && !/require\("node:/.test(code));
});

test("runs without Buffer: role request, sealed state, Bitcoin and Solana targets", () => {
  const script = `
    // Any Buffer use from the SDK's own files fails (dependencies may use theirs in Node).
    for (const name of ["from", "alloc", "concat", "isBuffer", "allocUnsafe"]) {
      const original = Buffer[name];
      Buffer[name] = function (...args) {
        const stack = new Error().stack.split("\\n").slice(2).find((l) => !l.includes("node:"));
        if (stack && stack.includes("/client/") && !stack.includes("node_modules")) throw new Error("Buffer used by the SDK: " + stack);
        return original.apply(this, args);
      };
    }
    const sdk = await import(${JSON.stringify(new URL("../browser.mjs", import.meta.url).href)});
    const { gate, shielded, stateBox, payloads, vault } = sdk;
    const role = gate.newRole({ gate: 1n, vault: 2n, roleKey: "0x1234", policy: { expiresAt: 2e9, chains: [{ id: 8453, native: 0 }], prices: [{ pair: "ETH/USD", reference: 3000n * 10n ** 18n }], maxValue: 0, maxGasCost: 10n ** 16n, allowedTargets: [], erc20Limits: [], erc20Recipients: [], salt: 1n }, walletSecret: 5n, roleSecret: 7n });
    const tree = new gate.RoleTree(); tree.set(0, role.leaf);
    const tx = { chainId: 8453, nonce: 0, to: "0x2222222222222222222222222222222222222222", value: 0n, data: "0x", gas: 21000n, maxFeePerGas: 2n, maxPriorityFeePerGas: 1n };
    const q = gate.roleRequest({ chainId: 1n, gate: 1n, role, index: 0, tree, tx, note: { windowStart: 0n, spent: 0n, salt: 1n }, newSalt: 2n });
    gate.authorizeBatchExecuteCalldata(1n, [q]);
    const key = await stateBox.randomBoxKey();
    const st = shielded.firstState({ seed: 1n, config: { owners: [vault.owner(0, 1n)], threshold: 1, guardians: [], guardianThreshold: 0, adminDelay: 0, recoveryDelay: 0 } });
    const blob = await stateBox.sealState({ state: st, recipients: [key.publicKey] });
    const opened = await stateBox.openState({ blob, boxKey: key });
    if (shielded.stateCommitment(opened.state) !== shielded.stateCommitment(st)) throw new Error("state");
    const btc = payloads.payloadTargets({ bitcoin: { network: "bitcoin", version: 1, locktime: 17, pubkeyHash: "1d0f172a0ecb48aee1be1f2687d2963ae33f71a1", inputs: [{ txid: "fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f", vout: 0, amount: 625000000, sequence: 0xffffffee }, { txid: "ef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a", vout: 1, amount: 600000000, sequence: 0xffffffff }], outputs: [{ amount: 112340000, script: "76a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac" }, { amount: 223450000, script: "76a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac" }] } });
    if (btc.targets[1].hash !== 0xc37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670n) throw new Error("bip143");
    const sol = payloads.solanaMessage({ keys: ["aa".repeat(32), "bb".repeat(32), "00".repeat(32)], instructions: [{ program: 2, accounts: [0, 1], data: "020000000065cd1d00000000" }] });
    if (payloads.payloadTargets({ solana: { cluster: "solana", message: sol } }).digest !== 0x2bd2a2e7348824f71baf53f7046ae8635725bcd795b1263f7119fef203455d85n) throw new Error("solana");
    payloads.p2wpkh("0x04" + "11".repeat(64), "bitcoin");
    console.log("ok");
  `;
  const run = spawnSync(process.execPath, ["--input-type=module", "-e", script], { encoding: "utf8" });
  assert.equal(run.status, 0, run.stderr);
  assert.equal(run.stdout.trim(), "ok");
});
