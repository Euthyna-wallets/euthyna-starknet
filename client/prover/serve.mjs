// Runs the prover gateway (client/prover/gateway.mjs) next to a prover:
//   GATEWAY_KEY=~/.euthyna/gateway.key PROVER_URL=http://127.0.0.1:3000 \
//   ALLOWED_SENDERS=0x<shared gate>,0x<shielded vaults> PORT=8443 node prover/serve.mjs
// The key file holds 32 random bytes (created on first run, mode 600); `GET /key` gives clients
// the public key to seal requests to (pin it in the bundler's config).
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { boxKeyFromSeed } from "../state_box.mjs";
import { createGateway, proverForward } from "./gateway.mjs";

const file = (process.env.GATEWAY_KEY ?? "~/.euthyna/gateway.key").replace(/^~/, os.homedir());
if (!fs.existsSync(file)) {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  fs.writeFileSync(file, crypto.getRandomValues(new Uint8Array(32)), { mode: 0o600 });
}
const key = await boxKeyFromSeed(new Uint8Array(fs.readFileSync(file)));
const allowedSenders = (process.env.ALLOWED_SENDERS ?? "").split(",").filter(Boolean);
if (!allowedSenders.length) throw new Error("ALLOWED_SENDERS: the shared gate and shielded vaults addresses");
const { server } = createGateway({
  key, allowedSenders, forward: proverForward(process.env.PROVER_URL ?? "http://127.0.0.1:3000"),
  // Metadata only, to stdout (no file): id, size, duration, status.
  log: (l) => console.log(JSON.stringify(l)),
});
server.listen(Number(process.env.PORT ?? 8443), process.env.HOST ?? "127.0.0.1", () =>
  console.log(`prover gateway on ${server.address().port}, key ${Buffer.from(key.publicKey).toString("base64")}`),
);
