// Builds a DKIM-signed recovery email with a fixed test key (client/test/fixtures) and prints the
// Cairo test vector for cairo/tests/test_email.cairo.
import fs from "node:fs";
import { dkimSign } from "mailauth/lib/dkim/sign.js";
import { createPrivateKey } from "node:crypto";
import * as eg from "../email_guardian.mjs";

const pem = fs.readFileSync(new URL("../test/fixtures/dkim-test-key.pem", import.meta.url), "utf8");
const DIGEST = 0x4a3b2c1d0e0f00112233445566778899aabbccddeeff00112233445566778n;
export async function signedEmail(digest = DIGEST, from = "Alice <alice@example.com>", subject = `Euthyna recovery ${eg.approvalSubject(digest)}`) {
  const message = [
    `From: ${from}`,
    "To: recovery@euthyna.io",
    `Subject: ${subject}`,
    "Date: Fri, 18 Dec 2026 10:00:00 +0000",
    "Message-ID: <recovery-1@example.com>",
    "",
    "I approve this recovery.",
    "",
  ].join("\r\n");
  const out = await dkimSign(message, { signTime: new Date("2026-12-18T10:00:00Z"), signatureData: [{ signingDomain: "example.com", selector: "test", privateKey: pem, algorithm: "rsa-sha256", canonicalization: "relaxed/relaxed" }] });
  return out.signatures + message;
}
export const modulus = () => {
  const jwk = createPrivateKey(pem).export({ format: "jwk" });
  return BigInt(`0x${Buffer.from(jwk.n, "base64url").toString("hex")}`);
};

if (process.argv[1] === new URL(import.meta.url).pathname) {
  const raw = await signedEmail();
  const n = modulus();
  const { felts, witness } = eg.emailSignatureFelts(raw, { modulus: n, salt: 7n });
  console.log("id", `0x${eg.emailGuardianId({ address: witness.address, modulus: n, salt: 7n }).toString(16)}`);
  console.log("digest", `0x${DIGEST.toString(16)}`);
  console.log("felts", felts.map((x) => `0x${x.toString(16)}`).join(","));
}
