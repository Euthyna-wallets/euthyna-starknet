// Email guardians (client/email_guardian.mjs): DKIM header block, RSA steps, guardian id.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { authenticate } from "mailauth";
import * as eg from "../email_guardian.mjs";
import { signedEmail, modulus } from "../scripts/email_vector.mjs";

const pkcs1 = (digestHex) => BigInt(`0x0001${"ff".repeat(202)}003031300d060960864801650304020105000420${digestHex}`);

test("the header block we rebuild is what the DKIM signature signs", async () => {
  const raw = await signedEmail();
  const w = eg.dkimHeaderBlock(raw);
  assert.equal(w.address, "alice@example.com");
  assert.ok(w.header.slice(w.fromAt).startsWith("from:"));
  assert.ok(w.header.slice(w.subjectAt).startsWith("subject:Euthyna recovery 0x"));
  const { result } = eg.rsaSteps(w.signature, modulus());
  assert.equal(result, pkcs1(createHash("sha256").update(Buffer.from(w.header, "latin1")).digest("hex")));
});

test("folded and spaced headers canonicalize the same way as mailauth (relaxed)", async () => {
  // mailauth verifies its own signature over a message whose From is folded.
  const raw = await signedEmail(1n, "Alice   Example\r\n  <alice@example.com>");
  const w = eg.dkimHeaderBlock(raw);
  assert.equal(w.address, "alice@example.com");
  const { result } = eg.rsaSteps(w.signature, modulus());
  assert.equal(result, pkcs1(createHash("sha256").update(Buffer.from(w.header, "latin1")).digest("hex")));
});

test("guardian id binds address, provider key and salt", () => {
  const a = eg.emailGuardianId({ address: "alice@example.com", modulus: 5n, salt: 1n });
  assert.notEqual(a, eg.emailGuardianId({ address: "bob@example.com", modulus: 5n, salt: 1n }));
  assert.notEqual(a, eg.emailGuardianId({ address: "alice@example.com", modulus: 6n, salt: 1n }));
  assert.notEqual(a, eg.emailGuardianId({ address: "alice@example.com", modulus: 5n, salt: 2n }));
});

test("live: a provider's DKIM key from DNS; revoked selectors are refused", { skip: !process.env.LIVE }, async () => {
  const n = await eg.fetchDkimModulus({ selector: "selector1", domain: "outlook.com" });
  assert.equal(n.toString(2).length, 2048);
  await assert.rejects(eg.fetchDkimModulus({ selector: "20230601", domain: "gmail.com" }), /revoked/);
});
void authenticate;
