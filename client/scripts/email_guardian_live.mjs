// Live, with a real email: a mailbox becomes a guardian by sending one email, then recovers the
// vault for a new wallet by sending a second one. The mail goes through the real path: MX of
// recover.euthyna.io → Cloudflare Email Routing → Worker → api.euthyna.io → DKIM checked → proof.
// The sender here is Cloudflare's sending API (a DKIM-signed mailbox on notify.euthyna.io); any
// mailbox works the same way (Gmail, Outlook, Proton...).
//   CF_TOKEN=… CF_ACCOUNT=… MAIL_FROM=no-reply@notify.euthyna.io node scripts/email_guardian_live.mjs
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { EuthynaClient } from "../api/client.mjs";

const baseUrl = process.env.EUTHYNA_API_URL ?? "https://api.euthyna.io";
const t0 = Date.now();
const at = () => `[${((Date.now() - t0) / 1000).toFixed(0)} s]`;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function sendMail(to, subject) {
  const res = await fetch(`https://api.cloudflare.com/client/v4/accounts/${process.env.CF_ACCOUNT}/email/sending/send`, {
    method: "POST", headers: { authorization: `Bearer ${process.env.CF_TOKEN}`, "content-type": "application/json" },
    body: JSON.stringify({ to, from: { address: process.env.MAIL_FROM, name: "Guardian" }, subject, text: "ok" }),
  });
  const body = await res.json();
  if (!body.success) throw new Error(`mail: ${JSON.stringify(body)}`);
}
async function until(what, fn, ms = 600_000) {
  const end = Date.now() + ms;
  for (;;) { const v = await fn(); if (v) return v; if (Date.now() > end) throw new Error(`timeout: ${what}`); await sleep(5000); }
}

const owner = privateKeyToAccount(generatePrivateKey());
const A = await EuthynaClient.signIn({ baseUrl, account: owner });
const vault = await A.vaults.create({ name: "Mailbox guardian", owners: [{ address: owner.address }], threshold: 1, adminDelayHours: 0 });
console.log(`${at()} vault ${vault.id.slice(0, 12)}…`);
const g = await A.post(`/v1/vaults/${vault.id}/guardians/email`);
await sendMail(g.to, g.subject);
console.log(`${at()} enrollment email sent to ${g.to}: "${g.subject}"`);
const enrolled = await until("enrollment", async () => { const x = await A.get(`/v1/vaults/${vault.id}/guardians/email/${g.id}`); if (process.env.VERBOSE) console.log(at(), x.status); if (x.status === "failed") throw new Error(x.error); return x.status === "verified" && x; });
console.log(`${at()} mailbox verified by DKIM: ${enrolled.mailbox} (${enrolled.provider})`);
const change = await A.post(`/v1/vaults/${vault.id}/owners/changes`, { owners: [{ address: owner.address }], threshold: 1, guardians: [{ guardian: g.id, name: "Mailbox" }], guardianThreshold: 1, adminDelayHours: 0, recoveryDelayDays: 0 });
await A.proposals(vault.id).approve(change.id, owner);
await A.proposals(vault.id).wait(change.id);
await until("guardian applied", async () => (await A.vaults.get(vault.id)).guardians.length === 1 && !(await A.vaults.get(vault.id)).pending);
console.log(`${at()} the mailbox is a guardian (proved)`);
const fresh = privateKeyToAccount(generatePrivateKey());
const anon = new EuthynaClient({ baseUrl });
const rec = await anon.post("/v1/recoveries", { vault: vault.id, owners: [{ address: fresh.address }], threshold: 1 });
await sendMail(rec.emailGuardians.to, rec.emailGuardians.subject);
console.log(`${at()} recovery email sent: "${rec.emailGuardians.subject}"`);
const st = await until("recovery proved", async () => { const s = await anon.get(`/v1/recoveries/${vault.id}/${rec.proposal}`); if (process.env.VERBOSE) console.log(at(), JSON.stringify(s)); if (s.status === "failed") throw new Error(JSON.stringify(s)); return s.appliesAt && s; }, 1_200_000);
console.log(`${at()} recovery proved from the email: applies at ${st.appliesAt}`);
const N = await EuthynaClient.signIn({ baseUrl, account: fresh });
const v2 = await until("new owner", async () => (await N.vaults.list()).data.find((v) => v.id === vault.id), 900_000);
console.log(`${at()} the new wallet owns the vault: ${v2.owners.map((o) => o.address).join(", ")}`);
