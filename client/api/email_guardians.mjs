// Email guardians (ZK Email): a guardian is a mailbox, never stored. To become one, it sends an
// email to the recovery address; to approve a recovery, another whose subject holds the approval
// digest. The DKIM signature of each email is checked here (to refuse junk early) and inside the
// proof (cairo/src/email.cairo), which also checks the address against the guardian's id: a hash
// of the address, its provider's DKIM key and a salt. Only the salt, the key and the provider's
// domain are kept.
import crypto from "node:crypto";
import * as eg from "../email_guardian.mjs";
import { bad, conflict, notFound } from "./http.mjs";
import { newId } from "./store.mjs";

const hex = (x) => `0x${BigInt(x).toString(16)}`;
const randomFelt = () => BigInt(`0x${crypto.randomBytes(31).toString("hex")}`);
const mask = (address) => {
  const [user, domain] = String(address).split("@");
  return `${user.slice(0, 1)}•••@${domain}`;
};
export const subjectOf = (raw) => /^subject:[ \t]*(.*(?:\r?\n[ \t].*)*)/im.exec(Buffer.isBuffer(raw) ? raw.toString("latin1") : raw)?.[1]?.replace(/\r?\n[ \t]+/g, " ").trim() ?? "";

/** RSA-SHA256 check of the DKIM-signed header block against the provider's key. */
function dkimValid(header, signature, modulus) {
  const b64u = (x) => Buffer.from(BigInt(x).toString(16).padStart(512, "0"), "hex").toString("base64url");
  const key = crypto.createPublicKey({ key: { kty: "RSA", n: b64u(modulus), e: "AQAB" }, format: "jwk" });
  return crypto.verify("RSA-SHA256", Buffer.from(header, "latin1"), key, Buffer.from(BigInt(signature).toString(16).padStart(512, "0"), "hex"));
}

export class EmailGuardians {
  /** `address`: where guardians write (Cloudflare Email Routing -> the API). */
  constructor({ store, events, api, address = "proof@recover.euthyna.io", fetchModulus = eg.fetchDkimModulus, log = () => {} }) {
    Object.assign(this, { store, events, api, address, fetchModulus, log });
  }

  /** An owner asks a mailbox to become a guardian: what it must send. */
  start(vaultId, by) {
    const token = `pg_${crypto.randomBytes(9).toString("base64url")}`;
    const doc = { id: newId("gdn"), vaultId, token, status: "waiting", createdBy: by, createdAt: new Date().toISOString() };
    this.store.put("emailGuardians", doc);
    return this.view(doc);
  }

  view(g) {
    return { id: g.id, status: g.status, to: this.address, subject: `euthyna guardian ${g.token}`, mailbox: g.hint ?? null, provider: g.domain ?? null, guardianId: g.guardianId ? hex(g.guardianId) : null, createdAt: g.createdAt, error: g.error ?? null };
  }

  get(vaultId, id) {
    const g = this.store.get("emailGuardians", id);
    if (!g || g.vaultId !== vaultId) throw notFound("email guardian");
    return g;
  }

  list(vaultId) {
    return this.store.list("emailGuardians", (g) => g.vaultId === vaultId).map((g) => this.view(g));
  }

  async parse(raw) {
    const w = eg.dkimHeaderBlock(raw);
    const modulus = await this.fetchModulus({ selector: w.selector, domain: w.domain });
    if (!dkimValid(w.header, w.signature, modulus)) throw bad("DKIM signature does not verify");
    return { ...w, modulus };
  }

  /** An email to the recovery address: an enrollment or an approval. */
  async receive(raw) {
    const subject = subjectOf(raw);
    const enroll = /euthyna guardian (pg_[A-Za-z0-9_-]+)/i.exec(subject);
    if (enroll) return this.enroll(raw, enroll[1]);
    const digest = /0x[0-9a-f]{64}/i.exec(subject);
    if (digest) return this.approve(raw, BigInt(digest[0]));
    return { ignored: true };
  }

  async enroll(raw, token) {
    const g = this.store.list("emailGuardians", (x) => x.token === token)[0];
    if (!g) return { ignored: true };
    if (g.status === "verified") return { status: "verified" };
    try {
      const w = await this.parse(raw);
      const salt = randomFelt();
      const guardianId = eg.emailGuardianId({ address: w.address, modulus: w.modulus, salt });
      this.store.update("emailGuardians", g.id, { status: "verified", guardianId, salt, modulus: w.modulus, domain: w.domain, hint: mask(w.address), verifiedAt: new Date().toISOString(), error: null });
      this.events.emit(g.vaultId, "guardian.verified", { guardian: g.id, provider: w.domain });
      return { status: "verified" };
    } catch (e) {
      this.store.update("emailGuardians", g.id, { status: "failed", error: String(e.message).slice(0, 200) });
      return { status: "failed" };
    }
  }

  async approve(raw, digest) {
    const p = [...this.api.shielded.proposals.values()].find((x) => BigInt(x.digest) === digest && x.status === "pending");
    if (!p) return { ignored: true };
    const w = await this.parse(raw);
    const emailApprovers = p.approvers.filter((o) => BigInt(o.kind) === 3n);
    const vaultId = this.api.vaultIdOf(p);
    for (const g of this.store.list("emailGuardians", (x) => x.vaultId === vaultId && x.status === "verified")) {
      const id = eg.emailGuardianId({ address: w.address, modulus: g.modulus, salt: g.salt });
      if (!emailApprovers.some((o) => BigInt(o.id) === id)) continue;
      const { felts } = eg.emailSignatureFelts(raw, { modulus: g.modulus, salt: g.salt });
      await this.api.shielded.approve(p.id, { signer: { kind: 3, id }, signature: felts });
      this.events.emit(vaultId, "proposal.approved", { proposal: p.id, by: "email guardian", approvals: p.approvals.length, threshold: p.threshold });
      return { status: "approved", proposal: p.id };
    }
    throw conflict("this mailbox is not a guardian of that proposal");
  }
}
