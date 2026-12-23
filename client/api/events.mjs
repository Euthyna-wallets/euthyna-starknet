// Events: the vault's activity feed (GET /v1/vaults/:vault/events) and webhooks.
// A delivery is a POST of `{ id, type, vaultId, createdAt, data }` with
//   Euthyna-Signature: t=<unix seconds>,v1=<hex HMAC-SHA256(secret, "<t>.<body>")>
// retried with backoff (1 min, 5 min, 30 min, 2 h, 12 h) until a 2xx.
import crypto from "node:crypto";
import { bad } from "./http.mjs";
import { newId } from "./store.mjs";

export const EVENT_TYPES = [
  "proposal.created", "proposal.approved", "proposal.executed", "proposal.failed", "proposal.cancelled", "proposal.stale",
  "transaction.signed", "transaction.broadcast", "transaction.reverted",
  "request.created", "request.refused", "request.escalated", "request.rejected", "request.executed", "request.failed",
  "role.updated", "member.added", "member.removed", "member.paused",
  "payee.created", "payee.updated", "payee.deleted", "payee.proposed", "payee.confirmed",
  "vault.created", "owners.changed", "bank.opened", "guardian.verified", "api_key.created", "api_key.revoked",
];
const BACKOFF = [60, 300, 1800, 7200, 43200];

export const signPayload = (secret, t, body) => crypto.createHmac("sha256", secret).update(`${t}.${body}`).digest("hex");

/** Checks a delivery (for receivers; the SDK exposes it). `toleranceS`: max age. */
export function verifyWebhook({ secret, header, body, now = Date.now(), toleranceS = 300 }) {
  const parts = Object.fromEntries(String(header ?? "").split(",").map((x) => x.split("=")));
  if (!parts.t || !parts.v1) return false;
  if (Math.abs(now / 1000 - Number(parts.t)) > toleranceS) return false;
  const want = signPayload(secret, parts.t, body);
  return want.length === parts.v1.length && crypto.timingSafeEqual(Buffer.from(want), Buffer.from(parts.v1));
}

export class Events {
  constructor({ store, fetch = globalThis.fetch, now = () => Date.now(), log = () => {} }) {
    Object.assign(this, { store, fetch, now, log });
  }

  emit(vaultId, type, data) {
    const ev = { id: newId("evt"), vaultId, type, createdAt: new Date(this.now()).toISOString(), data };
    this.store.put("events", ev);
    for (const h of this.store.list("webhooks", (w) => w.vaultId === vaultId && w.active && (w.events.includes("*") || w.events.includes(type)))) {
      this.store.put("deliveries", { id: newId("dlv"), webhookId: h.id, eventId: ev.id, attempts: 0, nextAt: this.now(), status: "pending", createdAt: ev.createdAt });
    }
    this.deliver().catch((e) => this.log(`webhooks: ${e.message}`));
    return ev;
  }

  createWebhook(vaultId, { url, events, description }, createdBy) {
    let u;
    try {
      u = new URL(url);
    } catch {
      throw bad("url: an https URL");
    }
    if (u.protocol !== "https:" && !(u.protocol === "http:" && ["localhost", "127.0.0.1"].includes(u.hostname))) throw bad("url: https only");
    const list = events?.length ? events : ["*"];
    for (const e of list) if (e !== "*" && !EVENT_TYPES.includes(e)) throw bad(`unknown event ${e}`);
    const secret = `whsec_${crypto.randomBytes(24).toString("base64url")}`;
    const doc = { id: newId("whk"), vaultId, url: u.toString(), events: list, description: description ?? null, secret, active: true, createdBy, createdAt: new Date(this.now()).toISOString(), lastDelivery: null };
    this.store.put("webhooks", doc);
    return { webhook: publicWebhook(doc), secret };
  }

  /** Sends what is due (called after each event and by the service loop). */
  async deliver() {
    if (this.delivering) return;
    this.delivering = true;
    try {
      const due = this.store.list("deliveries", (d) => d.status === "pending" && d.nextAt <= this.now());
      for (const d of due) {
        const h = this.store.get("webhooks", d.webhookId);
        const ev = this.store.get("events", d.eventId);
        if (!h || !h.active || !ev) {
          this.store.update("deliveries", d.id, { status: "dropped" });
          continue;
        }
        const body = JSON.stringify(ev);
        const t = Math.floor(this.now() / 1000);
        let status = 0;
        let error = null;
        try {
          const res = await this.fetch(h.url, { method: "POST", headers: { "content-type": "application/json", "user-agent": "Euthyna-Webhooks/1", "euthyna-signature": `t=${t},v1=${signPayload(h.secret, t, body)}`, "euthyna-event": ev.type, "euthyna-delivery": d.id }, body, signal: AbortSignal.timeout(10_000) });
          status = res.status;
        } catch (e) {
          error = String(e.message ?? e).slice(0, 200);
        }
        const ok = status >= 200 && status < 300;
        const attempts = d.attempts + 1;
        this.store.update("deliveries", d.id, ok ? { status: "delivered", attempts, responseStatus: status } : attempts > BACKOFF.length ? { status: "failed", attempts, responseStatus: status, error } : { attempts, nextAt: this.now() + BACKOFF[attempts - 1] * 1000, responseStatus: status, error });
        this.store.update("webhooks", h.id, { lastDelivery: { at: new Date(this.now()).toISOString(), status, ok, error } });
      }
    } finally {
      this.delivering = false;
    }
  }
}

export const publicWebhook = ({ secret: _s, ...w }) => w;
