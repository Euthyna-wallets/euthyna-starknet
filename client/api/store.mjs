// The API's records (vaults and their current state, roles, members, requests, payees, API keys,
// webhooks, events). One document, written atomically; encrypted at rest when a key is given
// (STORE_KEY: 32 bytes hex). It holds vault states and role secrets: keep it private (mode 0600).
//
//   const store = await Store.open({ file, key })   // or Store.memory()
//   store.get("vaults", id) / store.put("vaults", doc) / store.list("roles", (r) => ...) / store.delete(...)
//   store.kv("shielded")  -> { load, save } for the shielded service's proposals
import fs from "node:fs";
import crypto from "node:crypto";
import { decodeStore, encodeStore } from "../relayer/shielded_service.mjs";

const MAGIC = "EUTHYNA_STORE_V1:";

function seal(text, key) {
  if (!key) return text;
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv("aes-256-gcm", key, iv);
  const body = Buffer.concat([c.update(text, "utf8"), c.final()]);
  return MAGIC + Buffer.concat([iv, c.getAuthTag(), body]).toString("base64");
}

function open(text, key) {
  if (!text.startsWith(MAGIC)) return text;
  if (!key) throw new Error("the store is encrypted: set STORE_KEY");
  const raw = Buffer.from(text.slice(MAGIC.length), "base64");
  const d = crypto.createDecipheriv("aes-256-gcm", key, raw.subarray(0, 12));
  d.setAuthTag(raw.subarray(12, 28));
  return Buffer.concat([d.update(raw.subarray(28)), d.final()]).toString("utf8");
}

export const newId = (prefix) => `${prefix}_${crypto.randomBytes(12).toString("base64url")}`;

export class Store {
  constructor({ data = {}, persist = () => {} } = {}) {
    this.data = data;
    this.persistFn = persist;
  }

  static memory() {
    return new Store();
  }

  /** `file`: path of the document; `key`: 32-byte Buffer or hex string (optional). */
  static open({ file, key }) {
    const k = key ? (Buffer.isBuffer(key) ? key : Buffer.from(String(key).replace(/^0x/, ""), "hex")) : null;
    if (k && k.length !== 32) throw new Error("STORE_KEY must be 32 bytes (64 hex characters)");
    const data = fs.existsSync(file) ? decodeStore(open(fs.readFileSync(file, "utf8"), k)) : {};
    const persist = (doc) => {
      const tmp = `${file}.${process.pid}.tmp`;
      fs.writeFileSync(tmp, seal(encodeStore(doc), k), { mode: 0o600 });
      fs.renameSync(tmp, file);
    };
    return new Store({ data, persist });
  }

  persist() {
    this.persistFn(this.data);
  }

  col(name) {
    return (this.data[name] ??= {});
  }

  get(name, id) {
    return this.col(name)[id];
  }

  /** Inserts or replaces `doc` (by `doc.id`). */
  put(name, doc) {
    this.col(name)[doc.id] = doc;
    this.persist();
    return doc;
  }

  update(name, id, patch) {
    const doc = this.get(name, id);
    if (!doc) return undefined;
    Object.assign(doc, typeof patch === "function" ? patch(doc) ?? {} : patch, { updatedAt: new Date().toISOString() });
    this.persist();
    return doc;
  }

  delete(name, id) {
    delete this.col(name)[id];
    this.persist();
  }

  list(name, filter = () => true) {
    return Object.values(this.col(name)).filter(filter);
  }

  /** A text slot (the shielded service keeps its proposals in it). */
  kv(key) {
    return {
      load: () => this.data.$kv?.[key] ?? null,
      save: (text) => {
        (this.data.$kv ??= {})[key] = text;
        this.persist();
      },
    };
  }
}
