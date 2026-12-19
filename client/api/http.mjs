// HTTP plumbing of the API: a small router with path parameters, JSON bodies, typed errors,
// pagination and idempotent POSTs. No framework: the API runs next to the relayer in one process.
import crypto from "node:crypto";

export class ApiError extends Error {
  /** `status`: HTTP status; `code`: stable machine code (see docs/API.md, "Errors"). */
  constructor(status, code, message, details) {
    super(message);
    Object.assign(this, { status, code, details });
  }
}
export const bad = (message, details) => new ApiError(400, "invalid_request", message, details);
export const unauthorized = (message = "missing or invalid credentials") => new ApiError(401, "unauthorized", message);
export const forbidden = (message = "not allowed") => new ApiError(403, "forbidden", message);
export const notFound = (what = "resource") => new ApiError(404, "not_found", `${what} not found`);
export const conflict = (message) => new ApiError(409, "conflict", message);

/** Bigints leave as 0x strings, bytes as 0x hex. */
export const toJson = (body) =>
  JSON.stringify(body, (_, v) => (typeof v === "bigint" ? `0x${v.toString(16)}` : v instanceof Uint8Array ? `0x${Buffer.from(v).toString("hex")}` : v));

export function send(res, status, body, headers = {}) {
  res.writeHead(status, { "Content-Type": "application/json", ...headers });
  res.end(body === undefined ? "" : toJson(body));
}

export const readBody = (req, limit = 1_000_000) =>
  new Promise((resolve, reject) => {
    let data = "";
    req.on("data", (c) => {
      data += c;
      if (data.length > limit) reject(new ApiError(413, "too_large", "body too large"));
    });
    req.on("end", () => {
      if (!data) return resolve({});
      try {
        resolve(JSON.parse(data));
      } catch {
        reject(bad("body is not JSON"));
      }
    });
    req.on("error", reject);
  });

/** `{ data, nextCursor }` over items sorted newest first (`createdAt`, then `id`). */
export function paginate(items, query) {
  const limit = Math.min(Math.max(Number(query.get("limit") ?? 50) || 50, 1), 200);
  const sorted = [...items].sort((a, b) => String(b.createdAt ?? "").localeCompare(String(a.createdAt ?? "")) || String(b.id).localeCompare(String(a.id)));
  const cursor = query.get("cursor");
  const start = cursor ? sorted.findIndex((x) => String(x.id) === cursor) + 1 : 0;
  const page = sorted.slice(start, start + limit);
  return { data: page, nextCursor: start + limit < sorted.length ? String(page.at(-1).id) : null };
}

export class Router {
  constructor() {
    this.routes = [];
  }

  /** `path`: "/v1/vaults/:vault/proposals/:id"; `handler(ctx)` returns the body (or `{ status, body }`). */
  add(method, path, handler, meta = {}) {
    const names = [];
    const re = new RegExp(`^${path.replace(/:(\w+)/g, (_, n) => (names.push(n), "([^/]+)"))}$`);
    this.routes.push({ method, path, re, names, handler, meta });
    return this;
  }

  match(method, pathname) {
    let allowed = false;
    for (const r of this.routes) {
      const m = r.re.exec(pathname);
      if (!m) continue;
      allowed = true;
      if (r.method !== method) continue;
      return { route: r, params: Object.fromEntries(r.names.map((n, i) => [n, decodeURIComponent(m[i + 1])])) };
    }
    return allowed ? "method" : null;
  }
}

/** Replays the first answer to a POST carrying the same `Idempotency-Key` (24 h). */
export class Idempotency {
  constructor(ttlMs = 86_400_000) {
    this.ttlMs = ttlMs;
    this.seen = new Map();
  }

  key(principalId, req) {
    const k = req.headers["idempotency-key"];
    return k ? crypto.createHash("sha256").update(`${principalId}:${req.url}:${k}`).digest("hex") : null;
  }

  get(k) {
    const hit = k && this.seen.get(k);
    if (!hit) return null;
    if (Date.now() - hit.at > this.ttlMs) {
      this.seen.delete(k);
      return null;
    }
    return hit;
  }

  set(k, status, body) {
    if (k) this.seen.set(k, { at: Date.now(), status, body });
  }
}
