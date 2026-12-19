// OpenAPI 3.1 document of the routes (app.mjs keeps each route's summary, scope and example body).
const DESCRIPTION = `Euthyna's B2B API: private multisig vaults (hidden on chain), their wallets on every chain, roles
with Zodiac-style rules for agents and people, and webhooks. Everything the console does goes through it.

Authentication: \`Authorization: Bearer <token>\` with a session token (owners and members sign a
challenge with their own key: POST /v1/auth/challenge, then POST /v1/auth/token), or an API key
(\`eu_live_…\`) created by an owner for one vault, with scopes: read, propose, manage, agent.
A token or key never approves: owners' approvals and members' requests carry their own signatures.

Errors: \`{ "error": { "code", "message" } }\` with 400 invalid_request, 401 unauthorized, 403 forbidden,
404 not_found, 409 conflict, 422 approval_refused | bad_signature | member_inactive.
POST requests accept an \`Idempotency-Key\` header. Lists: \`?limit=&cursor=\`, answer \`{ data, nextCursor }\`.`;

export function openapi(routes, version) {
  const paths = {};
  for (const r of routes) {
    const path = r.path.replace(/:(\w+)/g, "{$1}");
    const params = [...r.path.matchAll(/:(\w+)/g)].map(([, n]) => ({ name: n, in: "path", required: true, schema: { type: "string" } }));
    const auth = r.meta.auth ?? "vault";
    const op = {
      tags: [r.meta.tag ?? "Other"],
      summary: r.meta.summary ?? `${r.method} ${r.path}`,
      operationId: `${r.method.toLowerCase()}${path.replace(/[{}]/g, "").replace(/\/v1/, "").replace(/[^a-zA-Z0-9]+(.)?/g, (_, c) => (c ? c.toUpperCase() : ""))}`,
      ...(params.length ? { parameters: params } : {}),
      ...(auth === "public" ? { security: [] } : {}),
      ...(r.meta.scope ? { "x-scope": r.meta.scope, description: `Needs the \`${r.meta.scope}\` scope on the vault.` } : auth === "member" ? { description: "Called by a member: its API key, or its session (several memberships: `Euthyna-Member` header)." } : {}),
      ...(r.meta.body ? { requestBody: { required: true, content: { "application/json": { schema: { type: "object" }, example: r.meta.body } } } } : {}),
      responses: { 200: { description: "OK" }, 201: { description: "Created" }, default: { description: "Error", content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } } },
    };
    (paths[path] ??= {})[r.method.toLowerCase()] = op;
  }
  return {
    openapi: "3.1.0",
    info: { title: "Euthyna API", version, description: DESCRIPTION },
    servers: [{ url: "https://api.euthyna.io" }],
    security: [{ bearer: [] }],
    components: {
      securitySchemes: { bearer: { type: "http", scheme: "bearer", description: "Session token (eus_…) or API key (eu_live_…)" } },
      schemas: { Error: { type: "object", properties: { error: { type: "object", properties: { code: { type: "string" }, message: { type: "string" } } } } } },
    },
    paths,
  };
}
