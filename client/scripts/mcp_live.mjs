// Live: an AI agent's view through the MCP server (stdio), with the kit from the console's
// "Add an agent": what its role allows, a check, then a transaction under its role.
//   EUTHYNA_API_URL=… EUTHYNA_API_KEY=eu_live_… EUTHYNA_MEMBER_KEY=0x… node scripts/mcp_live.mjs '<intent JSON>'
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const intent = JSON.parse(process.argv[2] ?? "{}");
const client = new Client({ name: "live-agent", version: "1.0.0" });
await client.connect(new StdioClientTransport({ command: "node", args: [new URL("../mcp/server.mjs", import.meta.url).pathname], env: { ...process.env } }));
const call = async (name, args = {}) => {
  const out = await client.callTool({ name, arguments: args });
  const text = out.content?.[0]?.text ?? "";
  if (out.isError) throw new Error(`${name}: ${text}`);
  return JSON.parse(text);
};
console.log("tools:", (await client.listTools()).tools.map((t) => t.name).join(", "));
const me = await call("euthyna_role");
console.log(`role ${me.role.name}: ${me.role.permissions.map((p) => p.label).join(", ")}; budget $${me.member.budget.spentUsd} of $${me.member.budget.limitUsd}`);
const over = await call("euthyna_check", { ...intent, value: "0.01" });
console.log(`check 0.01 ETH: ${over.status} (${over.reason})`);
let done = await call("euthyna_send", { ...intent, wait: true, note: "sent by an MCP agent" });
console.log(`send: ${done.id} ${done.status}${done.hint ? ` (${done.hint})` : ""}`);
while (!["executed", "signed", "refused", "rejected", "failed"].includes(done.status)) {
  await new Promise((r) => setTimeout(r, 5000));
  done = await call("euthyna_request", { id: done.id });
}
console.log(`result: ${done.status} ${done.transactionHash ?? done.reason ?? ""} ${done.explorer ?? ""}`);
await client.close();
