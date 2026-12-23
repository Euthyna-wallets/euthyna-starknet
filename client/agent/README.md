# euthyna-agent

Connects an AI agent to an Euthyna account with the code an owner gives it, then serves the account
to the agent as an MCP server.

```sh
npx -y <package> connect ABCD-EFGH     # the code from app.euthyna.io (Agents)
claude mcp add euthyna -- npx -y <package> mcp
```

- The agent's key is made on this machine and never leaves it (`~/.euthyna/agent.json`, readable by
  this user only). Under a role, the agent signs its own requests with it.
- Under a role, claiming the code proposes the agent's role to the owners: they approve it with one
  signature. As an assistant or an admin, an owner confirms the agent and it receives an API key.
- `status` shows the connections; `forget` deletes the key and the connections.

Environment: `EUTHYNA_API_URL` (default https://api.euthyna.io), `EUTHYNA_HOME` (default ~/.euthyna),
`EUTHYNA_AGENT_NAME` (how the owners see this agent).
