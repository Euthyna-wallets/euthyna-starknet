# The Euthyna API (client/api/serve.mjs) on Fly: relayer, bundler, the shielded vaults' queue.
# First stage: the agent's command line, bundled into one npm package (served at /v1/agent/…).
FROM node:22-slim AS agent
WORKDIR /app/client
COPY client/package.json client/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY client/ ./
COPY LICENSE /app/LICENSE
RUN node scripts/build_agent.mjs

FROM node:22-slim
WORKDIR /app/client
COPY client/package.json client/package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund
COPY client/ ./
COPY --from=agent /app/client/dist/agent ./dist/agent
COPY deploy/fly/api-entry.sh /app/api-entry.sh
ENV NODE_ENV=production HOME=/data/home
EXPOSE 8790
CMD ["sh", "/app/api-entry.sh"]
