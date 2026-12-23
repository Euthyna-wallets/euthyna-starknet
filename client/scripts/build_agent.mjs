// Builds the agent's command line (agent/cli.mjs) into one file and its npm package, in
// dist/agent: the API serves it at /v1/agent/euthyna-agent-<version>.tgz, run with
// `npx -y <that URL> connect CODE`. Nothing to install: everything is in the one file.
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const meta = JSON.parse(fs.readFileSync(path.join(root, "agent", "package.json"), "utf8"));
const out = path.join(root, "dist", "agent");
const pkg = path.join(out, "package");
fs.rmSync(out, { recursive: true, force: true });
fs.mkdirSync(pkg, { recursive: true });
await build({
  entryPoints: [path.join(root, "agent", "cli.mjs")],
  outfile: path.join(pkg, "cli.mjs"),
  bundle: true,
  platform: "node",
  format: "esm",
  target: "node20",
  minify: true,
  legalComments: "none",
  banner: { js: "#!/usr/bin/env node\nimport { createRequire as __euthynaRequire } from 'node:module'; const require = __euthynaRequire(import.meta.url);" },
  define: { __AGENT_VERSION__: JSON.stringify(meta.version) },
  logLevel: "warning",
});
fs.chmodSync(path.join(pkg, "cli.mjs"), 0o755);
fs.writeFileSync(path.join(pkg, "package.json"), `${JSON.stringify(meta, null, 2)}\n`);
fs.copyFileSync(path.join(root, "agent", "README.md"), path.join(pkg, "README.md"));
fs.copyFileSync(path.join(root, "..", "LICENSE"), path.join(pkg, "LICENSE"));
execFileSync("npm", ["pack", pkg, "--pack-destination", out, "--silent"], { stdio: ["ignore", "ignore", "inherit"] });
fs.copyFileSync(path.join(pkg, "package.json"), path.join(out, "package.json"));
const tgz = path.join(out, `euthyna-agent-${meta.version}.tgz`);
console.log(`${tgz} (${Math.round(fs.statSync(tgz).size / 1024)} KB)`);
