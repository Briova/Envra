#!/usr/bin/env node
// Package the self-hosted Worker with its embedded admin console. The only
// permitted import after bundling is the Workers platform's own module.
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const dir = path.dirname(fileURLToPath(import.meta.url));

// The development tree also hosts alpha downloads. Keep these endpoints out
// of both the public TypeScript tree and a bundle built in the development tree.
function relayOnly(code) {
  const start = code.indexOf('      if (path === "/install-cli.sh"');
  if (start !== -1) {
    const end = code.indexOf("      if (!env.DB) {", start);
    if (end < 0 || !code.slice(start, end).includes('if (path.startsWith("/downloads/cli/")')) {
      throw new Error("Review distribution route boundaries before exporting");
    }
    code = code.slice(0, start) + code.slice(end);
  }
  if (/install-cli\.sh|\/downloads\/cli|ENVRA_CLI_|envra-cli/.test(code)) {
    throw new Error("Unexpected distribution route in self-hosted Worker");
  }
  return code;
}

if (process.argv[2] === "--relay-source") {
  process.stdout.write(relayOnly(fs.readFileSync(path.join(dir, "src/index.ts"), "utf8")));
} else {
  const stage = fs.mkdtempSync(path.join(os.tmpdir(), "envra-bundle-"));
  try {
    execFileSync(process.execPath, [
      path.join(dir, "node_modules/wrangler/bin/wrangler.js"),
      "deploy", "--dry-run", "--config", "wrangler.selfhosted.toml", "--outdir", stage,
    ], {
      cwd: dir,
      stdio: "inherit",
      env: {
        ...process.env,
        WRANGLER_HIDE_BANNER: "true", // Skip the npm version lookup during local builds.
        WRANGLER_SEND_METRICS: "false",
        WRANGLER_LOG_PATH: stage,
      },
    });

    let code = relayOnly(fs.readFileSync(path.join(stage, "index.js"), "utf8"));
    let count = 0;
    code = code.replace(
      /^import\s+(\w+)\s+from\s+"\.\/([\w.-]+\.html)";\s*$/gm,
      (_, name, file) => {
        count++;
        return "const " + name + " = " + JSON.stringify(fs.readFileSync(path.join(stage, file), "utf8")) + ";";
      }
    );
    code = code.replace(/^\/\/# sourceMappingURL=.*$/gm, "");
    if (count !== 1 || /^import\s+(?!.*from "cloudflare:workers";)/m.test(code)) {
      throw new Error("Expected one admin HTML asset and no external imports");
    }
    const header = `// Envra self-hosted Relay. Use module format.
// Configure bindings, migrations and triggers per wrangler.selfhosted.toml.
// Bind D1 as DB. Set ENVRA_BOOTSTRAP_TOKEN as a private Worker secret.
// Open /admin over HTTPS and enter the token in the setup form.
`;
    const file = path.join(dir, "dist/envra-worker.js");
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, header + code.trim() + "\n");
    console.log("Built " + file);
  } finally {
    fs.rmSync(stage, { recursive: true, force: true });
  }
}
