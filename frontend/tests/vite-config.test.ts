import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, before, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { resolveConfig } from "vite";

const CONFIG_FILE = join(
  dirname(fileURLToPath(import.meta.url)),
  "..",
  "vite.config.ts"
);
const DEFAULT_TARGET = "http://localhost:8000";
const originalCwd = process.cwd();
const originalValue = process.env.VITE_API_PROXY_TARGET;
let emptyDirectory = "";

function targetOf(proxy: unknown): unknown {
  const rules = proxy as
    | Record<string, string | { target?: unknown }>
    | undefined;
  const rule = rules?.["/api"];
  return typeof rule === "string" ? rule : rule?.target;
}

/** Resolve the API proxy target the dev server and the build preview would use. */
async function proxyTargets(value: string | undefined) {
  if (value === undefined) {
    delete process.env.VITE_API_PROXY_TARGET;
  } else {
    process.env.VITE_API_PROXY_TARGET = value;
  }

  const inline = { configFile: CONFIG_FILE, logLevel: "silent" } as const;
  const dev = await resolveConfig(inline, "serve", "development");
  const preview = await resolveConfig(inline, "serve", "production");
  return {
    dev: targetOf(dev.server.proxy),
    preview: targetOf(preview.preview.proxy),
  };
}

before(() => {
  // The config reads .env files from the working directory; use one without any.
  emptyDirectory = mkdtempSync(join(tmpdir(), "cybersentinel-vite-"));
  process.chdir(emptyDirectory);
});

after(() => {
  process.chdir(originalCwd);
  rmSync(emptyDirectory, { recursive: true, force: true });
  if (originalValue === undefined) {
    delete process.env.VITE_API_PROXY_TARGET;
  } else {
    process.env.VITE_API_PROXY_TARGET = originalValue;
  }
});

describe("API proxy target for dev and build preview", () => {
  for (const [label, value, expected] of [
    ["unset", undefined, DEFAULT_TARGET],
    ["explicit", "http://127.0.0.1:8141", "http://127.0.0.1:8141"],
    ["empty", "", DEFAULT_TARGET],
  ] as const) {
    it(`uses ${expected} when VITE_API_PROXY_TARGET is ${label}`, async () => {
      assert.deepEqual(await proxyTargets(value), { dev: expected, preview: expected });
    });
  }
});
