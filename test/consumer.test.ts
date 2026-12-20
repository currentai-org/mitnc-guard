import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { buildSync } from "esbuild";

test("browser bundles have no Node imports", () => {
  for (const name of ["core", "http", "fetch"]) {
    const bundle = buildSync({
      entryPoints: [`src/${name}/index.ts`], bundle: true, platform: "browser", write: false, metafile: true,
    });
    for (const input of Object.values(bundle.metafile.inputs)) {
      for (const dep of input.imports) assert.doesNotMatch(dep.path, /^node:/);
    }
  }
});

test("a clean consumer can install the tarball, import every entry and run the CLI", (t) => {
  const cwd = mkdtempSync(join(tmpdir(), "mitnc-consumer-"));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  writeFileSync(join(cwd, "package.json"), '{"private":true}');
  const tarball = execFileSync("npm", ["pack", "--silent", "--pack-destination", cwd],
    { encoding: "utf8" }).trim().split("\n").at(-1)!;
  execFileSync("npm", ["install", "--no-audit", "--no-fund", "./" + tarball], { cwd });
  execFileSync(process.execPath, ["--input-type=module", "-e",
    'for (const path of ["", "/core", "/http", "/mcp", "/router", "/fetch"]) await import("mitnc-guard" + path);',
  ], { cwd });
  const check = (status: number, ...flags: string[]) => {
    const result = spawnSync("./node_modules/.bin/mitnc-guard", ["check", "--json", ...flags],
      { cwd, encoding: "utf8" });
    assert.equal(result.status, status, result.stderr);
    if (status !== 1) assert.equal(JSON.parse(result.stdout).allowed, status === 0);
  };
  check(0, "--model", "gpt-5");
  check(2, "--model", "claude-opus-5-5");
  check(1, "--model");
  check(1, "--model", "--json");
  check(2, "--body", '{"model":"gpt-5"}', "--header", "Anthropic-Version: test");
  check(2, "--target", "https://api.anthropic.com");
  check(1, "--body", "{");
});
