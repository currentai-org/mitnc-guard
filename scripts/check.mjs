import { execFileSync } from "node:child_process";
import { readFileSync, lstatSync } from "node:fs";
import { join, basename } from "node:path";
import { matchRouterModel, matchLinearGlob, redactSecrets } from "../dist/core/index.js";
import { generateRobotsTxt } from "../dist/http/snippets.js";

function fail(path, message) {
  console.error("MITNC:", redactSecrets(path), message);
  process.exitCode = 1;
}

if (process.env.CHECK_CODE !== "false") {
  const ignore = (process.env.ALLOWLIST ?? "").split("\n").map(s => s.trim()).filter(Boolean);
  const files = execFileSync("git", ["ls-files", "-z"], { encoding: "utf8", maxBuffer: 64 << 20 });
  for (const path of files.split("\0")) {
    if (!path || /^(license(\..*)?|robots\.txt|tdmrep\.json)$/i.test(basename(path))) continue;
    if (process.env.EXCLUDE_DOCS !== "false" && /(^|\/)docs\/|\.mdx?$/i.test(path)) continue;
    if (ignore.some(pattern => matchLinearGlob(path, pattern)) || !lstatSync(path).isFile()) continue;
    const data = readFileSync(path);
    if (data.includes(0)) continue;
    const lines = data.toString().split("\n");
    const index = lines.findIndex(line => matchRouterModel(line));
    if (index >= 0) fail(path, `line ${index + 1} contains an excluded reference`);
  }
}

function disallowed(text) {
  const blocked = new Set();
  let agents = [];
  let rules = false;
  for (const line of text.split("\n")) {
    const [field, value] = line.split("#")[0].toLowerCase().split(":").map(s => s.trim());
    if (field === "user-agent") {
      if (rules) agents = [];
      agents.push(value);
      rules = false;
    } else if (field === "allow" || field === "disallow") {
      rules = true;
      if (field === "disallow" && value === "/") agents.forEach(agent => blocked.add(agent));
    }
  }
  return blocked;
}

if (process.env.CHECK_WEB_FILES === "true") {
  const root = process.env.WEB_ROOT || ".";
  const robots = join(root, "robots.txt");
  const tdm = join(root, ".well-known/tdmrep.json");
  try {
    const blocked = disallowed(readFileSync(robots, "utf8"));
    for (const agent of disallowed(generateRobotsTxt())) {
      if (!blocked.has(agent)) fail(robots, `missing Disallow: / for ${agent}`);
    }
  } catch {
    fail(robots, "missing or unreadable");
  }
  try {
    const rules = JSON.parse(readFileSync(tdm, "utf8"));
    if (!Array.isArray(rules) || !rules.some(rule => rule?.["tdm-reservation"] === 1)) {
      fail(tdm, "missing TDM reservation");
    }
  } catch {
    fail(tdm, "missing or invalid JSON");
  }
}
