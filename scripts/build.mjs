#!/usr/bin/env bun
/**
 * Build the pack's three release assets into `dist-pack/`:
 *
 *   failproofai-pack.mjs   ONE bundled entry. Only the entry is content-addressed
 *                          by the CLI, so a multi-file pack could not honestly
 *                          claim to be digest-pinned; bundling is what makes the
 *                          digest mean what it says. `failproofai` stays external.
 *   failproofai-pack.json  The manifest: id, version, effect, and the catalog.
 *   SHA256SUMS             Digests of both, which the CLI verifies before import.
 *
 * Version: `--version <v>`, else the 12-character commit sha (packs version by
 * commit; publishing refuses a dirty tree for the same reason — the version
 * claims to name a commit).
 *
 * The always-on guard is not here and must never be: `pack-manifest.ts` refuses
 * any pack that declares `alwaysOn`, correctly.
 */
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const OUT = join(ROOT, "dist-pack");
const PACK_ID = "FailproofAI/policies";

const arg = (name) => {
  const i = process.argv.indexOf(name);
  return i !== -1 ? process.argv[i + 1] : undefined;
};

function version() {
  const explicit = arg("--version");
  if (explicit) return explicit;
  const dirty = execFileSync("git", ["status", "--porcelain", "--untracked-files=all"], { cwd: ROOT, encoding: "utf8" })
    .split("\n")
    .filter((l) => l && !l.slice(3).startsWith("dist-pack/"));
  if (dirty.length > 0) {
    throw new Error(`refusing to version a dirty tree by commit (pass --version): ${dirty.join(", ")}`);
  }
  return execFileSync("git", ["rev-parse", "HEAD"], { cwd: ROOT, encoding: "utf8" }).trim().slice(0, 12);
}

const v = version();
const catalog = JSON.parse(readFileSync(join(ROOT, "src/catalog.json"), "utf8"));
if (catalog.some((p) => p.alwaysOn)) throw new Error("a pack may not declare alwaysOn");

rmSync(OUT, { recursive: true, force: true });
mkdirSync(OUT, { recursive: true });
execFileSync(
  "bun",
  ["build", "--target=node", "--format=esm", "--external", "failproofai",
   "--outfile", join(OUT, "failproofai-pack.mjs"), join(ROOT, "src/entry.ts")],
  { cwd: ROOT, stdio: ["pipe", "pipe", "inherit"] },
);

const manifest = JSON.stringify({ id: PACK_ID, version: v, effect: "enforce", policies: catalog }, null, 2) + "\n";
writeFileSync(join(OUT, "failproofai-pack.json"), manifest);
const sha = (bytes) => createHash("sha256").update(bytes).digest("hex");
const entry = readFileSync(join(OUT, "failproofai-pack.mjs"));
writeFileSync(
  join(OUT, "SHA256SUMS"),
  `${sha(Buffer.from(manifest))}  failproofai-pack.json\n${sha(entry)}  failproofai-pack.mjs\n`,
);
console.log(`[pack] ${PACK_ID}@${v} — ${catalog.length} policies, ${(entry.length / 1024).toFixed(1)} KB entry`);
