#!/usr/bin/env node
// Copies citrate-chain economics/generated/canonical.json (scripts/econ/econ_gen.py output) into
// src/canonical.json, the copy the package ships. `--check` writes nothing and exits 1 when the
// copy differs from the generated file. While the generated file is not on this tree (it lands
// with chain#509), --check reports that and verifies only that the copy names its source sha256.
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const PKG = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const SOURCE = resolve(PKG, "..", "..", "economics", "generated", "canonical.json");
const COPY = resolve(PKG, "src", "canonical.json");
const check = process.argv.includes("--check");

const copy = readFileSync(COPY, "utf8");
if (!/"source_sha256": "[0-9a-f]{64}"/.test(copy)) {
  console.error("[sync-canonical] src/canonical.json carries no source_sha256");
  process.exit(1);
}
if (!existsSync(SOURCE)) {
  if (!check) {
    console.error(`[sync-canonical] ${SOURCE} not found`);
    process.exit(1);
  }
  const sha = copy.match(/"source_sha256": "([0-9a-f]{64})"/)[1];
  console.log(`[sync-canonical] economics/generated/canonical.json is not on this tree yet (chain#509); the copy pins source_sha256 ${sha}`);
  process.exit(0);
}
const generated = readFileSync(SOURCE, "utf8");
if (check) {
  if (generated !== copy) {
    console.error("[sync-canonical] src/canonical.json differs from economics/generated/canonical.json; run npm run sync-canonical");
    process.exit(1);
  }
  console.log("[sync-canonical] src/canonical.json matches economics/generated/canonical.json");
} else {
  writeFileSync(COPY, generated);
  console.log("[sync-canonical] src/canonical.json updated");
}
