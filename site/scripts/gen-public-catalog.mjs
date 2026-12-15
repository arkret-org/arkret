// Build/deploy-time generator for the published, version-pinned contract registry
// snapshot served at /v1/contract-registry-<version>.json.
//
// The snapshot is a byte-for-byte copy of the canonical source
// spec/v1/artifacts/registry/contract-registry.json. It is generated here (and
// copied into dist/ by astro build) rather than committed to git, so there is a
// single source of truth. Run automatically via the `prebuild` / `predev`
// package.json hooks.

import { readFileSync, writeFileSync, mkdirSync, readdirSync, unlinkSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { catalogRedirects } from "./catalog-routes.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const siteRoot = resolve(here, "..");
const repoRoot = resolve(siteRoot, "..");

const args = process.argv.slice(2);
function readArg(flag) {
  const index = args.indexOf(flag);
  if (index === -1) return null;
  if (index + 1 >= args.length) {
    throw new Error(`missing value for ${flag}`);
  }
  return args[index + 1];
}
const verifyOnly = args.includes("--verify");
const customOutDir = readArg("--out-dir");
const customReleaseTag = readArg("--release-tag");

const releaseMetadataPath = resolve(repoRoot, "spec/v1/release-metadata.json");
const releaseMetadata = JSON.parse(readFileSync(releaseMetadataPath, "utf8"));
const tag = customReleaseTag ?? releaseMetadata.release_tag;
const releaseTagPattern =
  /^v(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-candidate(?:\.[0-9A-Za-z-]+)*)?$/;
if (!releaseTagPattern.test(tag)) {
  throw new Error(`invalid release_tag: ${tag}`);
}
const version = tag.slice(1);
const expectedName = `contract-registry-${version}.json`;

const source = resolve(repoRoot, "spec/v1/artifacts/registry/contract-registry.json");
const sourceBytes = readFileSync(source);
const outDir = customOutDir ? resolve(customOutDir) : resolve(siteRoot, "public/v1");
const outFile = resolve(outDir, expectedName);

if (!verifyOnly) {
  mkdirSync(outDir, { recursive: true });
  for (const entry of readdirSync(outDir, { withFileTypes: true })) {
    const name = entry.name;
    if (entry.isFile() && name !== expectedName &&
        name.startsWith("contract-registry-") && name.endsWith(".json")) {
      unlinkSync(resolve(outDir, name));
    }
  }
  writeFileSync(outFile, sourceBytes);
  console.log(`gen-public-catalog: wrote ${outFile} (byte-copy of ${source})`);
  if (!customOutDir) {
    // Netlify reads these rules before serving static redirect HTML.
    writeFileSync(resolve(siteRoot, "public/_redirects"), Object.entries(catalogRedirects()).map(([from,to]) => `${from} ${to} 301`).join("\n") + "\n");
  }
}

// Verify unique version snapshot and byte-for-byte identity with canonical source.
const snapshots = readdirSync(outDir, { withFileTypes: true })
  .filter((entry) => entry.isFile() && entry.name.startsWith("contract-registry-") && entry.name.endsWith(".json"))
  .map((entry) => entry.name)
  .sort();
if (snapshots.length !== 1 || snapshots[0] !== expectedName) {
  throw new Error(
    `public catalog snapshot mismatch in ${outDir}: expected only [${expectedName}], found [${snapshots.join(", ")}]`
  );
}
const actualBytes = readFileSync(outFile);
if (!actualBytes.equals(sourceBytes)) {
  throw new Error(`public catalog snapshot byte drift in ${outFile}`);
}
if (verifyOnly) {
  console.log(`gen-public-catalog: verified ${outFile} matches ${source} (${actualBytes.length} bytes)`);
}
