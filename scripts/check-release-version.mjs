import { readFileSync } from "node:fs";

const { version } = JSON.parse(readFileSync("package.json", "utf8"));
const opening = readFileSync("README.md", "utf8").split(/\r?\n## /, 1)[0];
const versions = [...opening.matchAll(/^\*\*Current version: v(\d+\.\d+\.\d+)\*\*(.*)$/gm)];
if (versions.length !== 1 || versions[0][1] !== version) {
  throw new Error("README opening must state the single current package version v" + version);
}

if (process.argv.includes("--release")) {
  const date = versions[0][2].match(/^ (\d{4}-\d{2}-\d{2})\./)?.[1];
  const parsed = new Date(date);
  if (opening.includes("(DATE)") || !Number.isFinite(parsed.valueOf()) || !parsed.toISOString().startsWith(date)) {
    throw new Error("README opening must show the actual release date as YYYY-MM-DD.");
  }
}
console.log("README version matches package.json: v" + version);
