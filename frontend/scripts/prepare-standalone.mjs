import { cp, mkdir } from "node:fs/promises";
import { resolve } from "node:path";

const projectRoot = process.cwd();
const standaloneRoot = resolve(projectRoot, ".next", "standalone");
const standaloneNextRoot = resolve(standaloneRoot, ".next");

await mkdir(standaloneNextRoot, { recursive: true });
await cp(resolve(projectRoot, ".next", "static"), resolve(standaloneNextRoot, "static"), {
  recursive: true,
  force: true,
});
await cp(resolve(projectRoot, "public"), resolve(standaloneRoot, "public"), {
  recursive: true,
  force: true,
});

console.log("Prepared standalone server assets.");
