// Only deterministic package-lock identity and actual Node platform; never
// include process environment, full diagnostic reports or runtime credentials.
import { readFileSync, existsSync } from "node:fs";
import { createHash } from "node:crypto";
const os = process.platform;
const cpu = process.arch;
const glibc = process.report.getReport().header.glibcVersionRuntime;
const libc = os === "linux"
  ? glibc ? "glibc"
    : cpu === "x64" && existsSync("/lib/ld-musl-x86_64.so.1") ? "musl" : null
  : null;
if (os !== "linux" || cpu !== "x64" || !libc) throw new Error("Unidentified npm build platform");
const lockSha256 = createHash("sha256").update(readFileSync(new URL("./package-lock.json", import.meta.url))).digest("hex");
console.log(JSON.stringify({ os, cpu, libc, nodeVersion: process.version, lockSha256 }));
