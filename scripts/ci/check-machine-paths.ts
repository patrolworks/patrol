/**
 * Rejects machine-specific paths in tracked files.
 *
 * Lists tracked files with `git ls-files -z`, scans each text file for user home paths and temporary directories, and
 * reports its coverage. Unreadable tracked files are failures, never skips; binary files are counted and listed; a
 * scan that read zero text files fails.
 *
 * Usage: bun scripts/ci/check-machine-paths.ts [repository root]
 */
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { argv, exit } from "node:process";

export interface Finding {
  file: string;
  line: number;
  label: string;
}

// Each pattern is built from parts so this file does not match itself; the label is the diagnostic.
export const PATTERNS: readonly (readonly [label: string, pattern: RegExp])[] = [
  ["a macOS home path", new RegExp(`/${"Users/[A-Za-z0-9._-]+"}`)],
  ["a Linux home path", new RegExp(`/${"home/[A-Za-z0-9._-]+"}`)],
  ["a Windows home path", /[A-Za-z]:\\{1,2}Users\\{1,2}[A-Za-z0-9._-]+/],
  ["a macOS temporary path", new RegExp(`/${"private/tmp/"}`)],
  ["a macOS per-user temporary folder", new RegExp(`/${"var/folders/"}`)],
  // A shared temporary directory belongs to the machine, not the repository; the leading class keeps a relative
  // path such as `test/tmp/` from matching.
  ["a shared temporary directory", new RegExp(`(^|[^A-Za-z0-9._-])/${"tmp/"}`)],
];

export function scanText(file: string, text: string): Finding[] {
  const findings: Finding[] = [];
  text.split(/\r?\n/).forEach((line, index) => {
    for (const [label, pattern] of PATTERNS) {
      if (pattern.test(line)) findings.push({ file, line: index + 1, label });
    }
  });
  return findings;
}

export interface ScanResult {
  tracked: number;
  read: number;
  binary: string[];
  errors: string[];
  findings: Finding[];
}

export function listTracked(root: string): string[] {
  const listed = execFileSync("git", ["-C", root, "ls-files", "-z"], {
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
    stdio: ["ignore", "pipe", "pipe"],
  });
  return listed.split("\u0000").filter((name) => name !== "");
}

export function scanRepository(root: string): ScanResult {
  const names = listTracked(root);
  const errors: string[] = [];
  const binary: string[] = [];
  const findings: Finding[] = [];
  let read = 0;
  const decoder = new TextDecoder("utf-8", { fatal: true });
  for (const name of names) {
    let data: Buffer;
    try {
      data = readFileSync(join(root, name));
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code ?? "error";
      errors.push(`${name}: tracked but unreadable (${code})`);
      continue;
    }
    let text: string;
    try {
      text = decoder.decode(data);
    } catch {
      binary.push(name);
      continue;
    }
    read += 1;
    findings.push(...scanText(name, text));
  }
  return { tracked: names.length, read, binary, errors, findings };
}

function main(): number {
  const root = argv[2] ?? ".";
  let result: ScanResult;
  try {
    result = scanRepository(root);
  } catch (error) {
    const failure = error as { stderr?: string | Buffer; message?: string };
    const stderr =
      typeof failure.stderr === "string"
        ? failure.stderr
        : failure.stderr
          ? new TextDecoder().decode(failure.stderr)
          : "";
    const reason = stderr.trim().split("\n")[0] || failure.message?.split("\n")[0] || "error";
    console.log(`machine paths: cannot list tracked files (${reason})`);
    return 1;
  }
  for (const name of result.binary) console.log(`machine paths: binary, not scanned: ${name}`);
  for (const message of result.errors) console.log(`machine paths: ${message}`);
  for (const finding of result.findings)
    console.log(`machine paths: ${finding.file}:${finding.line}: ${finding.label}`);
  const total = result.findings.length + result.errors.length;
  console.log(
    `machine paths: ${result.tracked} tracked, ${result.read} read, ${result.binary.length} binary, ${total} findings`,
  );
  if (result.read === 0) {
    console.log("machine paths: no text file was read; the scan proves nothing");
    return 1;
  }
  return total > 0 ? 1 : 0;
}

if (import.meta.main) exit(main());
