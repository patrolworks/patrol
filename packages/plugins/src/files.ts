import { lstatSync, readdirSync, readFileSync } from "node:fs";
import { isAbsolute, join, relative, resolve } from "node:path";
import { PluginError } from "./errors.ts";

/** Every path the loader touches stays inside the plugin root: no escape, no symlink, no directory trick. */
export function resolveInside(root: string, relativePath: string, where: string): string {
  if (relativePath.length === 0 || isAbsolute(relativePath) || relativePath.includes("\\")) {
    throw new PluginError("path", `${where}: the path must be relative to the plugin root`);
  }
  const target = resolve(root, relativePath);
  const outside = relative(resolve(root), target);
  if (outside.startsWith("..") || isAbsolute(outside)) {
    throw new PluginError("path", `${where}: the path escapes the plugin root`);
  }
  const segments = relativePath.split("/");
  let current = resolve(root);
  for (const segment of segments) {
    if (segment === "" || segment === "." || segment === "..") {
      throw new PluginError("path", `${where}: the path is not a clean relative path`);
    }
    current = join(current, segment);
    let stat: ReturnType<typeof lstatSync>;
    try {
      stat = lstatSync(current);
    } catch {
      throw new PluginError("path", `${where}: the path does not exist`);
    }
    if (stat.isSymbolicLink()) {
      throw new PluginError("path", `${where}: symlinks are not allowed inside a plugin`);
    }
  }
  return target;
}

export function readPluginFile(root: string, relativePath: string, where: string): string {
  const target = resolveInside(root, relativePath, where);
  let stat: ReturnType<typeof lstatSync>;
  try {
    stat = lstatSync(target);
  } catch {
    throw new PluginError("path", `${where}: the file does not exist`);
  }
  if (!stat.isFile()) throw new PluginError("path", `${where}: the path is not a regular file`);
  try {
    return readFileSync(target, "utf8");
  } catch {
    throw new PluginError("path", `${where}: the file cannot be read`);
  }
}

/** Directory names under `root/relativeDirectory`, sorted; an internal README is refused, not ignored. */
export function listDirectory(root: string, relativeDirectory: string, where: string): string[] {
  const target = resolveInside(root, relativeDirectory, where);
  let entries: { name: string; isDirectory(): boolean; isSymbolicLink(): boolean }[];
  try {
    entries = readdirSync(target, { withFileTypes: true });
  } catch {
    throw new PluginError("path", `${where}: the directory does not exist`);
  }
  const names: string[] = [];
  for (const entry of entries) {
    if (entry.isSymbolicLink()) {
      throw new PluginError("path", `${where}: symlinks are not allowed inside a plugin`);
    }
    if (entry.name === "README.md" || entry.name === "README") {
      throw new PluginError("path", `${where}: an internal README is not allowed`);
    }
    if (entry.isDirectory()) names.push(entry.name);
  }
  return names.sort();
}

/**
 * Walk the whole plugin tree before reading anything: a symlink anywhere is refused, and so is an internal
 * README, because both would let a plugin point outside itself or shadow the plugin's own documentation.
 */
export function assertPluginTree(root: string, where: string): string[] {
  const seen: string[] = [];
  const visit = (relativeDirectory: string): void => {
    const target = relativeDirectory === "." ? root : resolveInside(root, relativeDirectory, where);
    const entries = readdirSync(target, { withFileTypes: true });
    for (const entry of entries) {
      const relativePath =
        relativeDirectory === "." ? entry.name : `${relativeDirectory}/${entry.name}`;
      if (entry.isSymbolicLink()) {
        throw new PluginError("path", `${where}: symlinks are not allowed inside a plugin`);
      }
      if (entry.name === "README.md" || entry.name === "README") {
        throw new PluginError("path", `${where}: an internal README is not allowed`);
      }
      if (entry.isDirectory()) {
        visit(relativePath);
        continue;
      }
      seen.push(relativePath);
    }
  };
  visit(".");
  return seen.sort();
}
