/** Strict, dependency-free helpers that shape config validation errors as `file: key.path: message`. */

import { fail, type ParseContext } from "./errors.ts";

export function joinPath(path: string, key: string): string {
  return path === "" ? key : `${path}.${key}`;
}

export function indexPath(path: string, index: number): string {
  return `${path}[${index}]`;
}

export function isMapping(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function asMapping(
  value: unknown,
  path: string,
  ctx: ParseContext,
): Record<string, unknown> {
  if (value === undefined) fail(ctx, path, "is missing");
  if (!isMapping(value)) fail(ctx, path, "must be a mapping");
  return value;
}

export function closed(
  mapping: Record<string, unknown>,
  allowed: readonly string[],
  path: string,
  ctx: ParseContext,
): void {
  const unknown = Object.keys(mapping)
    .filter((key) => !allowed.includes(key))
    .sort();
  const first = unknown[0];
  if (first !== undefined) fail(ctx, joinPath(path, first), "unknown key");
}

export function requiredKey(
  mapping: Record<string, unknown>,
  key: string,
  path: string,
  ctx: ParseContext,
): unknown {
  if (!Object.hasOwn(mapping, key)) fail(ctx, joinPath(path, key), "is missing");
  return mapping[key];
}

export function textValue(value: unknown, path: string, ctx: ParseContext): string {
  if (value === undefined) fail(ctx, path, "is missing");
  if (typeof value !== "string" || value.trim() === "") {
    fail(ctx, path, "must be a non-empty string");
  }
  return value;
}

export function optionalText(value: unknown, path: string, ctx: ParseContext): string | undefined {
  if (value === undefined) return undefined;
  return textValue(value, path, ctx);
}

export function booleanValue(value: unknown, path: string, ctx: ParseContext): boolean {
  if (value === undefined) fail(ctx, path, "is missing");
  if (typeof value !== "boolean") fail(ctx, path, "must be true or false");
  return value;
}

export function optionalBoolean(
  value: unknown,
  path: string,
  ctx: ParseContext,
): boolean | undefined {
  if (value === undefined) return undefined;
  return booleanValue(value, path, ctx);
}

export function integerValue(
  value: unknown,
  path: string,
  ctx: ParseContext,
  opts: { min?: number; max?: number } = {},
): number {
  if (value === undefined) fail(ctx, path, "is missing");
  if (typeof value !== "number" || !Number.isInteger(value)) fail(ctx, path, "must be an integer");
  if (opts.min !== undefined && value < opts.min) fail(ctx, path, `must be >= ${opts.min}`);
  if (opts.max !== undefined && value > opts.max) fail(ctx, path, `must be <= ${opts.max}`);
  return value;
}

export function optionalInteger(
  value: unknown,
  path: string,
  ctx: ParseContext,
  opts: { min?: number; max?: number } = {},
): number | undefined {
  if (value === undefined) return undefined;
  return integerValue(value, path, ctx, opts);
}

export function enumValue<T extends string>(
  value: unknown,
  allowed: readonly T[],
  path: string,
  ctx: ParseContext,
): T {
  if (value === undefined) fail(ctx, path, "is missing");
  if (typeof value !== "string" || !(allowed as readonly string[]).includes(value)) {
    fail(ctx, path, `must be one of ${allowed.join(", ")}`);
  }
  return value as T;
}

export function optionalEnum<T extends string>(
  value: unknown,
  allowed: readonly T[],
  path: string,
  ctx: ParseContext,
): T | undefined {
  if (value === undefined) return undefined;
  return enumValue(value, allowed, path, ctx);
}

export function arrayValue(
  value: unknown,
  path: string,
  ctx: ParseContext,
  opts: { min?: number; max?: number } = {},
): unknown[] {
  if (value === undefined) fail(ctx, path, "is missing");
  if (!Array.isArray(value)) fail(ctx, path, "must be a list");
  if (opts.min !== undefined && value.length < opts.min) {
    fail(ctx, path, `must have at least ${opts.min} items`);
  }
  if (opts.max !== undefined && value.length > opts.max) {
    fail(ctx, path, `must have at most ${opts.max} items`);
  }
  return value;
}

export function stringArray(
  value: unknown,
  path: string,
  ctx: ParseContext,
  opts: { minItems?: number } = {},
): string[] {
  const items = arrayValue(
    value,
    path,
    ctx,
    opts.minItems === undefined ? {} : { min: opts.minItems },
  );
  return items.map((item, index) => textValue(item, indexPath(path, index), ctx));
}

export function validatePlainData(value: unknown, path: string, ctx: ParseContext): void {
  if (value === null || typeof value === "string" || typeof value === "boolean") return;
  if (typeof value === "number") {
    if (!Number.isFinite(value)) fail(ctx, path, "must be a finite number");
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((item, index) => {
      validatePlainData(item, indexPath(path, index), ctx);
    });
    return;
  }
  if (isMapping(value)) {
    for (const [key, item] of Object.entries(value)) {
      validatePlainData(item, joinPath(path, key), ctx);
    }
    return;
  }
  fail(ctx, path, "must be plain data");
}
