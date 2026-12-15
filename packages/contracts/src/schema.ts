/** A small, dependency-free JSON Schema (2020-12 subset) validator used by the versioned contracts. */

export type JsonSchema = Record<string, unknown>;

export function validateWithSchema(schema: JsonSchema, value: unknown): string[] {
  const errors: string[] = [];
  validateNode(schema, value, "", schema, errors);
  return errors;
}

function validateNode(
  schema: JsonSchema,
  value: unknown,
  path: string,
  root: JsonSchema,
  errors: string[],
): void {
  const ref = schema.$ref;
  if (typeof ref === "string") {
    const target = resolveRef(root, ref);
    if (target === null) {
      errors.push(`${location(path)}: unresolved schema reference ${ref}`);
    } else {
      validateNode(target, value, path, root, errors);
    }
    return;
  }

  const oneOf = schema.oneOf;
  if (Array.isArray(oneOf)) {
    const branches = oneOf.filter((item): item is JsonSchema => isRecord(item));
    let matches = 0;
    const branchErrors: string[] = [];
    for (const branch of branches) {
      const errorsForBranch: string[] = [];
      validateNode(branch, value, path, root, errorsForBranch);
      if (errorsForBranch.length === 0) matches += 1;
      else branchErrors.push(...errorsForBranch);
    }
    if (matches !== 1) {
      const detail = matches > 1 ? ` (matched ${matches} branches)` : "";
      errors.push(`${location(path)}: must match exactly one allowed shape${detail}`);
      if (matches === 0) {
        const seen = new Set<string>();
        for (const branchError of branchErrors) {
          if (seen.has(branchError)) continue;
          seen.add(branchError);
          errors.push(branchError);
        }
      }
    }
    return;
  }

  const anyOf = schema.anyOf;
  if (Array.isArray(anyOf)) {
    const branches = anyOf.filter((item): item is JsonSchema => isRecord(item));
    const matched = branches.some((branch) => {
      const errorsForBranch: string[] = [];
      validateNode(branch, value, path, root, errorsForBranch);
      return errorsForBranch.length === 0;
    });
    if (!matched) errors.push(`${location(path)}: does not match any allowed shape`);
    return;
  }

  const allOf = schema.allOf;
  if (Array.isArray(allOf)) {
    for (const branch of allOf) {
      if (isRecord(branch)) validateNode(branch, value, path, root, errors);
    }
  }

  if (Object.hasOwn(schema, "const") && !sameValue(value, schema.const)) {
    errors.push(`${location(path)}: must be ${describe(schema.const)}`);
    return;
  }
  if (Array.isArray(schema.enum) && !schema.enum.some((item) => sameValue(value, item))) {
    errors.push(`${location(path)}: must be one of ${schema.enum.map(describe).join(", ")}`);
    return;
  }

  if (schema.type !== undefined) {
    const types = Array.isArray(schema.type) ? schema.type : [schema.type];
    if (!types.some((type) => matchesType(type, value))) {
      errors.push(`${location(path)}: must be ${types.join(" or ")}`);
      return;
    }
  }

  if (typeof value === "string") validateString(schema, value, path, errors);
  if (typeof value === "number") validateNumber(schema, value, path, errors);
  if (Array.isArray(value)) validateArray(schema, value, path, root, errors);
  if (isRecord(value)) validateObject(schema, value, path, root, errors);
}

function validateString(schema: JsonSchema, value: string, path: string, errors: string[]): void {
  if (typeof schema.minLength === "number" && value.length < schema.minLength) {
    errors.push(`${location(path)}: must be at least ${schema.minLength} characters`);
  }
  if (typeof schema.maxLength === "number" && value.length > schema.maxLength) {
    errors.push(`${location(path)}: must be at most ${schema.maxLength} characters`);
  }
  if (typeof schema.pattern === "string") {
    const pattern = new RegExp(schema.pattern);
    if (!pattern.test(value)) errors.push(`${location(path)}: must match ${schema.pattern}`);
  }
}

function validateNumber(schema: JsonSchema, value: number, path: string, errors: string[]): void {
  if (schema.type === "integer" && !Number.isInteger(value)) {
    errors.push(`${location(path)}: must be integer`);
  }
  if (typeof schema.minimum === "number" && value < schema.minimum) {
    errors.push(`${location(path)}: must be >= ${schema.minimum}`);
  }
  if (typeof schema.maximum === "number" && value > schema.maximum) {
    errors.push(`${location(path)}: must be <= ${schema.maximum}`);
  }
}

function validateArray(
  schema: JsonSchema,
  value: unknown[],
  path: string,
  root: JsonSchema,
  errors: string[],
): void {
  if (typeof schema.minItems === "number" && value.length < schema.minItems) {
    errors.push(`${location(path)}: must have at least ${schema.minItems} items`);
  }
  if (typeof schema.maxItems === "number" && value.length > schema.maxItems) {
    errors.push(`${location(path)}: must have at most ${schema.maxItems} items`);
  }
  const items = schema.items;
  if (isRecord(items)) {
    value.forEach((item, index) => {
      validateNode(items, item, `${path}[${index}]`, root, errors);
    });
  }
}

function validateObject(
  schema: JsonSchema,
  value: Record<string, unknown>,
  path: string,
  root: JsonSchema,
  errors: string[],
): void {
  const properties = isRecord(schema.properties) ? schema.properties : {};
  const required = Array.isArray(schema.required) ? schema.required : [];
  for (const key of required) {
    if (typeof key === "string" && !Object.hasOwn(value, key)) {
      errors.push(`${location(joinPath(path, key))}: is required`);
    }
  }
  const propertyNames = schema.propertyNames;
  if (isRecord(propertyNames)) {
    for (const key of Object.keys(value)) {
      validateNode(propertyNames, key, joinPath(path, key), root, errors);
    }
  }
  for (const [key, item] of Object.entries(value)) {
    const propertyPath = joinPath(path, key);
    const propertySchema = properties[key];
    if (isRecord(propertySchema)) {
      validateNode(propertySchema, item, propertyPath, root, errors);
      continue;
    }
    const additional = schema.additionalProperties;
    if (additional === false) {
      errors.push(`${propertyPath}: unknown key`);
    } else if (isRecord(additional)) {
      validateNode(additional, item, propertyPath, root, errors);
    }
  }
}

function matchesType(type: unknown, value: unknown): boolean {
  switch (type) {
    case "object":
      return isRecord(value);
    case "array":
      return Array.isArray(value);
    case "string":
      return typeof value === "string";
    case "number":
      return typeof value === "number" && Number.isFinite(value);
    case "integer":
      return typeof value === "number" && Number.isInteger(value);
    case "boolean":
      return typeof value === "boolean";
    case "null":
      return value === null;
    default:
      return false;
  }
}

function resolveRef(root: JsonSchema, ref: string): JsonSchema | null {
  if (!ref.startsWith("#/")) return null;
  let node: unknown = root;
  for (const part of ref.slice(2).split("/")) {
    if (!isRecord(node)) return null;
    node = node[part];
  }
  return isRecord(node) ? node : null;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function sameValue(left: unknown, right: unknown): boolean {
  return JSON.stringify(left) === JSON.stringify(right);
}

function describe(value: unknown): string {
  return typeof value === "string" ? JSON.stringify(value) : String(value);
}

function joinPath(path: string, key: string): string {
  return path === "" ? key : `${path}.${key}`;
}

function location(path: string): string {
  return path === "" ? "$" : path;
}
