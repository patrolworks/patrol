/** Validate migration declarations against the shared naming and type rules. */
export function checkConvention(source: string): string[] {
  const sql = source.replace(/--[^\n]*/g, "").replace(/\/\*[\s\S]*?\*\//g, "");
  const errors: string[] = [];
  if (/\b(?:serial|bigserial|smallserial)\b/i.test(sql)) errors.push("serial is not allowed");
  if (/\bcreate\s+type\b/i.test(sql)) errors.push("enum types are not allowed");
  if (/\btimestamp\b(?!\s+with\s+time\s+zone)/i.test(sql)) errors.push("instants must use timestamptz");
  if (/\bjson\b/i.test(sql)) errors.push("JSON columns must use jsonb");
  for (const match of sql.matchAll(/create\s+table\s+(?:if\s+not\s+exists\s+)?([\w"]+)\s*\(([\s\S]*?)\)\s*;/gi)) {
    const name = match[1] ?? "";
    const body = match[2] ?? "";
    if (!/^[a-z][a-z0-9_]*s$/.test(name)) errors.push(`table ${name} must be plural snake_case`);
    if (!/\bcreated_at\s+timestamptz\b/i.test(body)) errors.push(`table ${name} needs created_at`);
    if (!/\bid\s+(?:bigint\s+generated\s+always\s+as\s+identity|text)\b[\s\S]*?\bprimary\s+key\b/i.test(body))
      errors.push(`table ${name} needs an id primary key`);
    if (
      /(?:^|,)\s*unique\s*\(/i.test(body) ||
      /\b(?:text|integer|bigint|boolean|timestamptz)\s+(?:not\s+null\s+)?unique\b/i.test(body)
    )
      errors.push(`table ${name} needs named unique constraints`);
    for (const unique of body.matchAll(/constraint\s+([a-zA-Z_][a-zA-Z0-9_]*)\s+unique\s*\(([^)]+)\)/gi)) {
      const expected = `${name}_${(unique[2] ?? "")
        .split(",")
        .map((column) => column.trim())
        .join("_")}_key`;
      if (unique[1] !== expected) errors.push(`unique constraint ${unique[1]} has an invalid name`);
    }
    for (const column of body.matchAll(/(?:^|,)\s*([a-zA-Z_][a-zA-Z0-9_]*)\s+([^,]+?)(?=,|$)/g)) {
      const key = column[1] ?? "";
      const definition = column[2] ?? "";
      if (["primary", "unique", "check", "constraint", "foreign"].includes(key.toLowerCase())) continue;
      if (!/^[a-z][a-z0-9_]*$/.test(key)) errors.push(`column ${key} must be snake_case`);
      if (key.endsWith("_at") && !/\btimestamptz\b/i.test(definition)) errors.push(`${key} must be timestamptz`);
      if (key.endsWith("_id") && !/\breferences\b/i.test(definition)) errors.push(`${key} needs references`);
      const reference = /\breferences\s+([a-z][a-z0-9_]*)\s*\(/i.exec(definition)?.[1];
      if (
        reference &&
        key.endsWith("_id") &&
        reference !== `${key.slice(0, -3)}s` &&
        reference !== `${key.slice(0, -3)}es` &&
        !(key.endsWith("y_id") && reference === `${key.slice(0, -4)}ies`)
      )
        errors.push(`${key} must name its referenced table`);
      if (/^(?:is_|has_|enabled$|disabled$|active$)/.test(key) && !/^boolean\b/i.test(definition))
        errors.push(`${key} must be boolean`);
      if (
        /^(?:status|role|state)$/.test(key) &&
        (!/^text\b/i.test(definition) || !new RegExp(`\\bcheck\\s*\\(\\s*${key}\\s+in\\s*\\(`, "i").test(body))
      )
        errors.push(`${key} needs a text check`);
    }
  }
  for (const match of sql.matchAll(/constraint\s+([a-zA-Z_][a-zA-Z0-9_]*)\s+unique\s*\(([^)]+)\)/gi)) {
    const [, name, columns] = match;
    if (
      !name?.endsWith(
        `_${(columns ?? "")
          .split(",")
          .map((x) => x.trim())
          .join("_")}_key`,
      )
    )
      errors.push(`unique constraint ${name} has an invalid name`);
  }
  for (const match of sql.matchAll(/create\s+(unique\s+)?index\s+([\w"]+)\s+on\s+([\w"]+)\s*\(([^)]+)\)/gi)) {
    const [, unique, name, table, columns] = match;
    const suffix = unique ? "key" : "idx";
    if (
      name !==
      `${table}_${(columns ?? "")
        .split(",")
        .map((x) => x.trim())
        .join("_")}_${suffix}`
    )
      errors.push(`index ${name} has an invalid name`);
  }
  return errors;
}
