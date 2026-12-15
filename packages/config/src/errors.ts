/** Configuration error that names the file, the key path and (when inside a workflow) the workflow. */

export type ParseContext = {
  file: string;
  workflow?: string;
};

export class ConfigError extends Error {
  readonly file: string;
  readonly path: string;
  readonly workflow: string | undefined;

  constructor(file: string, path: string, message: string, workflow?: string) {
    super(`${file}: ${path === "" ? "(root)" : path}: ${message}`);
    this.name = "ConfigError";
    this.file = file;
    this.path = path;
    this.workflow = workflow;
  }
}

export function fail(ctx: ParseContext, path: string, message: string): never {
  throw new ConfigError(ctx.file, path, message, ctx.workflow);
}
