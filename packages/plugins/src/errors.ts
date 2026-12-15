/** Stable codes for plugin loading, so a caller can branch without reading messages. */
export type PluginErrorCode =
  | "manifest"
  | "path"
  | "frontmatter"
  | "skill"
  | "agent"
  | "coverage"
  | "digest";

export class PluginError extends Error {
  readonly code: PluginErrorCode;

  constructor(code: PluginErrorCode, message: string) {
    super(message);
    this.name = "PluginError";
    this.code = code;
  }
}
