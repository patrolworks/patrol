/**
 * Tool names as one thing: the harnesses spell the same tool differently ("Bash", "bash", "shell"; "Read",
 * "read_file"), and a table that lists them apart is counting the spelling, not the tool.
 */
const ALIASES: Record<string, string> = {
  shell: "bash",
  read_file: "read",
};

/** The same tool under one name, lower case; an unknown spelling keeps its own name, only in lower case. */
export function toolName(raw: string | null | undefined): string {
  const name = (raw ?? "").trim().toLowerCase();
  if (name === "") return "";
  return ALIASES[name] ?? name;
}
