# ContextPatrol MCP

The MCP server accepts POST on `/mcp` with `Authorization: Bearer <token>` and JSON responses in Streamable HTTP
without a session. `GET /health` checks the process. `tools/list` declares `get_codebase` and `get_documentation`.
The token grants read access to the repositories on the service's list and, when documentation is configured, queries
the external index. The mirror's local path is the service's configuration.

`get_codebase` reads one commit of a registered repository. The request carries the repository, the full SHA, the task
text, the maximum number of bytes and the profile. The structured response states the analyzed commit, files with
references and optional excerpts, imports between the returned files, the coverage of the analyzed languages and
whether there was truncation. An empty file list is valid. The limit includes the response JSON and also applies to
the rendered `context.md`, in UTF-8. The JSON-RPC envelope and its transport metadata have an independent limit. A
missing SHA, an unavailable repository or an analysis failure produce an MCP error without mirror details.

`get_documentation` answers two requests. For an already indexed library, it carries the name, the optional version,
the query and the maximum number of bytes. The response brings the library, the requested version or `null`, pages
with title, URL and excerpt, and whether there was truncation. Without the documentation service configured, the tool
stays listed and that call answers that documentation is not configured. A query failure does not include the
service's address. This process does not index the web: the query goes to a
[Grounded Docs](https://github.com/arabold/docs-mcp-server) in read-only mode, through the `search_docs` tool.

For a registered repository, the same method carries the repository, the full SHA and the maximum number of bytes. The
response brings the repository, the commit, the Markdown packed with Repomix and whether there was truncation. Repomix
ignores what `.gitignore` and its own default patterns ignore, and removes files that Repomix itself marks as
sensitive. The repository's executable configuration is not loaded. A missing SHA, an unavailable repository or a
packaging failure produce an MCP error without mirror details.

The executable schema and the example live in this directory. The `contextpatrol query` CLI keeps its own 1.0
contract and does not access the network.

The read-only HTTP routes used by the Patrol shell are specified in [read-api.md](read-api.md).

## Profiles

`implementation` (source code, matches with the task and dependencies) and `review` (reverse impact and test hints,
never invented coverage). The CLI and library also accept `overview` and `architecture`. Over MCP the request has no
seed `paths`, so `graph.impacted` is always empty; use the CLI or library when reverse impact matters.

## Coverage

The service serves repositories in any language. An import graph only exists for the languages the analyzer knows
(today TS/JS, Python, Go and Rust). The others have word-only selection, and the reverse impact is empty. `coverage`
states this in every response, and the consumer cannot treat an empty impact of a `lexical` language as "nothing
affected".

## Mirror

The `<mirrors>/<owner>__<repo>.git` layout (bare). Who writes: OmniPatrol (`git fetch` before the query; in read
mode — no GitHub App — the bridge still writes it by anonymous fetch when it starts, and ContextPatrol's doctor
reports `waiting` for a repository until the mirror exists). Who reads:
ContextPatrol, read-only, mounted read-only in the container. A `local` backend repository's mirror is a bare clone of
the configured path, updated by the same fetch.
