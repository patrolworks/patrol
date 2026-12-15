# Plugins, personas and skills

A Patrol plugin is one directory in the [Agent Plugins 1.0](https://agent-plugins.org/schemas/1.0.0/plugin.schema.json)
format that also carries the personas Patrol runs. The format is the contract: a plugin that does not validate is not
loaded, and the loader names the plugin, the persona or the skill that failed.

## Layout

```text
plugins/patrol-<persona>/
  plugin.json                                  the manifest, closed keys only
  skills/<theme>/SKILL.md                      the themes this persona uses
  org.patrolworks.patrol/agents/<persona>.md   the persona, a client extension
```

Each product persona ships in its own plugin: `plugins/patrol-analyst/`, `plugins/patrol-spec-reviewer/`,
`plugins/patrol-architect/`, `plugins/patrol-architecture-reviewer/`, `plugins/patrol-developer/`,
`plugins/patrol-code-reviewer/` and `plugins/patrol-scout/`. The manifest `name` matches the directory
(`patrol-<persona>`), `version` is `0.2.0`, and `skillsUsed` prefixes themes with the owning plugin
(for example `patrol-developer:implementation`).

The manifest has exactly seven keys: `$schema`, `name`, `version`, `description`, `author`, `license` and `keywords`.
`$schema` must be `https://agent-plugins.org/schemas/1.0.0/plugin.schema.json`, `name` must equal the directory name
and use lowercase letters, digits and dashes, `version` must look like `1.0.0`, and `keywords` must be a non-empty
list of short lowercase names. An unknown key is an error, never a silent extension.

## Persona is not skill

A **skill** is a theme: what a repository, a stage or a review needs to know. A **persona** is who does the work: its
role, its boundaries and the themes it may use. The two have different shapes and different lives.

A skill lives in `skills/<theme>/SKILL.md`:

```text
---
name: <theme>            # equal to the directory name
description: Use when …  # at most 1024 characters, saying when to use it
metadata:
  project: patrol
  theme: <theme>
  version: 1.0.0
---

the theme itself, as instructions
```

A persona lives in `org.patrolworks.patrol/agents/<persona>.md`:

```text
---
name: <persona>          # equal to the file name
description: <what it does, in one sentence>
skills:                  # themes this persona may use; every one must exist
  - <theme>
---

the role, its boundaries and its contract
```

`org.patrolworks.patrol` is a reverse-domain client extension: the Agent Plugins format does not define agents yet, so
Patrol keeps them in its own namespace until it does.

Two rules keep the split honest: a persona cannot share a name with a theme, and **every theme must be referenced by
at least one persona**. An orphan theme is refused, because a theme nobody loads is a theme nobody keeps true.

## Specialist and generic personas

A specialist persona names the few themes its stage requires — the analyst writes a specification and reads the
repository's conventions, nothing else. A generic persona composes more themes without owning them: the scout
proposes one small improvement and therefore reads evidence, repository conventions and test strategy together. Both
shapes reuse the same themes; no theme is duplicated per persona, and persona bodies stay about the role.

## Validation, digests and skills used

`packages/plugins` exposes `loadPlugin`, `loadPlugins`, `validate`, `listSkills`, `skillsUsed` and `digestPersona`.
Validation walks the whole plugin tree first: a symlink anywhere, an internal `README.md` and any path that escapes
the plugin root are refused, and so is a skill whose frontmatter does not match its directory, a description that
does not say when to use it, metadata without `project`, `theme` or `version`, a persona that names a missing theme,
and a theme no persona references.

`digestPersona` is the canonical identity of a persona as a run uses it: the persona body, its description, the
harness, model and effort when the persona pins them, and the body of every theme it names — sorted, so the digest
does not depend on file order. `skillsUsed` returns the same themes as `plugin:theme` names, sorted, for a receipt.

## The product plugins

Seven plugins carry the seven product personas over ten unique themes (18 theme copies):

| Plugin | Persona | Themes |
| --- | --- | --- |
| `plugins/patrol-analyst/` | `analyst` | specification, repository-conventions |
| `plugins/patrol-spec-reviewer/` | `spec-reviewer` | spec-review, repository-conventions |
| `plugins/patrol-architect/` | `architect` | planning, test-strategy, repository-conventions |
| `plugins/patrol-architecture-reviewer/` | `architecture-reviewer` | architecture-review, repository-conventions |
| `plugins/patrol-developer/` | `developer` | implementation, test-strategy, repository-conventions |
| `plugins/patrol-code-reviewer/` | `code-reviewer` | code-review, test-strategy |
| `plugins/patrol-scout/` | `scout` | improvement-triage, evidence, repository-conventions, test-strategy |

A theme used by more than one persona is copied byte for byte into each plugin that names it; `test/plugins`
fails the check when two copies of the same theme drift apart. Every theme is referenced at least once, and no
plugin carries a README, a symlink or a path that escapes the plugin root. Each persona keeps its canonical
digest, so a run records the same identity it always did — only the `plugin:persona` prefix changed
(each persona now resolves under its own `patrol-<persona>` plugin).
