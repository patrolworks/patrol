# Patrol

Patrol is the independent orchestrator core for development cards. A card moves through a declarative workflow
(for example `Spec -> Plan -> Build`) with candidate agents, blind review scored against a rubric, deterministic
selection, and a human merge. Extensions are optional: OmniPatrol adds the OpenShell sandbox runtime, TracePatrol
adds telemetry and memory, and ContextPatrol adds repository context and code intelligence.

This repository is the fresh core (workflows, personas/skills, harness adapters, forge, store, CLI/API/UI and
deploy), rebuilt incrementally with CI from the first commit. The four archived reference projects are read-only
inputs; no archived code or planning history is committed here.

## Documentation

- [AGENTS.md](AGENTS.md) - how a change is made in this repository: cards, review, integration and security.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) - target architecture, boundaries and extension ports.
- [docs/SECURITY.md](docs/SECURITY.md) - trust boundaries, credentials and secret handling.
- [docs/PLUGINS.md](docs/PLUGINS.md) - plugin format, personas and the themes they share.

## License

MIT.
