# Security

Do not open a public issue for a vulnerability. Use this repository's **Security → Report a vulnerability** (GitHub
private vulnerability reporting). Include the affected version or commit, a minimal reproduction and the impact. We
acknowledge within 5 business days and coordinate disclosure with you.

## Scope

The shell (login, sessions, roles, module proxy), the contract, the shared skills, the design system and the deploy code
in this repository. Third-party services and runtimes (GitHub, model providers, container runtimes, OpenTelemetry) are
out of scope here.

## Design limits

Patrol runs on a host you control. The shell is the only browser-facing process: it stores users, sessions and login
attempts in PostgreSQL and forwards only declared routes, injecting a module credential that never reaches the browser.
Sandboxes are not a hostile-code boundary; the deploy executes only commands from `patrol.yaml`; secrets stay in
operator-owned files outside the repositories and are never read from a repository or printed.

## Secrets

Never paste tokens, private keys or customer data in an issue, a pull request or a log. The project will never ask for a
credential in a public thread.
