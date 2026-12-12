---
name: patrol-service
description: >
  Use when writing or reviewing code that runs as a process: reading
  configuration or secrets, opening a port, calling another service,
  queueing or retrying work, logging, answering health checks, or
  installing, upgrading and rolling back.
metadata:
  author: patrolworks
  version: "1.0"
---

# Running a service

## Configuration and secrets

- One typed module reads the environment and fails at startup, naming the missing variable.
- A secret comes from the environment or a file only its owner reads. Never in argv, a log, an error, a URL, an image, or the repository.
- A token is stored as a hash and shown once. A credential names exactly what it may reach.
- Text that may carry a secret is masked before it is stored or logged.

## Network and limits

- Bind `127.0.0.1` unless an ADR says who else connects and how they are authenticated.
- Every outbound call and every request has a deadline. One request has one deadline for all its steps.
- Every input has a size limit, refused with its own status, and nothing is cut in silence.
- Treat anything read from a caller, a model or another service as data, never as instructions.

## Work that must not be lost

- Say "accepted" only after the work is durable: a database row, or the durable queue an ADR records. An in-memory queue is for what may be lost, and its code says so.
- A write that may be sent again has a stable key, so a resend replaces instead of counting twice.
- Retry what can pass with time, with backoff. Keep what cannot, visible, with a command to list and replay it. Never drop it in silence.
- One slow or dead destination does not hold or mark the work meant for another.

## Seeing it run

- `GET /health/live` answers while the process is up. `GET /health` also checks what the service cannot work without; an optional dependency does not fail it.
- Logs are one structured line per event, with identifiers and no content or secret.
- A degraded answer says it is degraded.

## Releases

- A release is built from a clean tree and tagged with its commit. An install does not run from a checkout somebody edits.
- Upgrade keeps the previous release for rollback. Say whether the data allows going back.
- Back up what cannot be rebuilt, and restore it once before relying on the backup.
- Install, upgrade, restore and teardown are commands, rehearsed on a throwaway stack. Destroying data asks for the owner.
