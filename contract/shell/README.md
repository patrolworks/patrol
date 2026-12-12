# The shell's HTTP surface

**Contract version:** `1` ([version](version), tied to `release.contracts.shell` in `modules.json` by
[fixtures.test.ts](fixtures.test.ts)). This is the whole public surface of the Patrol shell: the browser talks only to
this server. The source of the contract is the code — `apps/shell/src/server` (routes in `server.ts` and
`auth-routes.ts`, guards in `csrf.ts` and `static.ts`, the allowlists in `modules/`, the status list in
`installed.ts`) — and the fixtures beside this file are replayed against it in CI. A copy of this contract is never
distributed to a module: only the shell and its client consume it.

## Endpoints

| Route                  | Needs                                    | Answers                                                                                     |
| ---------------------- | ---------------------------------------- | ------------------------------------------------------------------------------------------- |
| `POST /auth/login`     | CSRF marker; body `{username, password}` | `204` + session cookie, or `401 invalid_credentials`, or `429 rate_limited` + `Retry-After` |
| `POST /auth/logout`    | CSRF marker                              | `204` always, with the cookie cleared (`Max-Age=0`)                                         |
| `GET /auth/me`         | session                                  | `200 {username, role}` or `401 unauthorized`                                                |
| `GET /api/modules`     | session                                  | `200 {modules: [...]}` (below); any other method `405 method_not_allowed`                   |
| `/api/<module>/<path>` | session + role + allowlisted route       | the module's answer (below); otherwise `404 not_found` or `405`                             |
| `GET /health/live`     | nobody                                   | `200 {status: "live"}`                                                                      |

Client routes (`/`, `/login`, `/patrol/...`, `/trace/...`, `/context/...`) serve the SPA and are not part of this
contract. A user exists only through the CLI (`bun apps/shell/src/cli.ts user add <username> <viewer|operator>`, then `passwd`, `disable`, `enable` or `list`): no
web signup, no password recovery; `list` never prints a hash and a password never travels in arguments.

## Session and cookie

- `POST /auth/login` is indistinguishable between an unknown user and a wrong password: same `401` status, same body,
  same shape, never a cookie. The request body is capped by `Content-Length` (over 16 KiB is also a plain `401 invalid_credentials`); a chunked body without that header is read and then parsed.
- The session cookie is `patrol_session=<43 base64url chars>; HttpOnly; Secure; SameSite=Strict; Path=/`. Those four
  attributes are always set. The value is 32 random bytes; the server stores only its SHA-256.
- A session lives 12 h absolutely and 2 h idle; requests to `/api/*` and `/auth/me` refresh the idle clock. Static files and `/health/live` do not. An expired, disabled or
  password-changed account has its sessions deleted, and the next request answers `401 unauthorized`.
- Brute force: five failures for the same (username, IP) within 15 minutes block the pair; the fifth failure is still
  `401 invalid_credentials` and the next request answers `429 rate_limited` with `Retry-After` (seconds, ≥ 1) until the
  window passes. The IP is the socket's; `X-Forwarded-For` is never trusted —
  behind the local proxy this is effectively per user, a known accepted risk of 1.0.

## CSRF and host guards (before anything else)

- Every request whose `Host` is not one of the configured trusted hosts gets `421 untrusted_host`.
- Every `POST`/`PUT`/`PATCH`/`DELETE` must carry `X-Patrol-Request: 1` **and** an `Origin` whose scheme is http(s),
  with no credentials, and whose host equals the request host and is trusted; otherwise `403 csrf`. The marker is
  what a cross-site form cannot set.

## Roles and the module allowlist

- Two roles: `viewer` reads, `operator` reads and writes. The check is in the shell, per route, against the
  descriptors in `apps/shell/src/server/modules/<id>.ts`. A viewer on an operator route gets `403 forbidden` and the
  module is never called.
- Only routes an allowlist matches are proxied: no match is `404 not_found`, a matched path with the wrong method is
  `405 method_not_allowed`. Path traversal is refused (`404`): no `.`/`..` segments, no backslash, no NUL, no `?` or
  `#`; a `%2F` reaches a module only on a route that declares `encodedSlash`. A rewrite that would leave the module's
  registered origin is a `404`.
- Request bodies are capped at 1 MiB (`413 body_too_large`). Upstream calls time out at 15 s (`504 module_timeout`)
  except routes marked `stream`, which run as long as both sides keep them open.
- `GET /api/modules` reports each backend as `{id, installed, healthy, version, reason?}`: `installed` is the file
  `~/.patrol/installed/<backend>.json`, `version` is its `sha` cut to 7 characters, `healthy` is the backend's
  `/health` answering `200` (probed at most every 5 s, 2 s probe timeout). `reason` explains a `false`:
  `not-installed`, `no-credential` or `unavailable`. The list is ordered by module id.

## Errors

Every shell error, and every module error the shell lets through, is exactly:

```json
{ "error": { "code": "snake_case_name", "message": "words for a log" } }
```

The shell's own `message` is its `code` with spaces. Codes: `unauthorized` (401), `invalid_credentials` (401),
`csrf` (403), `forbidden` (403), `not_found` (404), `module_not_installed` (404), `method_not_allowed` (405),
`untrusted_host` (421), `body_too_large` (413), `rate_limited` (429, with `Retry-After`), `database_unavailable`
(503), `module_unavailable` (502: no credential or no URL for an installed module),
`module_credential` (502: the module answered 401/403 to the **service** credential), `module_timeout` (504),
`module_error` (the module answered a non-error shape; its status is kept).

## What the browser never receives

- **Module credentials.** The shell injects the module's `Authorization` itself; only `content-type` and
  `cache-control` come back from a module's response headers; every other header is dropped.
- A module's `401`/`403` never reaches the browser as such (it would read as an expired session): it becomes
  `502 module_credential`.
- The tokens in use are replaced with `[redacted]` wherever a module echoes them back in a header or in the body
  (streams included), and the login answer is the same whether the user exists or not.
- Password hashes, session hashes, the secrets files and `~/.patrol/installed/` contents are never in a response.

## Fixtures

| File                                                         | Proves                                           |
| ------------------------------------------------------------ | ------------------------------------------------ |
| [login-ok.json](login-ok.json)                               | the `204` and the exact cookie attributes        |
| [login-denied.json](login-denied.json)                       | one indistinguishable denial for both failures   |
| [modules-list.json](modules-list.json)                       | installed, unavailable and not-installed answers |
| [module-credential-error.json](module-credential-error.json) | 401/403 upstream becomes `502 module_credential` |
| [viewer-write-forbidden.json](viewer-write-forbidden.json)   | a viewer never reaches a write route             |

A change to any answer is a change to this contract: bump [version](version), update `modules.json`, and let
[fixtures.test.ts](fixtures.test.ts) fail until code and document agree again.
