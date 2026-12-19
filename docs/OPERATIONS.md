# Operações offline — backup/restore de bundle (R2.1.3) e SSE/cursor (R2.2.1)

Procedimento operacional oficial local-trusted para estados que contenham efeitos
`spec-effect-v2`, snapshots blind `.2` e/ou somente estado R1 legado.

## Pré-condições

- Parar o daemon (`patrol-server`) antes de backup ou restore: o `Store` adquire
  `patrol.lock` exclusivo; com o daemon ativo o comando falha fechado (`Locked`).
- Executar como o mesmo UID proprietário do diretório de estado (comandos offline recusam root).
- `--state-dir`, `--destination` e `--bundle` devem ser caminhos explícitos; origem e destino não
  podem ser alias/symlink/hardlink entre si. O destino do backup deve ser novo e fora do state dir.

## Backup

```bash
patrol backup --state-dir /path/to/state --destination /safe/place/patrol-bundle-YYYYMMDD
```

- Cria um diretório `0700` com `patrol.db` (consistente via SQLite Backup API, incluindo WAL),
  `blind.key` (32B, validado), `evidence/<sha256(dispatch_key)>` para os finais de efeito
  pertinentes, `trace_export.key` quando presente e `manifest.json` fechado (`patrol-bundle-v3`,
  schema v1; restore ainda aceita `patrol-bundle-v2`, ver R6.3.2).
- Publicação create-only atômica; staging 0700/0600 é removido em erro. O relatório imprime apenas
  contagens agregadas (`schema_version`, `files`, `evidence`, `database_bytes`), nunca key, paths
  internos ou o manifesto.
- Registra `effect.backup` no audit do estado de origem após publicar.
- O snapshot é diagnóstico/arquivístico: não comprova ausência futura de efeitos na origem.

## Restore

```bash
patrol restore --bundle /safe/place/patrol-bundle-YYYYMMDD --state-dir /path/to/new-state
```

- Exige bundle válido (manifest fechado, digests, owner/mode, key/fingerprint compatível, DB
  integrity/history/FK/triggers, evidência de strict `done` íntegra) e destino novo/vazio (ou só
  `patrol.lock`). Bundle corrompido/adulterado falha sem publicar.
- Revoga sessões e PATs; grava marker global append-only `effect.restore.quarantine`; converte
  efeitos strict unresolved e jobs `.2` para `uncertain` (`restore_quarantined`) com X/C/problem/audit
  coerentes.
- Instala `blind.key` e evidências antes do rename final do DB; crash antes do rename deixa
  `.patrol-restore-pending` e o boot vazio é recusado; crash após rename tem DB já quarentenado.
- A instalação restaurada fica **recovery-only** para `spec-effect-v2`: novos claims/open/retry/
  enqueue v2 são bloqueados (inclusive keys derivados de cards restaurados). Admin `Done` com ledger
  válido importado e stop pré-janela sem efeito são permitidos. R1 legado não é bloqueado além das
  regras existentes.
- O relatório imprime apenas contagens (`revoked_sessions`, `revoked_tokens`, `quarantined_outbox`).

## Resolução admin de efeito incerto

- `GET /api/admin/cards/{id}/outbox` (ou `patrol admin outbox show`) exige admin PAT + admin key
  (`AdminConfig`, wire dual). Durante blind expõe apenas `requires_resolution` booleano e token CAS;
  após reveal lista refs opacas `e-16hex` e status sanitizados.
- `POST /api/admin/cards/{id}/outbox/resolve` (ou `patrol admin outbox resolve`) exige
  `request_id`, `expected_version_token` (ou `expected_version` fora do blind), `expected_state=uncertain`,
  `resolution=done|retry`, `reason` sanitizado ≤500B; `effect_ref` é opcional no servidor quando há
  apenas um item uncertain (obrigatório para escolher entre múltiplos após reveal).
- `done` só confirma com ledger físico real validado dentro do writer; `retry` só com prova
  NeverOpened + ausência real + lease expirada/exclusão sob gate + round retomável + sem restore
  marker. Caso contrário retorna 409 `evidence_insufficient` e registra `effect.resolve.denied`.
- Stop não é uma terceira resolução admin: pré-janela comprovada cancela sem efeito; pós-janela
  preserva `uncertain` e nunca declara ausência/cancel físico.

## SSE por cursor, epoch e restore (R2.2.1)

- **Migração/versão:** uma DB 0001 é migrada uma única vez pelo binário novo para a 0002
  (`card_events` + `stream_epoch`), mantendo backup pré-migração em `backups/`; sem backfill
  (head inicial 0). `patrol doctor --state-dir DIR` mostra `schema: v2` e
  `stream_epoch: <32 hex>` (em v1, `schema: v1` / `stream_epoch: absent`); binário antigo
  recusa DB 0002 por versão/checksum. Faça backup antes de atualizar o binário quando houver
  estado relevante.
- **Cursor:** `GET /api/events?cursor=<token>&repo=<repo>` (SSE) e
  `GET /api/events/head?cursor=<token>&repo=<repo>` (JSON `{requires_resnapshot, cursor}`)
  exigem cookie de sessão web + Host canônico (+ Origin exato se presente). Sem `repo=` o escopo
  é global; com `repo=` é o repo explícito. Token é opaco (`v1.<epoch>.<cursor_id>.<MAC>`) e
  vinculado ao escopo: não reutilize cursor de `repo=A` em `repo=B`/global. `Last-Event-ID` tem
  precedência sobre `cursor=` da query no reconnect nativo. Cursor de snapshot de board/card é
  assinado para o `repo` do snapshot e deve ser usado com o mesmo `repo=`.
- **Erros:** 400 `invalid_cursor` (malformado/não existente/à frente/escopo inválido ou
  divergente do MAC) → resnapshot/novo stream com cursor do snapshot; 410 `cursor_expired` só
  quando o epoch mudou (restore) → resnapshot; 401/403 → limpar estado/reauth; 503 só antes de
  headers (caps 8 globais/4 usuário) com `Retry-After: 1`. Cliente de referência:
  `web/sse-cursor-client.mjs` (EventSource + validate/head, retry bounded pelo último cursor
  processado, dedup, descarte de GET antigo e limpeza de estado cego em reconnect/logout).
- **Eventos cegos:** durante a janela blind o stream emite somente `{card_id, changed:true}`
  (sem version/seq/candidato); fora do blind, `{card_id, version}` + `id`. `cards.version` pode
  subir sem evento em mutações internas cegas (score/quota/hold/checkpoint/review) — clientes
  nunca inferem estado por lacunas de version e sempre fazem refetch/snapshot idempotente.
- **Backup/restore e epoch:** backup/restore (DB-only e bundle) validam o `stream_epoch`; restore
  de DB 0001 migra staging para 0002 e, em todo restore suportado, **rotaciona o epoch antes de
  publicar** (além de revogar sessões/PAT e quarentenar strict/`.2`). Consequência operacional:
  todos os cursores/streams abertos antes do restore passam a responder 410 e os clientes devem
  resnapshotar. Restart do daemon preserva o epoch e cursores válidos. Retenção: sem prune de
  `card_events` no MVP (o log e o índice `(repo,seq)` crescem com mutações públicas; monitore o
  tamanho do DB); um prune futuro exigirá resposta 410 explícita para cursores abaixo do mínimo.
- **Limitações:** cliente web desta fatia é módulo ESM testado via Node/EventSource fake (sem SPA,
  Playwright/Chromium ou assets embutidos — R2.2.2.x); sem backfill histórico; sem prune; sem
  R6.3/rede/harness real.

## Shutdown do daemon (R2.6)

`patrol-server` fecha a admissão, drena conexões e trabalhos bloqueantes e só então libera o
`Store`/`patrol.lock`. O resultado é explícito (ver `docs/R2.6.md`):

- `Graceful` — todo trabalho admitido terminou dentro do grace e o lock está livre quando o
  `shutdown()` resolve; o binário sai com código 0.
- `Pending`/`Failed` — ainda há job bloqueante, stream SSE ou passo do worker vivo; o lock pode
  continuar preso e o binário sai com código **3** e um aviso no stderr. Não reabra o state dir
  nem trate o shutdown como concluído; aguarde o job terminar (ou reinicie com política de crash).

`SIGTERM`/`SIGINT` seguem a mesma ordem. Nunca há `unlock` forçado nem polling do lockfile: o
contrato é sobre *quando* o handle do daemon deixa de existir.

## Engine boundaries and architecture policy (R2.7.1)

- **Build/test:** `cargo test --workspace --locked` runs `patrol-engine` pure decision/port tests and
  `crates/patrol-engine/tests/repo_policy.rs` (offline manifest/lock graph and production import
  scan). Focused command: `cargo test -p patrol-engine --test repo_policy --locked`.
- **Rules:** `patrol-engine` may depend only on `patrol-kernel`, `patrol-contracts`,
  `hmac = "=0.12.1"` and `sha2 = "=0.10.9"`; it must not import store/server/cli/auth, tokio,
  rusqlite, hyper/serde, std fs/net/process/time/thread/env/os/io or `unsafe`. `patrol-store` and
  `patrol-auth` must not depend on `patrol-engine`; `patrol-server` must depend on it and remains the
  composition shell. Do not add `StorePort`/`EvidencePort` or hidden engine I/O.
- **Transaction/lock order:** only the shell calls `Store::write`/`WriteTxn`; lock order is
  `effect_gate -> Store::write`; transactions stay short and contain no filesystem/witness/network
  I/O or system-clock reads. Pure engine decisions run inside the same `WriteTxn` after
  credential/actor revalidation and replay-before-CAS; audit/card mutation/`card_events` commit
  atomically. Witness/evidence adapters stay outside the transaction; `EventSink` notifications are
  emitted only after commit.
- **Ports:** `SystemClock` (`patrol-server::ports`) supplies `Clock::now_ms()`; `EventHub` implements
  `EventSink`; `FakeRuntimePort` is an in-memory deterministic adapter for the unstable synchronous
  `RuntimePort` (`unstable until R3.1 runtime/1`) with explicit deadlines, typed tickets/receipts,
  stop and reconcile. Real harness/runtime adapters/network are R3.1 only; R2.7.2 migration is not
  required for R3.1.

## Trace export (R6.3.2)

Normative rules: [`docs/R6.3.2.md`](R6.3.2.md). Operator procedure:

1. Key: `bootstrap`/`init` create `<state>/trace_export.key` (32 bytes, `0600`). Rotate or recreate it
   explicitly (the daemon never does) and restart the daemon:

   ```bash
   patrol trace-key rotate --state-dir <DIR>   # prints only "trace-key: rotated t1:<16 hex>"
   patrol doctor --state-dir <DIR>             # trace_export_key: ok|absent|invalid ...
   ```

   Rotation changes every pseudonym (`card_ref`, `run_id`, event ids); the receiver sees new cards/runs.
2. Receiver token: store the receiver bearer token in a `0600` file you own (one line, no spaces).
3. Config: write `<state>/trace_export.json` (`0600`) and restart the daemon; an invalid file refuses start:

   ```json
   {"enabled": true, "endpoint": "http://127.0.0.1:4318", "token_file": "/absolute/path/receiver.token",
    "allowed_pairs": [{"repo": "my-repo", "project": "my-project", "repository": "my-repository"}],
    "required": false}
   ```

   The receiver must allow each `project:repository` pair and the three `patrol.*` metric names.
   `required: true` makes `start`/`retry` answer `503 trace_unavailable` while the receiver is not ready
   (capabilities + fresh preflight) or the key is absent/invalid; reads/stop/approve continue.
4. Observe: `GET /api/trace/stats` (any authenticated user) shows state, reason, queue and counters.
   Losses (queue full, oversize, shutdown, crash/restart, degraded) are declared in counters, never retried
   from history.
5. Backup/restore: bundles carry the key (`patrol-bundle-v3`); restoring a `v2` bundle leaves export disabled
   until `trace-key rotate`. Remove `trace_export.json` to unconfigure export.
