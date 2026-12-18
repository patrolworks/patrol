# Operações offline — backup/restore de bundle (R2.1.3)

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
  pertinentes e `manifest.json` fechado (`patrol-bundle-v2`, schema v1).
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
