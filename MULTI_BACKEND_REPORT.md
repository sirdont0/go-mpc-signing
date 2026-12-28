# MPC: три профиля, проверка и дальнейшие security gates

Дата: 28.12.2026. Синтетические ключи, локальный стенд, никаких внешних транзакций. Это дополнение к исходным [FROST report](IMPLEMENTATION_REPORT.md) и [EOA research report](EOA_RESEARCH_REPORT.md); исторические benchmark и scanners в них не выдаются за сегодняшние.

## Свежая проверка после исправления тестового ожидания — 28.12.2026

| Команда | Результат | Примечание |
| --- | --- | --- |
| `make check` | **PASS** | Root unit/integration tests, `go test -race`, `go vet`, проверка локального DKG dependency и двухпроцессная FROST demo |
| `go test -run '^TestDurableEOAPipeline

| Backend | Кривая / подпись | Где работает | Gate |
| --- | --- | --- | --- |
| frost-ed25519 | Ed25519 / FROST | Два независимых mTLS процесса, `mpc serve` | Функциональный baseline |
| taurus-cmp | secp256k1 / threshold ECDSA | Два lab процесса, anonymous pipes, EIP-1559 | Research only |
| bnb-gg18 | secp256k1 / threshold ECDSA | Два lab процесса, anonymous pipes, EIP-1559 | Research only, приоритет review |

`pkg/mpcprofile` — явный registry, `cmd/mpc-lab` — селектор и runner. `make lab-check`, `make lab-race`, `make lab-bench`; можно выбрать отдельный backend или список. Неизвестный backend и попытка активировать ECDSA lab в FROST API отклоняются. Не переключать алгоритм для существующего ключа: новый профиль требует своего keygen и key identity. Общий тестовый runner — не общий production signing API.

## 2. FROST hardening

- DKG: собственный Round-1 нельзя подменить; оба участника сверяют упорядоченный transcript, включая session ID, по authenticated peer channel. Это application binding, не изменение DKG Fiat–Shamir proof.
- Хранение: POSIX lock data-dir на lifetime CLI процесса; атомарная exclusive публикация доли, проверка типа/permissions inode, fsync данных и каталога. Ошибка записи журнала приводит к fail-closed. Нет защиты от полного rollback каталога root/администратором.
- Синхронный audit JSONL с SHA-256 hash chain, sequence и previous hash. Проверка при startup обнаруживает повреждение, изменение/перестановку записи и неполную строку. Нет независимого внешнего anchor, WORM или доказательства отсутствия удаления корректного suffix.
- TLS identity loader открывает private-key inode один раз с `O_NOFOLLOW|O_NONBLOCK`, проверяет regular-file и permissions, ограничивает PEM 1 MiB и очищает временный PEM buffer. Обе стороны TLS требуют 1.3; server требует и проверяет client certificate.
- Independent approval: опциональный pinned public key на обоих участниках, signed intent связан с key ID, request digest и expiry (max 5 min); проверка prepare/complete. Demo сохраняет allowlist-only режим. Политика custody, authority service, dual control и external approval lifecycle ещё не реализованы.
- 16 активных signing sessions, concurrent unique operations/replay. Новый нагрузочный тест выявил реальную race в `bytemare/frost` (глобальный mutable SHA-512 hasher в `internal/hashing.go` закреплённого upstream). Наблюдался panic `d.nx != 0`. `internal/frostguard` сериализует Commit/Sign/VerifyAndAggregate, не удерживая lock во время сетевых запросов и дисковых операций. Это локальная mitigation, а не исправление upstream; нужен отдельный review/upstream fix.
- Реальные OS subprocess SIGKILL обоих участников после sign prepare, DKG reservation/restart, отказ повторного session и operation ID, повторная подпись прежним ключом после рестарта.
- Локальный TCP relay сохраняет TLS end-to-end: задержка установления соединения, разрыв после reservation, отсутствие подписи, explicit abort и восстановление. Это не WAN benchmark и не исчерпывающий fault injection.

## 3. EOA hardening

На закреплённых версиях (BNB `v4.0.0-20260923032227-f204718ae595`, Taurus `v0.7.0-alpha-2025-01-28`) сохраняются независимые DKG, стандартная ECDSA verification, recovered sender, low-s и отдельный local-EVM ключ. EVM chain 1337 проверяет receipt status, nonce и балансы. Sepolia chain ID 11155111 проверяется offline, broadcast не выполнялся.

В `research/eoa/malicious_test.go` добавлены пять synthetic malicious-peer сценариев, обязательных для runner:

| Backend | Проверка | Результат |
| --- | --- | --- |
| CMP | Подмена broadcast metadata | Отклонена принимающей стороной |
| GG18 | Подмена broadcast metadata | Отклонена |
| GG18 | Некорректный короткий Paillier modulus | Отклонён |
| GG18 | Повреждённый DLN proof, проходящий basic shape check | Отклонён |
| GG18 | Повреждённый range proof на signing round, проходящий basic shape check | Отклонён |

Проверяется фактическая инъекция, ожидаемый rejection принимающей стороны, exit codes обоих участников и отсутствие публичной подписи, а не произвольный crash/timeout. GG18 adapter валидирует фазу, тип и routing до передачи parsed message библиотеке. Обязательные upstream checks проверены на указанных сценариях; в pinned source `ecdsa/keygen/round_2.go` вызывает DLN proof verification, `round_3.go` проверяет modulus proof, signing rounds проверяют proof/session context. Не доказана полнота проверок, side-channel resistance или соответствие exact-commit независимому аудиту. CMP остаётся comparator; BNB — кандидат, не победитель по security.

## 4. Проверки и evidence

| Проверка | Результат |
| --- | --- |
| CMP + GG18 parallel check (protocol / policy / vet / modules) | PASS: `data/lab/20261227T221723Z-1202127186/summary.json` |
| CMP + GG18 protocol/policy race | PASS: `data/lab/20261227T222051Z-3783495057/summary.json`; FROST в этом старом прогоне предшествовал новым тестам |
| FROST check после mitigation | PASS: `data/lab/20261227T223108Z-1733440292/summary.json` |
| FROST race после mitigation | PASS: `data/lab/20261227T223114Z-3572181730/summary.json` |
| FROST concurrent regression `-race -count=5` | PASS, 5 × 12 unique signatures и concurrent duplicate operation test |
| BNB decoder native fuzz `-fuzztime=15s -parallel=2` | PASS, 89 099 executions |
| govulncheck v1.11.0 -test (root и EOA) | No vulnerabilities found; ограничено известной Go vuln DB |
| gosec v2.31.0 root (после TLS PEM loader hardening) | 0 unsuppressed issues, 9 обоснованных локальных nosec |
| Root final `make check`, build, module verification, process demo | PASS, включая повторный race после исправления |
| Root `make fuzz` после TLS hardening (4 targets) | PASS: 6 238 106 executions суммарно |
| Fresh root `go test ./... -count=1`, `go test -race ./... -count=1`, `go vet ./...` | PASS по всем пакетам 28.12.2026 |
| Fresh nested `research/eoa: go test ./... -count=1`, `go vet ./...`, `go mod verify` | PASS; полный test run 365.716 s; toolchain go1.26.12 |
| All-profile `lab-race` | PASS: `data/lab/20261228T001725Z-847596088/summary.json`; FROST, CMP, GG18 |
| All-profile `lab-fault-race` | PASS: `data/lab/20261227T234404Z-2158362251/summary.json`; frame crash and state conflict under race detector |
| All-profile `lab-stress` | PASS: `data/lab/20261227T235014Z-502545125/summary.json`; 240 FROST signatures, 101 verified local EVM receipts per ECDSA profile |
| Independent Anvil local EVM | PASS: `data/lab/20261227T233907Z-4044595303/summary.json`; five transfers per ECDSA profile across worker-pair restarts |

Первый новый FROST race run **FAIL** до mitigation: `data/lab/20261227T222918Z-1723176066/summary.json`. Не удалён. Исторический EOA benchmark (до этой итерации, 3 DKG × 10 signatures, sequential): median signing CMP 1091 ms, BNB 420 ms; DKG CMP 1957 ms, BNB 13349 ms. Результаты параллельного race/check не считаются benchmark. FROST подписывает другой формат — не сравнивать напрямую.

### Матрица исходного задания MPC-01–MPC-08

| ID | Статус | Реализация и evidence | Что не доказывает / остаточная граница |
| --- | --- | --- | --- |
| MPC-01 — dealerless DKG без сборки полного ключа | PASS для лабораторного профиля | FROST: два реальных процесса, локальные `KeyShare`, общий public key; EOA: CMP/GG18 worker DKG. `make check`, `make lab-check`, durable E2E. | Независимая криптографическая экспертиза DKG и независимые administrative domains не подтверждены. |
| MPC-02 — обе стороны участвуют в подписи, обычный verifier принимает результат | PASS для лабораторных профилей | FROST shares агрегируются и проверяются `crypto/ed25519`; EOA EIP-1559 проверяется по ECDSA, low-s и recovered sender; локальные EVM receipts подтверждены. | FROST Ed25519 и EOA ECDSA имеют разные signing contracts; это не взаимозаменяемые backend для одного ключа. |
| MPC-03 — без одного участника подпись не выдаётся | PASS в проверенных сценариях | FROST `TestMissingParticipantProducesNoSignature`; EOA missing/crash/frame fault suites и отсутствие public result после SIGKILL. | 2-of-2 не обеспечивает availability; не доказаны WAN SLA и независимые хосты. |
| MPC-04 — session, roster, operation, replay и context binding | PARTIAL: application binding PASS | Signing canonical bytes содержат session/operation/purpose/context/message; durable journal блокирует повтор. DKG ordered Round-1 transcript связан с session ID и peer mTLS envelope; substitution/replay tests PASS. | DKG session ID не встроен в Fiat–Shamir proof context самой зависимости; application transcript binding не равен protocol-level DKG domain separation. |
| MPC-05 — журнал без секретов | PASS для локального audit contract | Metadata-only `audit.Event`, SHA-256 chain, sequence/previous hash, fsync/fail-closed и tamper tests. | Нет независимого checkpoint/WORM sink; владелец/root может удалить suffix или переписать весь локальный журнал и chain. |
| MPC-06 — два отдельных Go-процесса, coordinator без shares | PASS для demo/lab | `mpc demo` запускает два дочерних процесса; FROST Round-2 идёт peer-to-peer по mTLS; EOA использует два worker процесса и anonymous pipes для протокольного lab. | Процессы на одном host не являются физически или административно независимыми доменами. |
| MPC-07 — сравнить 2–3 протокола и ограничения | PASS для сравнительного задания | FROST, Taurus CMP и BNB GG18 описаны в `PROTOCOL_COMPARISON.md`; registry/runner выполняют общие check/race/fault/stress suites и local-EVM E2E для ECDSA. | Это не independent audit; GG20 как отдельная реализация не исследована; лабораторные метрики не являются production SLA. |
| MPC-08 — команды, код, тесты, README | PASS для стенда | `make run`, `make check`; EOA отдельно: `make lab-check`, `lab-race`, `lab-faults`, `lab-fault-race`, `lab-stress`, `lab-anvil`; документация и evidence сохранены. | Корневой `go test ./...` не включает nested `research/eoa`; команды lab запускаются отдельно. |

### Внешний аудит и provenance криптографических библиотек

Эта проверка отделяет наличие публичного аудита от фактического соответствия
аудированной версии. Ни один из двух EOA-кандидатов пока нельзя считать
production-approved.

**Taurus CMP** (`github.com/taurusgroup/multi-party-sig`
`v0.7.0-alpha-2025-01-28`):

- Публичный отчёт Kudelski от 31.10.2022 действительно относится к CGGMP/CMP,
  но его scope — fork `multisig-labs`, commit
  `1c20cbbca313a5bbbdbeae497144294658257100`, а не закреплённый здесь upstream
  release. Из scope исключены реализации криптопримитивов, identifiable-abort
  протоколы и DoS. В отчёте: 1 High, 4 Medium, 2 Low и 7 Informational findings.
- В отчёте High finding о допустимой нулевой ECDSA-подписи и Medium finding о
  недостающем `fac` proof помечены как исправленные. В закреплённом upstream
  исходнике проверено: `pkg/ecdsa/signature.go` отклоняет нулевые `r` и `s`;
  `protocols/cmp/keygen/round3.go` отправляет `message4{Share, Fac}`, а
  `round4.go` проверяет `body.Fac` через `zkfac`. Проверки replayable ZK proofs и
  постоянного SID в отчёте оставлены на стороне приложения: наш адаптер передаёт
  уникальный session ID в `protocol.NewMultiHandler` для каждого DKG/sign run.
- GHSA-7f6p-phw2-8253 затрагивает старые версии `<= v0.6.0-alpha-2021-09-21`;
  pinned `v0.7.0-alpha-2025-01-28` указан как patched. Advisory описывает DKLS
  OT path; наш выбранный CMP path не импортирует `internal/ot`. Это не отменяет
  необходимость отслеживать advisory при возможном переходе на DKLS.
- Upstream README сам предупреждает, что проект требует дальнейшего тестирования
  и аудита перед production. Поэтому отчёт 2022 года — полезное evidence по
  конкретным findings, но не сертификат текущего pinned release.

Источники: [Kudelski audit 2022](https://uploads-ssl.webflow.com/62f90a8443126c2ee50f4c4e/643ee88bf91b375b39ba2613_Kudelski_multisig_labs_report_1.1.pdf),
[upstream audit issue #103](https://github.com/taurushq-io/multi-party-sig/issues/103),
[GHSA-7f6p-phw2-8253](https://github.com/taurushq-io/multi-party-sig/security/advisories/GHSA-7f6p-phw2-8253),
[Taurus repository and disclaimer](https://github.com/taurushq-io/multi-party-sig).

**BNB GG18** (`github.com/bnb-chain/tss-lib/v4`
`v4.0.0-20260923032227-f204718ae595`):

- Это Go pseudo-version на commit `f204718ae595`, а не tagged v4 release;
  GitHub Releases на дату проверки показывают `v3.0.0` как последний tagged
  release. Нельзя переносить аудит 2019 года на этот commit.
- В release notes `v2.0.0` заявлены исправления TSSHOCK и GHSA-5cjx-95fx-68q9,
  session binding для подпротоколов и дополнительные проверки; `v3.0.0` добавил
  дополнительные проверки modproof/VSS и constant-time операции. В закреплённом
  v4 исходнике отдельно проверено, что `NoProofMod`/`NoProofFac` bypass удалён,
  ModProof и FacProof генерируются и проверяются без compatibility fallback,
  а signing round требует `SetSessionNonce`.
- Публичный Kudelski audit BNB относится к старому коду 2019 года, а не к v4
  pseudo-version. Независимый аудит точного commit `f204718ae595` не подтверждён.

Источники: [BNB tss-lib releases](https://github.com/bnb-chain/tss-lib/releases),
[BNB repository/security policy](https://github.com/bnb-chain/tss-lib),
[BNB security page](https://github.com/bnb-chain/tss-lib/security).

Локальные `govulncheck` и `gosec` не заменяют криптографический аудит: отсутствие
известных Go advisories не доказывает корректность протокола, доказательств,
side-channel устойчивость или безопасность конкретной сборки.

## 5. Остаточные gates

- **C3 BLOCKED**: EOA adapters по-прежнему тестовые, не custody services. Следующая итерация реализовала versioned encrypted shares, operation reservation, signed authorization, mTLS, durable replay/abort/audit и локальный Anvil в интеграционном стенде; см. [DURABLE_EOA_REPORT.md](DURABLE_EOA_REPORT.md). Независимые production key epochs/rotation, anchor для rollback, проверка библиотек и API integration остаются открыты. Не активировать EOA в сервисе до выполнения gate.
- Exact-commit independent audit обеих ECDSA и FROST/DKG dependencies, расширенная adversarial matrix (каждый раунд, malformed points, proof/replay/broadcast, abort after output), side-channel review и provenance. Fuzz, race, gosec и SCA не заменяют эти проверки.
- Реальные независимые хосты, network chaos, нагрузочные тесты и latency/throughput/SLA, backup/rollback detection, resharing/rotation, внешний audit sink/checkpoint, отказоустойчивость, управление секретами.
- HSM/СКЗИ: сначала подтвердить поддержку конкретных MPC primitive operations, режимов хранения и threat model у производителя; обычный PKCS#11 Sign не означает поддержку DKG/FROST/threshold ECDSA. ФСБ/ФСТЭК/Банк России: отдельная оценка применимости НПА, реальные устройства и документы. Сертификация не подтверждена.
- Sepolia testnet transfer — только отдельный согласованный синтетический сценарий с тестовым ETH и test endpoint; текущий lab хранит только синтетические зашифрованные доли во временных локальных директориях и отправляет транзакции только в приватные тестовые EVM. Для исходного тестового задания достаточно локального стенда.

В репозиторий включены исходники и выборочные отчёты. Полные локальные прогоны в `data/lab/` исключены из Git.

Три профиля можно независимо выбирать и сравнивать уже сейчас. Production-ready статус ни одному не присвоен.

## Follow-up hardening — 2026-12-28

- Tightened private-file permission validation across TLS, durable storage, audit, and participant locking; `0700` private files and special mode bits are now rejected, with regression coverage.
- Hardened FROST DKG Round-2 secret transport without changing its JSON/base64 wire contract: manual wipeable serialization, byte-slice decoding, strict field validation, and cleanup of accessible buffers.
- Post-change checks: `make check` PASS (unit/integration, race, vet, demo), `go build ./...` PASS, `go mod verify` PASS, and final `gosec@v2.31.0 ./...` exit 0. No dependency changes were made.
- This remains a local synthetic implementation and test lab, not a production custody approval: MPC-04 proof-context binding, an external audit/rollback anchor, 2-of-2 availability, independent cryptographic review, HSM/СКЗИ integration, and Toxiproxy-based fault injection remain open gates.
 -count=1 -v -timeout=8m` из `research/eoa` | **PASS** | CMP и GG18; оба сценария проверили 11 локальных receipts, 10 подписей, replay rejection, SIGKILL/restart и отказ при tampered encrypted share |
| `make lab-check` | **PASS** | FROST Ed25519, Taurus CMP и BNB GG18; run ID: `20261228T145836Z-1762186660` |

Первый свежий запуск `make lab-check` выявил не принятие повреждённой доли, а устаревшую строку в assertion: startup recovery возвращает `committed DKG share authentication failed`, тогда как тест ожидал `share authentication rejected`. Проверка была приведена к фактическому пути отказа; условие отказа обоих процессов и отсутствие публичного результата не ослаблялись. Целевой durable E2E и повторный all-profile check после исправления прошли. Локальные JSONL-логи и `summary.json` остаются в игнорируемом `data/lab/` и не публикуются в Git.

Исторические race/fault/stress/Anvil результаты ниже сохранены с исходными датами и run IDs; они не выдаются за повторный запуск в этом snapshot.

## 1. Выбор и изоляция

| Backend | Кривая / подпись | Где работает | Gate |
| --- | --- | --- | --- |
| frost-ed25519 | Ed25519 / FROST | Два независимых mTLS процесса, `mpc serve` | Функциональный baseline |
| taurus-cmp | secp256k1 / threshold ECDSA | Два lab процесса, anonymous pipes, EIP-1559 | Research only |
| bnb-gg18 | secp256k1 / threshold ECDSA | Два lab процесса, anonymous pipes, EIP-1559 | Research only, приоритет review |

`pkg/mpcprofile` — явный registry, `cmd/mpc-lab` — селектор и runner. `make lab-check`, `make lab-race`, `make lab-bench`; можно выбрать отдельный backend или список. Неизвестный backend и попытка активировать ECDSA lab в FROST API отклоняются. Не переключать алгоритм для существующего ключа: новый профиль требует своего keygen и key identity. Общий тестовый runner — не общий production signing API.

## 2. FROST hardening

- DKG: собственный Round-1 нельзя подменить; оба участника сверяют упорядоченный transcript, включая session ID, по authenticated peer channel. Это application binding, не изменение DKG Fiat–Shamir proof.
- Хранение: POSIX lock data-dir на lifetime CLI процесса; атомарная exclusive публикация доли, проверка типа/permissions inode, fsync данных и каталога. Ошибка записи журнала приводит к fail-closed. Нет защиты от полного rollback каталога root/администратором.
- Синхронный audit JSONL с SHA-256 hash chain, sequence и previous hash. Проверка при startup обнаруживает повреждение, изменение/перестановку записи и неполную строку. Нет независимого внешнего anchor, WORM или доказательства отсутствия удаления корректного suffix.
- TLS identity loader открывает private-key inode один раз с `O_NOFOLLOW|O_NONBLOCK`, проверяет regular-file и permissions, ограничивает PEM 1 MiB и очищает временный PEM buffer. Обе стороны TLS требуют 1.3; server требует и проверяет client certificate.
- Independent approval: опциональный pinned public key на обоих участниках, signed intent связан с key ID, request digest и expiry (max 5 min); проверка prepare/complete. Demo сохраняет allowlist-only режим. Политика custody, authority service, dual control и external approval lifecycle ещё не реализованы.
- 16 активных signing sessions, concurrent unique operations/replay. Новый нагрузочный тест выявил реальную race в `bytemare/frost` (глобальный mutable SHA-512 hasher в `internal/hashing.go` закреплённого upstream). Наблюдался panic `d.nx != 0`. `internal/frostguard` сериализует Commit/Sign/VerifyAndAggregate, не удерживая lock во время сетевых запросов и дисковых операций. Это локальная mitigation, а не исправление upstream; нужен отдельный review/upstream fix.
- Реальные OS subprocess SIGKILL обоих участников после sign prepare, DKG reservation/restart, отказ повторного session и operation ID, повторная подпись прежним ключом после рестарта.
- Локальный TCP relay сохраняет TLS end-to-end: задержка установления соединения, разрыв после reservation, отсутствие подписи, explicit abort и восстановление. Это не WAN benchmark и не исчерпывающий fault injection.

## 3. EOA hardening

На закреплённых версиях (BNB `v4.0.0-20260923032227-f204718ae595`, Taurus `v0.7.0-alpha-2025-01-28`) сохраняются независимые DKG, стандартная ECDSA verification, recovered sender, low-s и отдельный local-EVM ключ. EVM chain 1337 проверяет receipt status, nonce и балансы. Sepolia chain ID 11155111 проверяется offline, broadcast не выполнялся.

В `research/eoa/malicious_test.go` добавлены пять synthetic malicious-peer сценариев, обязательных для runner:

| Backend | Проверка | Результат |
| --- | --- | --- |
| CMP | Подмена broadcast metadata | Отклонена принимающей стороной |
| GG18 | Подмена broadcast metadata | Отклонена |
| GG18 | Некорректный короткий Paillier modulus | Отклонён |
| GG18 | Повреждённый DLN proof, проходящий basic shape check | Отклонён |
| GG18 | Повреждённый range proof на signing round, проходящий basic shape check | Отклонён |

Проверяется фактическая инъекция, ожидаемый rejection принимающей стороны, exit codes обоих участников и отсутствие публичной подписи, а не произвольный crash/timeout. GG18 adapter валидирует фазу, тип и routing до передачи parsed message библиотеке. Обязательные upstream checks проверены на указанных сценариях; в pinned source `ecdsa/keygen/round_2.go` вызывает DLN proof verification, `round_3.go` проверяет modulus proof, signing rounds проверяют proof/session context. Не доказана полнота проверок, side-channel resistance или соответствие exact-commit независимому аудиту. CMP остаётся comparator; BNB — кандидат, не победитель по security.

## 4. Проверки и evidence

| Проверка | Результат |
| --- | --- |
| CMP + GG18 parallel check (protocol / policy / vet / modules) | PASS: `data/lab/20261227T221723Z-1202127186/summary.json` |
| CMP + GG18 protocol/policy race | PASS: `data/lab/20261227T222051Z-3783495057/summary.json`; FROST в этом старом прогоне предшествовал новым тестам |
| FROST check после mitigation | PASS: `data/lab/20261227T223108Z-1733440292/summary.json` |
| FROST race после mitigation | PASS: `data/lab/20261227T223114Z-3572181730/summary.json` |
| FROST concurrent regression `-race -count=5` | PASS, 5 × 12 unique signatures и concurrent duplicate operation test |
| BNB decoder native fuzz `-fuzztime=15s -parallel=2` | PASS, 89 099 executions |
| govulncheck v1.11.0 -test (root и EOA) | No vulnerabilities found; ограничено известной Go vuln DB |
| gosec v2.31.0 root (после TLS PEM loader hardening) | 0 unsuppressed issues, 9 обоснованных локальных nosec |
| Root final `make check`, build, module verification, process demo | PASS, включая повторный race после исправления |
| Root `make fuzz` после TLS hardening (4 targets) | PASS: 6 238 106 executions суммарно |
| Fresh root `go test ./... -count=1`, `go test -race ./... -count=1`, `go vet ./...` | PASS по всем пакетам 28.12.2026 |
| Fresh nested `research/eoa: go test ./... -count=1`, `go vet ./...`, `go mod verify` | PASS; полный test run 365.716 s; toolchain go1.26.12 |
| All-profile `lab-race` | PASS: `data/lab/20261228T001725Z-847596088/summary.json`; FROST, CMP, GG18 |
| All-profile `lab-fault-race` | PASS: `data/lab/20261227T234404Z-2158362251/summary.json`; frame crash and state conflict under race detector |
| Renewed all-profile `lab-check` (28.12.2026) | PASS: `data/lab/20261228T145836Z-1762186660/summary.json`; durable E2E, policy, protocol, adapter, vet and module checks for FROST/CMP/GG18 |
| Renewed all-profile `lab-race` (28.12.2026) | PASS: `data/lab/20261228T150155Z-3895004569/summary.json` and `data/lab/20261228T161017Z-1362811042/summary.json` |
| Renewed all-profile `lab-faults` (28.12.2026) | PASS: `data/lab/20261228T155532Z-2443785080/summary.json`; CMP/GG18 DKG crash checkpoints, signing-frame SIGKILL and state-conflict tests |
| Renewed all-profile `lab-fault-race` (28.12.2026) | PASS: `data/lab/20261228T160017Z-3707011777/summary.json`; signing-frame crash and state-conflict tests under race detector |
| Root `make check` and focused DKG crash recovery (28.12.2026) | PASS; root unit/race/vet/dependency/process checks and CMP/GG18 eight-checkpoint DKG recovery plus missing-peer-share abort. Details: `DURABLE_EOA_REPORT.md` |
| All-profile `lab-stress` | PASS: `data/lab/20261227T235014Z-502545125/summary.json`; 240 FROST signatures, 101 verified local EVM receipts per ECDSA profile |
| Independent Anvil local EVM | PASS: `data/lab/20261227T233907Z-4044595303/summary.json`; five transfers per ECDSA profile across worker-pair restarts |

Первый новый FROST race run **FAIL** до mitigation: `data/lab/20261227T222918Z-1723176066/summary.json`. Не удалён. Исторический EOA benchmark (до этой итерации, 3 DKG × 10 signatures, sequential): median signing CMP 1091 ms, BNB 420 ms; DKG CMP 1957 ms, BNB 13349 ms. Результаты параллельного race/check не считаются benchmark. FROST подписывает другой формат — не сравнивать напрямую.

### Матрица исходного задания MPC-01–MPC-08

| ID | Статус | Реализация и evidence | Что не доказывает / остаточная граница |
| --- | --- | --- | --- |
| MPC-01 — dealerless DKG без сборки полного ключа | PASS для лабораторного профиля | FROST: два реальных процесса, локальные `KeyShare`, общий public key; EOA: CMP/GG18 worker DKG. `make check`, `make lab-check`, durable E2E. | Независимая криптографическая экспертиза DKG и независимые administrative domains не подтверждены. |
| MPC-02 — обе стороны участвуют в подписи, обычный verifier принимает результат | PASS для лабораторных профилей | FROST shares агрегируются и проверяются `crypto/ed25519`; EOA EIP-1559 проверяется по ECDSA, low-s и recovered sender; локальные EVM receipts подтверждены. | FROST Ed25519 и EOA ECDSA имеют разные signing contracts; это не взаимозаменяемые backend для одного ключа. |
| MPC-03 — без одного участника подпись не выдаётся | PASS в проверенных сценариях | FROST `TestMissingParticipantProducesNoSignature`; EOA missing/crash/frame fault suites и отсутствие public result после SIGKILL. | 2-of-2 не обеспечивает availability; не доказаны WAN SLA и независимые хосты. |
| MPC-04 — session, roster, operation, replay и context binding | PARTIAL: application binding PASS | Signing canonical bytes содержат session/operation/purpose/context/message; durable journal блокирует повтор. DKG ordered Round-1 transcript связан с session ID и peer mTLS envelope; substitution/replay tests PASS. | DKG session ID не встроен в Fiat–Shamir proof context самой зависимости; application transcript binding не равен protocol-level DKG domain separation. |
| MPC-05 — журнал без секретов | PASS для локального audit contract | Metadata-only `audit.Event`, SHA-256 chain, sequence/previous hash, fsync/fail-closed и tamper tests. | Нет независимого checkpoint/WORM sink; владелец/root может удалить suffix или переписать весь локальный журнал и chain. |
| MPC-06 — два отдельных Go-процесса, coordinator без shares | PASS для demo/lab | `mpc demo` запускает два дочерних процесса; FROST Round-2 идёт peer-to-peer по mTLS; EOA использует два worker процесса и anonymous pipes для протокольного lab. | Процессы на одном host не являются физически или административно независимыми доменами. |
| MPC-07 — сравнить 2–3 протокола и ограничения | PASS для сравнительного задания | FROST, Taurus CMP и BNB GG18 описаны в `PROTOCOL_COMPARISON.md`; registry/runner выполняют общие check/race/fault/stress suites и local-EVM E2E для ECDSA. | Это не independent audit; GG20 как отдельная реализация не исследована; лабораторные метрики не являются production SLA. |
| MPC-08 — команды, код, тесты, README | PASS для стенда | `make run`, `make check`; EOA отдельно: `make lab-check`, `lab-race`, `lab-faults`, `lab-fault-race`, `lab-stress`, `lab-anvil`; документация и evidence сохранены. | Корневой `go test ./...` не включает nested `research/eoa`; команды lab запускаются отдельно. |

### Внешний аудит и provenance криптографических библиотек

Эта проверка отделяет наличие публичного аудита от фактического соответствия
аудированной версии. Ни один из двух EOA-кандидатов пока нельзя считать
production-approved.

**Taurus CMP** (`github.com/taurusgroup/multi-party-sig`
`v0.7.0-alpha-2025-01-28`):

- Публичный отчёт Kudelski от 31.10.2022 действительно относится к CGGMP/CMP,
  но его scope — fork `multisig-labs`, commit
  `1c20cbbca313a5bbbdbeae497144294658257100`, а не закреплённый здесь upstream
  release. Из scope исключены реализации криптопримитивов, identifiable-abort
  протоколы и DoS. В отчёте: 1 High, 4 Medium, 2 Low и 7 Informational findings.
- В отчёте High finding о допустимой нулевой ECDSA-подписи и Medium finding о
  недостающем `fac` proof помечены как исправленные. В закреплённом upstream
  исходнике проверено: `pkg/ecdsa/signature.go` отклоняет нулевые `r` и `s`;
  `protocols/cmp/keygen/round3.go` отправляет `message4{Share, Fac}`, а
  `round4.go` проверяет `body.Fac` через `zkfac`. Проверки replayable ZK proofs и
  постоянного SID в отчёте оставлены на стороне приложения: наш адаптер передаёт
  уникальный session ID в `protocol.NewMultiHandler` для каждого DKG/sign run.
- GHSA-7f6p-phw2-8253 затрагивает старые версии `<= v0.6.0-alpha-2021-09-21`;
  pinned `v0.7.0-alpha-2025-01-28` указан как patched. Advisory описывает DKLS
  OT path; наш выбранный CMP path не импортирует `internal/ot`. Это не отменяет
  необходимость отслеживать advisory при возможном переходе на DKLS.
- Upstream README сам предупреждает, что проект требует дальнейшего тестирования
  и аудита перед production. Поэтому отчёт 2022 года — полезное evidence по
  конкретным findings, но не сертификат текущего pinned release.

Источники: [Kudelski audit 2022](https://uploads-ssl.webflow.com/62f90a8443126c2ee50f4c4e/643ee88bf91b375b39ba2613_Kudelski_multisig_labs_report_1.1.pdf),
[upstream audit issue #103](https://github.com/taurushq-io/multi-party-sig/issues/103),
[GHSA-7f6p-phw2-8253](https://github.com/taurushq-io/multi-party-sig/security/advisories/GHSA-7f6p-phw2-8253),
[Taurus repository and disclaimer](https://github.com/taurushq-io/multi-party-sig).

**BNB GG18** (`github.com/bnb-chain/tss-lib/v4`
`v4.0.0-20260923032227-f204718ae595`):

- Это Go pseudo-version на commit `f204718ae595`, а не tagged v4 release;
  GitHub Releases на дату проверки показывают `v3.0.0` как последний tagged
  release. Нельзя переносить аудит 2019 года на этот commit.
- В release notes `v2.0.0` заявлены исправления TSSHOCK и GHSA-5cjx-95fx-68q9,
  session binding для подпротоколов и дополнительные проверки; `v3.0.0` добавил
  дополнительные проверки modproof/VSS и constant-time операции. В закреплённом
  v4 исходнике отдельно проверено, что `NoProofMod`/`NoProofFac` bypass удалён,
  ModProof и FacProof генерируются и проверяются без compatibility fallback,
  а signing round требует `SetSessionNonce`.
- Публичный Kudelski audit BNB относится к старому коду 2019 года, а не к v4
  pseudo-version. Независимый аудит точного commit `f204718ae595` не подтверждён.

Источники: [BNB tss-lib releases](https://github.com/bnb-chain/tss-lib/releases),
[BNB repository/security policy](https://github.com/bnb-chain/tss-lib),
[BNB security page](https://github.com/bnb-chain/tss-lib/security).

Локальные `govulncheck` и `gosec` не заменяют криптографический аудит: отсутствие
известных Go advisories не доказывает корректность протокола, доказательств,
side-channel устойчивость или безопасность конкретной сборки.

## 5. Остаточные gates

- **C3 BLOCKED**: EOA adapters по-прежнему тестовые, не custody services. Следующая итерация реализовала versioned encrypted shares, operation reservation, signed authorization, mTLS, durable replay/abort/audit и локальный Anvil в интеграционном стенде; см. [DURABLE_EOA_REPORT.md](DURABLE_EOA_REPORT.md). Независимые production key epochs/rotation, anchor для rollback, проверка библиотек и API integration остаются открыты. Не активировать EOA в сервисе до выполнения gate.
- Exact-commit independent audit обеих ECDSA и FROST/DKG dependencies, расширенная adversarial matrix (каждый раунд, malformed points, proof/replay/broadcast, abort after output), side-channel review и provenance. Fuzz, race, gosec и SCA не заменяют эти проверки.
- Реальные независимые хосты, network chaos, нагрузочные тесты и latency/throughput/SLA, backup/rollback detection, resharing/rotation, внешний audit sink/checkpoint, отказоустойчивость, управление секретами.
- HSM/СКЗИ: сначала подтвердить поддержку конкретных MPC primitive operations, режимов хранения и threat model у производителя; обычный PKCS#11 Sign не означает поддержку DKG/FROST/threshold ECDSA. ФСБ/ФСТЭК/Банк России: отдельная оценка применимости НПА, реальные устройства и документы. Сертификация не подтверждена.
- Sepolia testnet transfer — только отдельный согласованный синтетический сценарий с тестовым ETH и test endpoint; текущий lab хранит только синтетические зашифрованные доли во временных локальных директориях и отправляет транзакции только в приватные тестовые EVM. Для исходного тестового задания достаточно локального стенда.

В репозиторий включены исходники и выборочные отчёты. Полные локальные прогоны в `data/lab/` исключены из Git.

Три профиля можно независимо выбирать и сравнивать уже сейчас. Production-ready статус ни одному не присвоен.

## Follow-up hardening — 2026-12-28

- Tightened private-file permission validation across TLS, durable storage, audit, and participant locking; `0700` private files and special mode bits are now rejected, with regression coverage.
- Hardened FROST DKG Round-2 secret transport without changing its JSON/base64 wire contract: manual wipeable serialization, byte-slice decoding, strict field validation, and cleanup of accessible buffers.
- Post-change checks: `make check` PASS (unit/integration, race, vet, demo), `go build ./...` PASS, `go mod verify` PASS, and final `gosec@v2.31.0 ./...` exit 0. No dependency changes were made.
- This remains a local synthetic implementation and test lab, not a production custody approval: MPC-04 proof-context binding, an external audit/rollback anchor, 2-of-2 availability, independent cryptographic review, HSM/СКЗИ integration, and Toxiproxy-based fault injection remain open gates.
