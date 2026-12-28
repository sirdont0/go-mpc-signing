# Отчёт о реализации Project 2 — MPC signatures

Дата исходной проверки: 2026-12-25

Область: только `task-2-mpc/`

Статус: функциональный учебный прототип; не production-ready и не сертифицирован.

> Отчёт начат 25 декабря и обновлён по состоянию на 28 декабря. Актуальные результаты трёх профилей и остаточные security gates: [MULTI_BACKEND_REPORT.md](MULTI_BACKEND_REPORT.md). EOA-specific evidence: [DURABLE_EOA_REPORT.md](DURABLE_EOA_REPORT.md).

## Краткий итог

Реализован стенд 2-of-2 threshold Ed25519: два независимых процесса выполняют dealerless DKG, обмениваются секретными DKG Round-2 пакетами напрямую по mTLS, а затем создают FROST signature shares. Координатор агрегирует shares и проверяет результат через стандартный `crypto/ed25519`. Приватные доли остаются в процессах участников.

В рамках этой итерации добавлены durable reservation DKG session IDs, ограничение одной активной DKG-сессии с двухминутным timeout, более строгие permissions для data directory и TLS private keys, запрет HTTP redirects для mTLS клиентов, а также тест реальной остановки второго participant service.

## Матрица MPC-01 — MPC-08

| Критерий | Статус | Реализация и доказательства | Остаточные ограничения |
| --- | --- | --- | --- |
| MPC-01 — DKG без сборки полного ключа | PASS для demo | Два participant процесса выполняют dealerless DKG; каждая сторона сохраняет только локальный `KeyShare`; coordinator получает public key/public shares, но не secret Round-2 packages или полный private key. Проверка: `make check`, `TestProcessStress`, `TestDurableEOAPipeline`. | Независимая криптографическая экспертиза DKG и независимые административные домены не подтверждены. |
| MPC-02 — подпись обоими участниками | PASS для demo | FROST coordinator требует обе signature shares, проверяет их, агрегирует и независимо вызывает `ed25519.Verify`; EOA lab независимо проверяет EIP-1559 ECDSA и recovered sender. | FROST и EOA — разные алгоритмы и форматы; ни один не объявлен production-approved. |
| MPC-03 — без одного участника подписи нет | PASS в проверенных сценариях | `TestMissingParticipantProducesNoSignature`, EOA missing/crash faults и frame-crash suites проверяют отсутствие публичного результата при недоступности/остановке участника. | Не доказывает availability/SLA; 2-of-2 намеренно не переживает потерю участника. |
| MPC-04 — session/context/replay binding | PASS для проверенного FROST lab profile | Canonical signing bytes включают session ID, operation ID, purpose, context и message; durable journal запрещает повтор session/operation IDs. Локальный `bytemare/dkg` fork связывает Round-1 Schnorr proof с versioned context (ciphersuite, threshold, max signers, roster `1,2`, session ID) непосредственно в Fiat–Shamir challenge; application transcript дополнительно проверяется по mTLS. Unit и integration substitution tests PASS. | Context-aware API — локальный fork, не upstream guarantee; необходим независимый криптографический review патча, malicious coordinator/participant threat model и защита session uniqueness от rollback. |
| MPC-05 — безопасный аудит | PASS для локального контракта | `internal/audit/audit.go`: allowlist metadata-only Event, SHA-256 hash chain, sequence/previous hash, fsync и fail-closed; tamper/corruption tests PASS. | Нет независимого checkpoint, WORM/remote append-only sink или защиты от полной перезаписи/rollback владельцем файловой системы. |
| MPC-06 — два локальных процесса | PASS для demo/lab | `cmd/mpc demo` запускает два отдельных дочерних процесса; секретные DKG Round-2 пакеты идут peer-to-peer по mTLS. EOA lab также запускает два отдельных worker процесса. | Два процесса на одном хосте не являются независимыми аппаратными или административными доменами. |
| MPC-07 — сравнение протоколов | PASS для сравнительного задания | `PROTOCOL_COMPARISON.md`, `EOA_RESEARCH_REPORT.md` и `MULTI_BACKEND_REPORT.md` сравнивают FROST Ed25519, Taurus CMP и BNB GG18; все три профиля выбираются через registry и общий runner, проходят check/race/fault/stress suites. | Это сравнительная лаборатория, не независимый аудит; GG20 как отдельная реализация не исследован; benchmark не делает разные signature profiles взаимозаменяемыми. |
| MPC-08 — запуск, проверки, код и README | PASS для стенда | `make run`/`make check` для FROST; `make lab-check`, `lab-race`, `lab-faults`, `lab-fault-race`, `lab-stress`, `lab-anvil` для research profiles. README и отдельные отчёты документируют команды и границы. | EOA — nested module и намеренно не входит в корневой `go test ./...`/`make check`; его нужно проверять lab-командами отдельно. |

## Проверенная реализация

- **FROST:** `github.com/bytemare/frost`, pinned pseudo-version `v0.0.0-20260616005703-316cadd937fd`; ciphersuite `frost.Ed25519`, threshold=2, maxSigners=2.
- **DKG:** `github.com/bytemare/dkg`, pinned pseudo-version `v0.0.0-20260615011009-183ce3f7e6d0`; документация конкретной версии описывает 2-round Pedersen DKG с ZK proofs для защиты от rogue-key attacks. Не следует обобщать эту характеристику на другие DKG библиотеки или версии.
- **ECC:** `github.com/bytemare/ecc v0.10.0`.
- **Secret sharing:** `github.com/bytemare/secret-sharing v0.8.1-0.20260608010144-f8126702fd4d`.
- **KDF:** `golang.org/x/crypto v0.62.0`, Argon2id; upgraded from `v0.53.0` after module-level advisories were reported for unused SSH/OpenPGP packages.
- `go mod verify` подтвердил целостность загруженных module checksums.

## Изменения этой итерации

- `internal/store/journal.go` — terminal status `completed` для DKG session records.
- `internal/node/dkg.go` — durable reservation и terminal status DKG-сессий; DKG audit start/abort/complete; максимум одна активная сессия; timeout 2 минуты; устранён доступ к Round-2 secret share без lock при конкурентном abort.
- `internal/node/server.go` — запрет небезопасного data-dir (symlink/non-directory/perms шире 0700), восстановление DKG-сессий в `aborted`, запрет redirects на peer mTLS client.
- `internal/coordinator/client.go` — запрет HTTP redirects на coordinator mTLS client.
- `internal/transport/tls.go` — все PEM файлы ограничены 1 MiB и читаются как regular files; private key открывается по одному inode с `O_NOFOLLOW|O_NONBLOCK`, проверяются permissions, временный private-key PEM buffer очищается после парсинга. Public cert/CA могут использовать symlink.
- `internal/node/integration_test.go` — отдельное управление lifecycle двух participant services; реальная остановка второго узла в тесте; DKG replay/concurrency и data-dir permission tests.
- `cmd/mpc/main.go`, `cmd/mpc/main_test.go` — ID парсятся с 16-битным ограничением до преобразования, исключая integer wrap (`65537` → `1`).
- `internal/store/store_test.go`, `internal/transport/tls_test.go` — regression tests для DKG journal, TLS private-key permissions, symlink rejection, TLS 1.3 и размера ключевого файла.
- `README.md`, `Makefile`, `SECURITY_TESTING.md` — запуск, API, security boundaries, открытые инструменты тестирования и воспроизводимые проверки.
- `PROTOCOL_COMPARISON.md` — исследовательское сравнение FROST, GG18 и CGGMP/CMP; отдельно зафиксировано, что secp256k1 FROST — Schnorr, не Ethereum ECDSA.

## Фактические проверки

- `make check` — PASS: formatting check, полный `go test`, полный `go test -race`, `go vet` и process-level demo.
- `go run ./cmd/mpc demo` — PASS: запущены два отдельных процесса участников; итоговая подпись принята стандартным `crypto/ed25519`; coordinator API не вернул secret shares или DKG Round-2 packages.
- `make fuzz` — PASS для всех четырёх targets: SigningRequest (~2.8 млн исполнений), DKG Round1 (~1.9 млн), DKG Round2 (~104 тыс.), FROST commitment list (~1.28 млн). Это короткие smoke campaigns, не доказательство отсутствия parser/protocol bugs.
- `go build ./...` — PASS.
- `go mod verify` — `all modules verified`.
- `govulncheck@latest ./...` — `No vulnerabilities found` после обновления `golang.org/x/crypto` до `v0.62.0`.
- `gosec` v2.31.0 — `Issues: 0`; девять точечных `#nosec` комментариев объясняют безопасные случаи: bounded length cast, локальные конфигурационные file paths, запуск собственного executable без shell и mode `0700` для временного каталога.

Для `govulncheck` и `gosec` `go run @latest` автоматически использовал Go 1.26.12, поскольку сами сканеры требуют более новый toolchain. Проектный `go.mod` остаётся на `go 1.26.3`.

## Нерешённые security items

1. Независимый аудит FROST/DKG implementation и pinned dependency commits; проверка release provenance/SLSA и vulnerability database.
2. Полная threat model для malicious coordinator/participant и независимый криптографический review локального `bytemare/dkg` proof-context patch и pinned dependency. Session ID теперь входит в Fiat–Shamir challenge через `NewParticipantWithContext`; лабораторные тесты подтверждают cross-session rejection, но не заменяют независимую проверку доказательства, identity/deployment binding и rollback resistance.
3. Внешний trust anchor для локальной hash chain: подписи/checkpoints, remote append-only/WORM sink, retention и access controls. Локальная цепочка обнаруживает повреждения, но не полный rollback/перезапись владельцем файловой системы.
4. Безопасное хранение passphrase и TLS private keys через OS secret manager/HSM; проверка конкретной MPC/HSM интеграции, а не только PKCS#11 Sign.
5. Side-channel/constant-time review, memory lifecycle/zeroization, crash consistency, backup/restore и multi-host deployment.
6. Отдельно проверить GG20 как самостоятельную реализацию, провести одинаковый 2-of-2 benchmark/negative-test suite для GG18 и CGGMP, если потребителю понадобится secp256k1 ECDSA.
7. Отдельная юридическая и техническая оценка требований ФСБ, ФСТЭК, Банка России и применимых НПА. Текущие тесты не подтверждают регуляторное соответствие или сертификацию.

## Использование ИИ и контроль результата

ИИ использовался как инженерный помощник для исследования протоколов и библиотек, навигации по исходникам, подготовки отдельных изменений и тестов, разбора диагностик и оформления документации. ИИ не принимал окончательные архитектурные решения и не заменял проверку исходников и запуск тестов.

- **Что делал ИИ:** предлагал варианты архитектуры и негативных сценариев, помогал разбирать API библиотек, готовить патчи и тестовые проверки, сводить результаты в матрицы.
- **Что контролировал автор:** формулировал требования и границы стенда, выбирал профиль сдачи, проверял изменения по исходному коду и diff, запускал команды, анализировал ошибки и принимал решения по исправлениям. Реальные ключи, средства и публичные транзакции не использовались.
- **Агенты:** в документируемом процессе отдельные автономные агенты не создавались; работа велась с одним основным AI coding assistant.
- **Конкретный пример проверки результата ИИ:** свежий `make lab-check` сначала завершился FAIL на проверке повреждённой encrypted share. Первичная гипотеза о функциональной регрессии не подтвердилась при чтении startup recovery: код корректно отклонял share сообщением `committed DKG share authentication failed`, а тест ожидал старую строку `share authentication rejected`. Исправлена именно проверка ожидаемого сообщения, а не ослаблена проверка отказа. После этого отдельный `TestDurableEOAPipeline` прошёл для CMP и GG18, а повторный `make lab-check` завершился PASS для FROST, Taurus CMP и BNB GG18.

Тексты чатов и промптов не включены: исходное задание прямо говорит, что сдавать их не требуется. Код, криптографические допущения и результаты тестов всё равно требуют самостоятельного инженерного и независимого криптографического review; участие ИИ не является аудитом, сертификацией или гарантией безопасности.

## Follow-up hardening — 2026-12-28

- Private-file checks for TLS private keys, encrypted keystore/journal files, audit logs, and the participant lock now reject every permission bit outside `0600` as well as setuid/setgid/sticky mode bits. Regression tests cover owner-executable `0700` files.
- DKG Round-2 secret transport keeps the existing JSON/base64 wire format but no longer materializes the payload as an immutable Go string or passes it through `json.Marshal`'s pooled encoder buffer. The sender builds a wipeable byte buffer; the receiver uses a bounded raw-body path and a strict byte-slice decoder, then wipes accessible raw/base64/decoded buffers. This is best-effort application-buffer cleanup, not a claim of guaranteed Go-runtime or network-buffer zeroization.
- Verification after the follow-up changes: `make check`, `go build ./...`, and `go mod verify` passed; `gosec@v2.31.0 ./...` exited successfully. No dependencies were added or changed.
