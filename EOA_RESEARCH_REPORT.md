# Ethereum EOA — сравнительная проверка кандидатов (C3 selection)

Дата: 2026-12-26. Область: только `task-2-mpc`. Статус: **research lab работает; интеграционный security gate не пройден**. Не использовать реальные средства. FROST остаётся отдельным рабочим baseline; никакая сертификация не заявляется.

> Дополнение от 28.12.2026: актуальные malicious-peer проверки, race и независимый runner описаны в [MULTI_BACKEND_REPORT.md](MULTI_BACKEND_REPORT.md). Интеграционный gate C3 остаётся BLOCKED. Исторические результаты ниже сохранены с их датой.

## Версии и происхождение

| Компонент | Закреплённая версия | Лицензия и scope |
| --- | --- | --- |
| BNB GG18 | `github.com/bnb-chain/tss-lib/v4@v4.0.0-20260923032227-f204718ae595` | MIT. Исторический аудит Kudelski 2019 относится к v1.0.0; не подтверждает commit 2026. |
| Taurus CMP | `github.com/taurusgroup/multi-party-sig@v0.7.0-alpha-2025-01-28` | Apache-2.0. Upstream прямо предупреждает о необходимости дополнительного тестирования и аудита. |
| Ethereum verifier/local EVM | `github.com/ethereum/go-ethereum@v1.17.12` | Используется только в отдельном исследовательском модуле, не в FROST; перед поставкой потребуется отдельная license/dependency review. |

`research/eoa/go.sum` хранит точные module/modfile checksums, `go mod verify` проверил локальный cache. Не равнозначно проверке подписи релиза или SLSA provenance. `go list -m -json github.com/bnb-chain/tss-lib/v4@latest` 26.12.2026 вернул тот же pseudo-version от 23.09.2026; `go list -m -versions` не показал tagged v4 releases. У Taurus последний перечисленный tag — alpha 28.01.2025. В отдельном модуле сохранён требуемый upstream `replace github.com/agl/ed25519 => github.com/binance-chain/edwards25519` с pinned pseudo-version. SHA256 исходников/артефактов сборки и подписи релизов — отдельный release gate.

Источники: [BNB README](https://github.com/bnb-chain/tss-lib), [BNB releases](https://github.com/bnb-chain/tss-lib/releases), [точная версия Taurus](https://pkg.go.dev/github.com/taurusgroup/multi-party-sig@v0.7.0-alpha-2025-01-28), [CGGMP](https://eprint.iacr.org/2021/060), [EIP-1559](https://eips.ethereum.org/EIPS/eip-1559), [EIP-2](https://eips.ethereum.org/EIPS/eip-2). История BNB advisories и узкая область отдельного remediation review изложены в [PROTOCOL_COMPARISON.md](PROTOCOL_COMPARISON.md), раздел 7. Ни один найденный публичный audit не подтверждает именно весь проверенный современный commit и наш adapter.

## Что реально реализовано

`research/eoa` — отдельный тестовый Go module. Два процесса выполняют dealerless 2-of-2 DKG (`threshold=1` в обеих библиотеках) и online-signing без pre-sign inventory. Координатор теста не получает приватные доли и не держит peer pipe endpoints после запуска. Для EIP-1559 обе стороны независимо строят один и тот же canonical unsigned payload, проверяют local fixture/approval и подписывают точный chain hash. Публичные r/s проходят ECDSA verification, EIP-2 low-s, восстановление expected public key/EOA, проверку chain, exact fields, canonical signed bytes и стандартный `types.Sender`. Никакого дополнительного hashing session ID в Ethereum digest. Для локальной EVM отдельный ключ и chain ID 1337; для Sepolia 11155111 — offline подпись, не broadcast. В локальном EVM-тесте verified receipt status=1, nonce=1, exact sender/receiver balances с комиссией. Anvil на хосте отсутствует; используется встроенный go-ethereum simulated backend, а не утверждение, что тестировали Anvil/Sepolia.

### Security observations

- BNB v4: pinned source `tss/params.go`, `ecdsa/keygen/round_1.go` и `ecdsa/signing/round_1.go` требуют свежую session nonce. Каждый участник lab вносит 32 случайных bytes по прямому приватному каналу, derived nonce привязана к phase/digest; создаётся новый Parameters на запуск. `TestBNBNonceMismatch/dkg` и `/sign` изменяют nonce одного участника и подтверждают отказ библиотеки в обоих протоколах без публичного результата. Это не тест malicious entropy contribution, durable nonce registry или production mTLS.
- В pinned BNB `ecdsa/keygen/round_2.go`, `round_3.go`, `messages.go` удалены совместимые bypass-флаги NoProofMod/NoProofFac, генерация/проверка ModProof и FacProof обязательна; DLN verification присутствует. Это source inspection, не доказательство soundness или исчерпывающий тест proof substitution. В lab не отключаются ZK proofs. В `common/constant_time.go` constant-time ops включены по умолчанию (`constantTimeEnabled = 1`); `DisableConstantTimeOps` существует, не вызывается adapter. Это не доказательство отсутствия timing side channels во всей реализации.
- Taurus: `protocol.NewMultiHandler(start, []byte(phase))` передаёт session ID в `round.NewSession`; SSID/hash state включает session ID, protocol ID, group, sorted party roster и threshold и используется proof checks. `TestCMPDecoderAndSession` отклоняет cross-session first-round frame. В pinned `pkg/protocol/message.go` обнаружен дефект `UnmarshalBinary`: при CBOR decode error возвращается nil. Lab wrapper `decodeCMP` требует size limit, непустые обязательные поля, точный canonical re-encoding, peer identity/routing и `CanAccept`. Wrapper не чинит upstream и не гарантирует safety вложенных round payloads.
- Передаваемые frames ограничены 1 MiB, canonical JSON, проверяются phase, seq, kind и payload shape; replay и cross-session frame отклоняются. Anonymous pipe является локальным стендом, а не реализацией production authenticated envelope или reliable broadcast.
- `TestCandidateFaults` — 12 комбинаций: каждый из двух участников отсутствует, аварийно завершает процесс при первой DKG protocol message или первой signing protocol message, для обоих кандидатов. Проверяются точные exit codes и отсутствие публичной подписи в результате. Это не crash в каждом раунде, durable restart, atomic commit или доказательство невозможности сохранения уже полученной подписи злонамеренным участником.
- `govulncheck -test`: 0 найденных известных vulnerabilities при первичном запуске, CycloneDX 1.6 SBOM 119 компонентов (см. evidence). SCA не исключает криптографические, неизвестные или неиндексируемые advisories. Независимый audit, malicious proof testing и side-channel analysis всё ещё нужны.

## Benchmark (первый прогон до отделения ключей профилей)

Apple M4 Pro, Darwin arm64, 14 logical CPUs, 24 GiB RAM, Go 1.26.12; GOMAXPROCS=2 на участника. 3 свежих DKG и 30 подписей на кандидата, последовательные пары, локальный pipe. Считается max времени двух участников, nearest-rank percentiles; wire bytes — сумма обеих сторон с frame overhead. CPU time — сумма обоих процессов за все три runs (включает также первоначальную дополнительную local-sign operation); RSS — max одного процесса, не сумма. Время DKG включает генерацию Paillier parameters, signing без presign. Незначительная параллельная быстрая компиляция в конце прогона не исключена. Это предварительное сравнение, p95/p99 при n=3/30 не статистически устойчивы. Первичный полный output — `research/eoa/evidence/benchmark-before-profile-separation.txt`.

| Метрика | CMP | BNB v4 GG18 |
| --- | ---: | ---: |
| DKG p50 / p95 / p99, ms | 3408 / 3791 / 3791 | 19842 / 21294 / 21294 |
| Signing p50 / p95 / p99, ms | 1135 / 1573 / 1575 | 594 / 672 / 681 |
| DKG mean wire bytes pair | 244157 | 600701 |
| Signing mean wire bytes pair | 50115 | 33702 |
| Total CPU ms (3 pairs) | 71281 | 174824 |
| Peak worker RSS bytes | 41746432 | 58802176 |

Стенд после первого benchmark исправлен: локальный и Sepolia profile теперь имеют отдельные DKG-ключи; benchmark больше не включает local-chain операцию. Актуальный повторный benchmark приведён ниже. BNB v4 — приоритет дальнейшей инженерной оценки: заметно ниже signing latency и wire bytes, более свежие обязательные session nonce и proofs; CMP быстрее DKG, но alpha и обнаруженный parser defect. Ни один пока не утверждён в рабочий signing service. Не выбирать протокол только по throughput.

## Актуальный benchmark после key isolation (основной)

Тот же hardware и методика: 3 свежих DKG + 30 независимо проверенных Sepolia-profile signatures на кандидата, без дополнительной local-EVM работы в worker. Прогон выполнен последовательно после окончания race/fuzz и без других запущенных нами тяжёлых jobs. Raw evidence: `research/eoa/evidence/benchmark.txt`; PASS 104.745 s.

| Метрика | CMP | BNB v4 GG18 |
| --- | ---: | ---: |
| DKG p50 / p95 / p99, ms | 1957 / 3798 / 3798 | 13349 / 22464 / 22464 |
| Signing p50 / p95 / p99, ms | 1091 / 1552 / 1565 | 420 / 672 / 680 |
| DKG mean wire bytes pair | 244153 | 600702 |
| Signing mean wire bytes pair | 50115 | 33702 |
| Total CPU ms (3 pairs) | 64365 | 135745 |
| Peak worker RSS bytes | 42303488 | 46907392 |

В этом прогоне BNB signing median latency в 2.60 раза ниже, DKG median в 6.82 раза выше, signing wire traffic на ~32.8% меньше. Не WAN latency/SLA и не доказательство криптографической безопасности: небольшая выборка и разные случайные длительности генерации safe primes. Первичный benchmark сохранён отдельно как исторический контроль.

## Повторная проверка после исправления key isolation

- `go test -v -count=1 -timeout=25m ./...`: PASS, 148.585 s, включая отдельный DKG local profile для обоих кандидатов, все 12 process fault scenarios, nonce mismatch и политику транзакций. См. `research/eoa/evidence/test.txt`.
- `go test -race -v -count=1 -timeout=30m ./...`: PASS, 494.363 s, оба DKG/sign paths, 12 process faults, nonce mismatch и decoder/policy tests; `race.txt`. Без обнаруженных data races в пройденных сценариях.
- Native Go fuzzing, 10 s × 3 targets, 2 workers: `FuzzFrameDecode` 121203, `FuzzCMPDecode` 104317, `FuzzUnsignedTx` 50517 executions; все PASS, суммарно 276037. Evidence: файлы с именами targets. Это ограниченный parser fuzz, не cryptographic verification.
- `go vet ./...`, `go mod verify`, повторный `govulncheck -test`: PASS, известных vulnerabilities не найдено (`security-recheck.txt`).
- Root FROST `make check`: PASS (format, unit/integration, race, vet, demo), отдельный evidence `frost-baseline-check.txt`. Это свежий regression check, не закрытие ранее описанных FROST P0 gaps.

> Следующая итерация durable lab: [DURABLE_EOA_REPORT.md](DURABLE_EOA_REPORT.md). Матрица и benchmark ниже — исторический snapshot до durable-проверок и CMP pool mitigation.

## Acceptance matrix по EOA_SPEC

| ID | Статус | Доказательство и недостающая часть |
| --- | --- | --- |
| EOA-01 | LAB PASS | `TestCandidates`: два отдельных процесса, согласованный public key, no share export. Persistent key profile/activation ещё нет. |
| EOA-02 | LAB PASS | `TestCandidates`, `signedTx`, `verifySigned`: EIP-1559, recovered address, low-s, altered transaction/signature reject. |
| EOA-03 | PARTIAL | `TestUnsignedPolicy` и `TestProfileIsolation`: chain/recipient/value/fee/gas/tip/nonce/data/access list, exact approval substitution. Нет signed authorization/tenant/key epoch/expiry/nonce reservation policy. |
| EOA-04 | PARTIAL | `TestCandidateFaults`: first DKG/sign message, каждый процесс отдельно. Не каждый round, production timeouts отсутствуют. |
| EOA-05 | PARTIAL | `TestFrameReplay`, `TestCMPDecoderAndSession`, `TestBNBNonceMismatch`, parser fuzz. Не полная malicious peer/proof/broadcast matrix, нет durable concurrency/replay state. |
| EOA-06 | OPEN | Ephemeral in-memory keys and state; нет durable reservation, restart/backup/rollback. |
| EOA-07 | OPEN | Lab выводит только public result/metrics; нет production audit store/fail-closed event contract. |
| EOA-08 | PARTIAL | Local simulated EVM, chain 1337, actual local receipt and balance; Anvil отсутствует; Sepolia broadcast намеренно не выполнялся. |
| EOA-09 | PARTIAL | Pinned modules, full lab unit/integration/race/vet, parser fuzz, performance, SCA/SBOM; точный independent audit и полная negative matrix отсутствуют. |

## Решение и следующий security gate

**BLOCKED для интеграции с custody signing API**, не для лабораторного исследования. Нет достаточного подтверждения audited release/commit для обоих кандидатов; production state, authorization and transport gates ещё не реализованы. Сохранить FROST как отдельный baseline; его последующее hardening описано в актуальном отчёте. BNB v4 — lead для следующего review; CMP — comparator, не approved backend. Для снятия blocker нужны (следующий этап — review BNB v4, альтернативы при отрицательном результате): exact-commit audit/maintenance review, полноценные malicious-peer tests с невалидными points/proofs и broadcast, immutable key profile и per-party независимая проверка подписанного authorization intent, прямой mTLS и transcript binding, durable operation reservation/crash/restart/backup rollback, append-only audit, проверка изоляции и обновления key epoch; затем C3 acceptance целиком. Если ни один кандидат не удовлетворяет gate, рассмотреть альтернативы без ослабления требований. Не добавлять presign и не делать реальный transfer до этих шагов.
