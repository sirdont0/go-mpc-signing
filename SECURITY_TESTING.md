# Security Testing Plan

Этот документ разделяет уже выполненные проверки и инструменты, которые следует подключить до расширения прототипа. Ни один отдельный scanner или fuzz campaign не доказывает безопасность криптографического протокола. Текущая сводка и canonical evidence: [MULTI_BACKEND_REPORT.md](MULTI_BACKEND_REPORT.md) и [DURABLE_EOA_REPORT.md](DURABLE_EOA_REPORT.md).

> Последняя матрица от 28.12.2026: [MULTI_BACKEND_REPORT.md](MULTI_BACKEND_REPORT.md). В таблице ниже — исторические baseline-проверки; результаты нового runner учитываются отдельно.

## Уже подключено и запускалось

| Инструмент | Что проверяет | Результат этой итерации |
| --- | --- | --- |
| Root Go `testing` | FROST unit/integration/process tests | PASS: свежий `go test ./... -count=1`; `make check` ранее PASS |
| Root Go race detector | Data races в участниках, coordinator, journal и tests | PASS: свежий `go test -race ./... -count=1`; отдельный 12-way signing/replay regression `-count=5` PASS |
| Nested EOA `testing` | CMP/GG18 durable E2E, policy, crash/replay, local EVM | PASS: свежий `research/eoa: go test ./... -count=1` (365.7 s) |
| Go race detector / mpc-lab | Все три профиля, protocol/policy/durable suites | PASS: `data/lab/20261228T001725Z-847596088/summary.json`; дополнительно `fault-race` PASS: `data/lab/20261227T234404Z-2158362251/summary.json` |
| Go native fuzzing | DKG/FROST/signing parsers и BNB decoder | PASS: свежий root run — 6,238,106 executions на 4 targets; отдельный BNB decoder run — 89,099 executions. Это ограниченные кампании |
| `gosec` v2.31.0 | Статические Go security checks | 0 unsuppressed findings; 9 локальных `#nosec` обоснованы рядом с кодом |
| `govulncheck` v1.11.0 | Go vulnerability database + reachable call graph | `No vulnerabilities found` для root и `research/eoa` на проверенных dependency graphs |
| `go mod verify` | Проверка module checksums | `all modules verified` для root и nested EOA modules |
| CycloneDX SBOM | Компоненты и dependency provenance | 127 components; SBOM сохранён в `research/eoa/evidence/sbom.cdx.json` |

Запуск:

```bash
make check
make fuzz
make gosec
make vuln
go mod verify
cd research/eoa && go test ./... -count=1 && go vet ./... && go mod verify
```

`make gosec` и `make vuln` требуют установленных бинарников. Инструкции установки находятся в `README.md`.

## Open-source инструменты для следующих этапов

| Инструмент | Для чего использовать | Как применить к этому проекту | Статус |
| --- | --- | --- | --- |
| [Toxiproxy](https://github.com/Shopify/toxiproxy) | Инъекция сетевых сбоев | Разрывы peer mTLS во время DKG Round-2 и FROST; latency, timeout, half-open connection, reset после отправки пакета; проверка abort и запрета повторного использования session ID | Не подключён; есть локальный TCP relay delay/reset для FROST, а EOA использует frame-level fault injection и SIGKILL workers. |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | Поиск секретов в репозитории | Поиск случайно добавленных PEM private keys, passphrases, tokens и дампов. Demo passphrase в `cmd/mpc/main.go` — известный тестовый placeholder, его нужно явно allowlist-ить, а реальные секреты не коммитить | Не запускался |
| [OSV-Scanner](https://github.com/google/osv-scanner) | Дополнительный dependency vulnerability scan | Сверять `go.mod`/`go.sum` с OSV database; использовать вместе с `govulncheck`, а не вместо него | Не запускался |
| [Syft](https://github.com/anchore/syft) + [Grype](https://github.com/anchore/grype) | SBOM и vulnerability scanning | Генерировать CycloneDX/SPDX SBOM для фиксированных Go dependencies, сканировать версии и архивировать SBOM как часть release evidence | Не подключены |
| [Tamarin Prover](https://github.com/tamarin-prover/tamarin-prover) или [ProVerif](https://bblanche.gitlabpages.inria.fr/proverif/) | Формальное моделирование протоколов | Моделировать роли coordinator/party A/party B, mTLS trust assumptions, replay, context substitution, message reordering, abort/restart и secrecy Round-2 payload | Требует отдельной модели; не проверяет Go-код автоматически |
| [dudect](https://github.com/oreparaz/dudect) | Статистические timing tests | Исследовать timing leakage в криптографических операциях только после создания контролируемого harness и определения измеряемых секрет-зависимых ветвей | Не подключён; не является готовым Go scanner |
| [ZcashFoundation/frost](https://github.com/ZcashFoundation/frost) | Независимая FROST реализация для differential testing | Сверять test vectors и итоговую Ed25519 signature при подтверждённой совместимости ciphersuite и serialization; не сравнивать несовместимые wire formats | Не подключён |

## Обязательные негативные сценарии

### DKG

- Round-1: неверный group/ciphersuite, неизвестный sender ID, дублированный или отсутствующий участник, повреждённый encoding, неверный proof of knowledge.
- Round-2: неправильный recipient, подмена sender/recipient в envelope, неверный scalar share, повтор пакета, пакет из другой сессии.
- Lifecycle: abort в каждом переходе, timeout, рестарт после reservation, повреждённый keystore/journal, две параллельные DKG попытки.
- Coordinator: разные Round-1 transcripts для A и B, повтор старого transcript, потеря ответа после того, как участник уже сохранил долю.

### FROST signing

- Повтор session ID/operation ID до и после restart.
- Изменение message/context/purpose/operation ID между prepare и complete.
- Отсутствующий, повторный, неверный или чужой commitment; неверная partial signature share.
- Abort/timeout/crash после commitment, после первой partial signature и перед aggregation.
- Одновременные подписи, конкурирующие abort/complete, повтор HTTP request и потеря соединения после отправки запроса.
- Изменение одного байта signing bytes или signature должно приводить к отказу стандартного Ed25519 verifier.

### Хранение и аудит

- Symlink, permissions шире 0600, не-regular file, повреждённый JSON, усечённая запись и ошибка rename/fsync.
- Неверная passphrase, изменение ciphertext, nonce, salt, party ID или версии keystore.
- Попытка записать в audit message, signature, secret share, nonce или secret DKG payload.
- Отдельно проверить tampering: локальная hash chain теперь проверяется; независимый checkpoint/WORM и защита от полного rollback владельцем файловой системы остаются открытыми.

### Availability и эксплуатация

- Toxiproxy: потеря, задержка, reorder и reset трафика между участниками и coordinator.
- Остановка каждого participant process в каждом раунде; перезапуск с теми же data dirs.
- Ограничения памяти/CPU и flood корректно аутентифицированными запросами; проверка лимитов активных сессий и роста journal/audit.
- Проверка backup/restore и ротации CA/certificates до появления реальных ключей.

## Важные границы

- Fuzzing decoder не доказывает корректность математического протокола.
- `govulncheck` и OSV-Scanner находят известные advisories, но не новые криптографические атаки.
- Tamarin/ProVerif проверяют абстрактную модель с заданными допущениями, а не реализацию Go, память или side channels.
- Toxiproxy проверяет устойчивость к сетевым сбоям, но не защищает от злонамеренного участника.
- Timing tools требуют контролируемого стенда и интерпретации результатов; отсутствие статистического сигнала не равно доказательству constant-time.
- До production deployment всё равно нужны независимый криптографический аудит, проверка происхождения/подписей релизов зависимостей, hardening ОС и отдельная оценка регуляторных требований.

## Additional regression coverage — 2026-12-28

- Private key, keystore, audit, and participant-lock files with owner execute permission (`0700`) are rejected; special permission bits are rejected as well.
- DKG Round-2 payload serialization is tested for unchanged JSON/base64 compatibility, byte-exact round-trip, unknown-field rejection, and malformed-base64 rejection. Accessible request and payload buffers are wiped on exit.
