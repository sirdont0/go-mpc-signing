# Go MPC Signing

[![CI](https://github.com/sirdont0/go-mpc-signing/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/sirdont0/go-mpc-signing/actions/workflows/ci.yml)

Самостоятельный учебный прототип пороговой подписи **2-of-2** на Go. Два независимых процесса участников A и B генерируют общий Ed25519-совместимый ключ через DKG и совместно создают подпись FROST. Координатор управляет раундами, но не получает приватные доли и секретные пакеты DKG.

> **Статус:** воспроизводимая учебная и исследовательская лаборатория. Это не production custody service, не СКЗИ и не подтверждение сертификации.

## Обзор модуля

| Раздел | Как начать |
| --- | --- |
| Запуск | `make run` |
| Проверка | `make verify` для FROST и EOA lab |
| Документация | [Спецификация](SPEC.md) · [Указатель](docs/README.md) |

**Модули:** [Go Authorization](https://github.com/sirdont0/go-authorization) · Go MPC Signing · [Go Sepolia Ledger](https://github.com/sirdont0/go-sepolia-ledger)

| Профиль | Назначение | Статус |
| --- | --- | --- |
| FROST Ed25519 2-of-2 | Основной стенд исходного задания | Реализован; локальные process/race checks |
| Taurus CMP secp256k1 | Сравнительный Ethereum EOA backend | Research only |
| BNB GG18 secp256k1 | Сравнительный Ethereum EOA backend | Research only |
| Custody activation (C3) | Реальная эксплуатация и хранение активов | **BLOCKED** — нет независимых trust domains, HSM/СКЗИ, anti-rollback anchor и внешнего аудита |

**Цель** — показать распределённую генерацию ключа и стандартную подпись при участии обоих модулей, локальное хранение долей, отказ при недоступности участника и проверяемый журнал действий. Для сдачи выбран FROST Ed25519. У него два раунда подписи, а итог проверяет стандартная библиотека Go. Taurus CMP и BNB GG18 сравниваются отдельно для будущего профиля Ethereum EOA.

**Границы** — синтетические ключи, два локальных процесса и фиксированный порог 2 из 2. Промышленное развёртывание, аппаратное хранение и сертификация находятся вне рамок задания.

| Документ | Что в нём |
| --- | --- |
| [Исходное задание](ASSIGNMENT.md) | Требования, интерфейс и четыре проверки приёмки |
| [Спецификация](SPEC.md) | Архитектура, соответствие интерфейсу, критерии и открытые работы |
| [Сравнение протоколов](PROTOCOL_COMPARISON.md) | Выбор FROST и оценка двух ECDSA-кандидатов |
| [Отчёт о реализации](IMPLEMENTATION_REPORT.md) | Реализованные функции, фактические тесты и ограничения |
| [План проверок](SECURITY_TESTING.md) | Негативные сценарии, инструменты и security boundaries |
| [Этапы разработки](DEVELOPMENT_LOG.md) | Цели, решения, этапы, проверенные результаты и остаточные ограничения |
| [Многопрофильный отчёт](MULTI_BACKEND_REPORT.md) | FROST/CMP/GG18, актуальные проверки и security gates |
| [Durable EOA отчёт](DURABLE_EOA_REPORT.md) | Crash/restart, local EVM и результаты EOA-лаборатории |

## Ethereum EOA — отдельный research lab

Два threshold ECDSA/secp256k1 кандидата проверяются в изолированном Go-модуле [`research/eoa`](research/eoa/README.md), независимо от FROST. Подписывают EIP-1559 и выполняют локальные EVM transfers на go-ethereum и отдельном Anvil с синтетическими ключами. Durable lab хранит только локальные зашифрованные доли, проверяет mTLS, подписанные разрешения, журналы и восстановление процессов. Для custody-интеграции C3 gate остаётся BLOCKED; [спецификация EOA](EOA_SPEC.md), [матрица и результаты](EOA_RESEARCH_REPORT.md). Никаких реальных средств и внешних транзакций.

## Выбор и параллельная проверка протокола

| ID | Назначение | Текущая доступность |
| --- | --- | --- |
| `frost-ed25519` | FROST / Ed25519, 2-of-2 | Самостоятельный сервис (тестовый профиль) |
| `taurus-cmp` | CMP / secp256k1 ECDSA, 2-of-2 | EOA research lab |
| `bnb-gg18` | GG18 / secp256k1 ECDSA, 2-of-2 | EOA research lab |

```bash
go run ./cmd/mpc-lab -list
make lab-check   # все три, параллельно
make lab-race    # все три с Go race detector
make lab-bench   # только сопоставимые EOA-кандидаты, последовательно
make lab-stress  # 240 FROST signatures; 101 local EOA receipts на профиль
make lab-faults  # DKG crash checkpoints, signing-frame SIGKILL, replay и state contention
make lab-fault-race # signing-frame/state-conflict сценарии с race detector
make lab-anvil   # отдельный Docker Anvil; предварительно загрузить pinned image (см. research/eoa/README.md)
go run ./cmd/mpc-lab -backends bnb-gg18,taurus-cmp -suite check -jobs 2
```

Runner сохраняет отдельные логи и `summary.json` в приватном `data/lab/<run-id>/`; проверяет не только exit code, но и фактический PASS обязательных тестов. Нет неявного fallback между схемами. `mpc serve --backend=frost-ed25519` запускает только FROST; попытка активировать ECDSA-кандидата через этот API отклоняется. EOA подписывает точный Ethereum digest, FROST — application-domain-separated bytes; сравнивать эти форматы как взаимозаменяемые нельзя. Актуальные отчёты: [MULTI_BACKEND_REPORT.md](MULTI_BACKEND_REPORT.md) и [DURABLE_EOA_REPORT.md](DURABLE_EOA_REPORT.md).

## Возможности

- FROST Ed25519, threshold 2, max signers 2; финальная подпись проверяется стандартным `crypto/ed25519`.
- Dealerless DKG на `github.com/bytemare/dkg`: документация закреплённой версии описывает двухраундовый Pedersen DKG с zero-knowledge proofs. Это свойство конкретной зависимости, а не самостоятельно реализованный протокол.
- Два независимых процесса `mpc serve`; при `mpc demo` текущий процесс работает как координатор и запускает два дочерних процесса участников.
- TLS 1.3 + mutual TLS, проверка CA, DNS-имени участника и SPIFFE URI роли (`participant-1`, `participant-2`, `coordinator`).
- TLS PEM files ограничены 1 MiB; private-key loader открывает один inode без следования final-component symlink и проверяет permissions не шире `0600`.
- Round-2 DKG package доставляется напрямую от участника участнику по mTLS, а не через координатор.
- Локальный allowlist `purpose` на каждом участнике. Пустой allowlist запрещает подпись.
- Канонические signing bytes с domain separation и length-prefix для session ID, operation ID, purpose, context и message.
- Durable journal: идентификаторы signing- и DKG-сессий не переиспользуются. Подпись проходит `reserved → completing → signed`: audit event фиксируется идемпотентно до terminal status; abort проходит `reserved → aborting → aborted`. Startup recovery завершает прерванные audit/journal commits, а DKG finalization сверяет journal с encrypted keystore.
- Локальная доля хранится в AES-256-GCM keystore; ключ шифрования выводится Argon2id. Каталоги участников требуют `0700`, приватные файлы — не шире `0600`.
- Audit JSONL содержит только метаданные операции и последовательную SHA-256 hash chain. Можно подключить независимый `CheckpointAnchor`; готового удалённого sink в поставке нет, поэтому default local-only режим сам по себе не защищает от rollback/truncation.
- Эксклюзивный process lock data-dir; атомарная публикация доли, fsync файла и каталога, fail-closed journal при ошибках записи.
- DKG Round-1 transcript привязан к session ID и сверяется по прямому mTLS каналу; локальный Round-1 нельзя подменить.
- Опциональная независимая Ed25519-авторизация intent: оба участника проверяют её в prepare и complete. Максимальный TTL — 5 минут.
- До 16 активных signing sessions на участника; вызовы FROST, использующие общий изменяемый hasher закреплённой версии, сериализуются на уровне процесса, не блокируя сеть.

## Требования

- Go **1.26.3** (версия, на которой проверялся проект).
- macOS или Linux для демонстрации с локальными процессами и POSIX permissions.

## Быстрый запуск

Из каталога `task-2-mpc`:

```bash
make run
```

Или напрямую:

```bash
go run ./cmd/mpc demo
```

Команда создаёт временный каталог с тестовой PKI и двумя отдельными каталогами данных, запускает **два отдельных процесса участников**, ждёт их HTTPS health endpoints, выполняет DKG, подписывает синтетическое сообщение, проверяет подпись стандартным `crypto/ed25519`, затем останавливает процессы и удаляет временные данные.

Демонстрационная PKI и passphrase зашиты только для воспроизводимого локального demo. Они **не предназначены для реальных ключей, данных или развёртывания**.

## Проверки

Четыре проверки исходного задания, соответствие учебному интерфейсу и открытые работы описаны в [матрице приёмки](SPEC.md#8-приёмка-исходного-задания).

```bash
make check   # быстрые проверки основного FROST-модуля
make verify  # полный последовательный набор для всех трёх профилей
```

`make check` выполняет:

1. `gofmt` check;
2. `go test ./... -count=1`;
3. `go test -race ./... -count=1`;
4. `go vet ./...`;
5. реальный process-level demo через `go run ./cmd/mpc demo`.

`make verify` последовательно запускает `make check`, `make lab-check`, `make lab-race`, `make lab-faults` и `make lab-fault-race`. Расширенные `make lab-stress`, `make lab-anvil` и `make lab-bench` запускаются отдельно: это более длительные нагрузочные и локально-EVM проверки.

Важно: `research/eoa` — отдельный Go module, поэтому корневой `go test ./...` и `make check` намеренно не включают его тесты. Для EOA-кандидатов используйте `make lab-check` и `make lab-race`; для DKG checkpoint crash/recovery, signing-frame crash/replay и state contention — `make lab-faults`; `make lab-fault-race` повторяет signing-frame/state-conflict сценарии с race detector. Для stress и локальной EVM — `make lab-stress` и `make lab-anvil`. Все эти сценарии работают только с синтетическими ключами и локальными тестовыми цепочками. Фактические результаты и границы доказательств приведены в [durable EOA отчёте](DURABLE_EOA_REPORT.md).

Дополнительные проверки:

```bash
make fuzz
go mod verify
make vuln
make gosec
```

`make vuln` требует отдельно установленный `govulncheck`:

```bash
go install golang.org/x/vuln/cmd/govulncheck@latest
```

Для Go static security analysis:

```bash
go install github.com/securego/gosec/v2/cmd/gosec@latest
make gosec
```

Fuzz-команды запускают ограниченные пят секунд на каждый target; это smoke fuzzing, а не длительная кампания.

## Запуск отдельного участника

`mpc serve` запускает только один participant process. Для самостоятельного развёртывания нужны собственные CA и сертификаты. Демонстрационная PKI не должна использоваться.

Требования к идентичностям:

| Identity | SPIFFE URI | DNS SAN | EKU |
| --- | --- | --- | --- |
| Participant 1 | `spiffe://standalone-mpc/participant/1` | `participant-1` | serverAuth + clientAuth |
| Participant 2 | `spiffe://standalone-mpc/participant/2` | `participant-2` | serverAuth + clientAuth |
| Coordinator | `spiffe://standalone-mpc/coordinator` | не требуется | clientAuth |

Сертификаты участников используются и как server identity, и как mTLS client identity для прямого DKG-канала. Координатор предъявляет только свою client identity. Все сертификаты должны строиться доверенной CA; приватные ключи должны быть обычными файлами с правами не шире `0600`.

Пример запуска первого участника (значения путей и адресов заменить своими):

```bash
export MPC_PASSPHRASE='use-a-long-random-secret-from-a-secret-manager'
go run ./cmd/mpc serve \
  --id=1 \
  --peer-id=2 \
  --listen=127.0.0.1:9101 \
  --peer-url=https://127.0.0.1:9102 \
  --data-dir=./data/party-1 \
  --cert=./pki/participant-1.crt \
  --key=./pki/participant-1.key \
  --ca=./pki/ca.crt \
  --allowed-purposes=transaction
```

Второй участник запускается аналогично с `--id=2`, `--peer-id=1`, `--listen=127.0.0.1:9102`, `--peer-url=https://127.0.0.1:9101` и собственными файлами/каталогом. Серверное TLS-имя проверяется по `participant-1` или `participant-2`, а не по IP из URL.

`MPC_PASSPHRASE` должен быть задан отдельно в окружении каждого процесса; рекомендуются разные случайные секреты достаточной энтропии. Минимум в 12 символов — только техническая нижняя граница. Не передавайте passphrase аргументом командной строки и не храните её в Git.

Чтобы требовать независимую авторизацию, укажите обоим участникам `--approval-public-key=<64 hex chars>` (публичный ключ отдельного authority). Authority подписывает байты, возвращаемые `mpc.ApprovalBytes(request, keyID, expiresUnix)`, и заполняет `request.Authorization` (key ID, Unix expiry, подпись). Приватный ключ authority не передаётся координатору или участникам. Без флага сохраняется демонстрационная политика allowlist, без отдельного signed approval. Для нового production deployment это не достаточная политика.

Каталог `--data-dir` должен быть реальным каталогом с правами `0700` или строже. Участник откажется запускаться с symlink или более открытыми permissions. У каждого участника должны быть отдельные каталог, credentials и passphrase.

## Интеграция через Go API

Публичная точка интеграции — `example.com/standalone-mpc/pkg/mpc`. Пример ниже выполняется из приложения, которое имеет доступ к coordinator client certificate/key и CA:

```go
ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
defer cancel()

party1, err := mpc.NewParticipantClient(1, "https://127.0.0.1:9101", coordinatorCert, coordinatorKey, caFile)
if err != nil {
    return err
}
defer party1.Close()

party2, err := mpc.NewParticipantClient(2, "https://127.0.0.1:9102", coordinatorCert, coordinatorKey, caFile)
if err != nil {
    return err
}
defer party2.Close()

coordinator := &mpc.Coordinator{Party1: party1, Party2: party2}
key, err := coordinator.GenerateKey(ctx, "keygen-unique-001")
if err != nil {
    return err
}

result, err := coordinator.Sign(ctx, key, mpc.SigningRequest{
    SessionID: "sign-unique-001",
    OperationID: "operation-unique-001",
    Purpose: "transaction", // должен быть разрешён обоими участниками
    Context: []byte("network=demo;chain=local"),
    Message: []byte("synthetic transaction bytes"),
})
if err != nil {
    return err
}
if !ed25519.Verify(ed25519.PublicKey(result.PublicKey), result.SigningBytes, result.Signature) {
    return errors.New("independent Ed25519 verification failed")
}
```

В примере предполагаются импорты `context`, `crypto/ed25519`, `errors`, `time` и `example.com/standalone-mpc/pkg/mpc`. `keygen` и `sign` session IDs, а также operation IDs должны быть уникальными. Подписывать и проверять нужно именно `result.SigningBytes`, а не исходное поле `Message`: canonical encoding включает domain separator и все поля контекста.

## Файлы участника

| Файл | Содержимое |
| --- | --- |
| `keyshare.enc` | Локальная зашифрованная доля; AES-256-GCM, ключ из Argon2id |
| `peer-public.json` | Только публичная доля второго участника и key ID |
| `operations.json` | Session/operation IDs, digest, key ID/purpose, DKG transcript, lifecycle status и timestamps; без приватных долей и FROST nonce |
| `audit.jsonl` | Метаданные DKG/signing операций |

Keystore использует Argon2id с закреплёнными параметрами: time=3, memory=64 MiB, threads=2, output=32 bytes. Salt и GCM nonce генерируются через `crypto/rand`; participant ID включён в AEAD associated data. Замена существующего `keyshare.enc` не выполняется автоматически.

## Архитектурные ограничения и модель доверия

- Это фиксированный профиль **2-of-2**, IDs `1` и `2`; это не универсальная t-of-n библиотека.
- Потеря/недоступность любого участника останавливает новую подпись. Доступность не обеспечивается.
- Координатор не получает приватные доли и DKG Round-2 secret packages, но может нарушать доступность, задерживать/прерывать раунды и видеть публичные commitments, публичные shares и signature shares.
- `allowed-purposes` — простой локальный allowlist, а не полноценная transaction policy engine и не human approval.
- FROST DKG использует локальный fork `third_party/bytemare-dkg`: `NewParticipantWithContext` включает versioned, length-prefixed context в Fiat–Shamir challenge. `dkgProofContext` связывает proof с ciphersuite, threshold, max signers, фиксированным ordered roster `1,2` и session ID; оба участника обязаны использовать одинаковый context. Round-1 wire encoding не меняется. `TestParticipantProofContextBindsRound1ProofToSession` и `TestContextAwareVerificationKeyRequiresExactProofContext` проверяют same-session success и cross-session rejection; `TestDKGRejectsPeerTranscriptSubstitution` — отказ до отправки secret Round-2 package. Точный локальный delta описан в `third_party/bytemare-dkg/UPSTREAM.md`.
- EOA research profiles также используют protocol session separation: Taurus CMP включает session ID, protocol ID, group, roster и threshold в SSID/hash state; BNB GG18 требует свежий согласованный session nonce, включённый в SSID, от которого зависят DKG proofs. Negative tests проверяют CMP cross-session frame rejection и BNB nonce mismatch отдельно для DKG и signing. EOA worker exchange пока использует локальные private pipes, а не production WAN transport.
- DKG session ID резервируется в durable journal; application-level hash упорядоченного Round-1 transcript сверяется по прямому mTLS peer channel. Сессии ограничены одной активной и таймаутом в две минуты. Эти проверки подтверждают лабораторную domain separation, но не заменяют независимый криптографический аудит pinned dependencies, проверку malicious coordinator/participant или независимые deployment trust domains.
- Документация upstream `bytemare/dkg` описывает Pedersen DKG с ZK proofs и отдельно требует confidential/authenticated channels и честного следования протоколу участниками. Context-aware proof API — локальный fork, а не upstream guarantee; он не заменяет независимый аудит конкретной версии и её security model.
- Go не гарантирует полное стирание всех копий секретов из heap/stack. Внутреннее состояние DKG dependency не предоставляет приложению общего гарантированного zeroization API.
- Два процесса на одной машине не дают аппаратной/физической изоляции. Для независимых доменов компрометации нужны отдельные хосты, OS identities, секрет-хранилища и эксплуатационные контроли.
- Audit JSONL ограничен метаданными, синхронно дописывается и проверяется по локальной hash chain. Интерфейс независимого checkpoint есть, но конкретный удалённый sink должен быть внедрён и настроен оператором. Local-only цепочка — **не WORM и не защита от полной перезаписи или удаления**: для обнаружения rollback/truncation нужен независимый внешний checkpoint. Старый unchained audit log не мигрируется автоматически.
- HSM/PKCS#11 не интегрирован. Наличие обычного `Sign` API в HSM не означает поддержку FROST nonce commitments, DKG, scalar arithmetic и partial signing.
- Не проверены side-channel resistance, constant-time поведение всей цепочки, устойчивость к компрометации ОС/процесса, backup/restore, disaster recovery, multi-host эксплуатация и регуляторное соответствие.

Для промышленного применения нужны отдельный threat model и криптографический аудит, проверка версии/лицензии/происхождения каждой зависимости, hardened key management, tamper-evident audit, deployment hardening, независимые домены участников и отдельная оценка требований регуляторов. Успешные тесты не доказывают отсутствие криптографических уязвимостей.

## Криптографические и проектные источники

- [RFC 9591 — The Flexible Round-Optimized Schnorr Threshold (FROST) Protocol](https://www.rfc-editor.org/rfc/rfc9591.html)
- [FROST paper](https://eprint.iacr.org/2020/852)
- [`bytemare/frost`](https://github.com/bytemare/frost)
- [`bytemare/dkg`](https://github.com/bytemare/dkg)
- [`bnb-chain/tss-lib`](https://github.com/bnb-chain/tss-lib) — альтернативная реализация threshold ECDSA для отдельного сравнения
- [`taurushq-io/multi-party-sig`](https://github.com/taurushq-io/multi-party-sig) — альтернативные протоколы threshold ECDSA для отдельного сравнения
- [Go vulnerability database](https://vuln.go.dev/)

Сравнение FROST, GG18 и CGGMP/CMP, включая совместимость Ed25519 vs secp256k1 ECDSA, находится в [`PROTOCOL_COMPARISON.md`](PROTOCOL_COMPARISON.md). План открытых инструментов для сетевых fault injection, secret scanning, SBOM, formal protocol modeling, timing analysis и differential testing находится в [`SECURITY_TESTING.md`](SECURITY_TESTING.md).
