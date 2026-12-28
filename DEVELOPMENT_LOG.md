# Этапы разработки и инженерные решения

**Срез:** 28.12.2026  
**Репозиторий:** `sirdont0/task-2-mpc`  
**Назначение:** учебный Go-стенд для пороговой подписи 2-of-2 и отдельная исследовательская лаборатория Ethereum EOA.

> Проект демонстрирует проверяемые лабораторные сценарии. Он не является production custody service, сертифицированным СКЗИ или доказательством соответствия регуляторным требованиям.

## Этап 0. Разбор исходного задания

Зафиксированы требования варианта №2:

- два независимых модуля, оба обязательны для DKG и каждой подписи (2-of-2);
- полный закрытый ключ не должен собираться в штатном сценарии;
- доля хранится у своего участника, API экспорта долей нет;
- результат — один общий публичный ключ и стандартная подпись;
- раунды связаны с сессией, участниками и контекстом операции;
- отсутствие участника, replay и подмена контекста не должны приводить к подписи;
- журнал содержит операцию, участников и результат, но не секреты.

**Допущения стенда:** синтетические ключи, два локальных Go-процесса, фиксированный порог 2-of-2. Реальные устройства, собственная реализация криптопримитивов, production deployment и сертификация исключены исходным заданием.

## Этап 1. Сравнение протоколов и выбор baseline

Рассмотрены три семейства:

| Кандидат | Алгоритм | Роль в проекте | Почему |
| --- | --- | --- | --- |
| FROST Ed25519 | Schnorr / Ed25519 | Основная сдаваемая реализация | Два раунда подписи, готовая библиотека и проверка итоговой подписи стандартным `crypto/ed25519` |
| Taurus CMP | Threshold ECDSA / secp256k1 | Отдельная EOA-лаборатория | Совместимость с Ethereum EOA; больше protocol state и отдельные ограничения конкретной версии |
| BNB GG18 | Threshold ECDSA / secp256k1 | Отдельная EOA-лаборатория | Второй независимый ECDSA-кандидат для сравнительных тестов |

Для исходного задания выбран **FROST Ed25519**: он напрямую соответствует требованию обычного Ed25519 verifier и не требует выдавать исследовательский Ethereum ECDSA backend за готовый сервис. CMP и GG18 не смешиваются с FROST: у них другие кривые, подписи, форматы транзакций и жизненный цикл ключей.

Подробное сравнение, версии и источники: [PROTOCOL_COMPARISON.md](PROTOCOL_COMPARISON.md), [EOA_RESEARCH_REPORT.md](EOA_RESEARCH_REPORT.md).

## Этап 2. Рабочий FROST-модуль

Реализованы:

- coordinator и два отдельных participant process;
- dealerless DKG с локальным хранением долей;
- прямой peer-to-peer обмен DKG Round-2 package по TLS 1.3 mutual TLS;
- сверка публичного результата и независимая проверка итоговой подписи;
- session/operation IDs, канонические signing bytes и application-level context binding;
- публичный Go API и CLI demo.

Координатор управляет раундами и получает только необходимые публичные данные и signature shares. Он не получает локальные secret shares или адресные DKG Round-2 secret packages.

## Этап 3. Hardening хранения, транспорта и аудита

Последовательно добавлены и проверены:

- AES-256-GCM keystore с Argon2id-derived key, уникальными salt/nonce;
- приватные каталоги и файлы с ограниченными POSIX permissions;
- атомарная запись, fsync и эксклюзивная блокировка каталога участника;
- TLS 1.3, проверка CA, DNS SAN и SPIFFE identity; запрет redirects;
- durable journal для DKG/signing session IDs, replay rejection и recovery;
- metadata-only JSONL audit с hash chain, sequence, previous hash и fail-closed записью;
- опциональная независимая подпись intent;
- тесты отказа при отсутствующем участнике, рестарте, повреждённом состоянии и конкурентных запросах.

**Ограничения:** локальная hash chain не защищает от полного rollback владельцем файловой системы без независимого anchor; два процесса на одном хосте не образуют независимые административные домены; очистка доступных буферов не равна гарантированному zeroization в Go runtime.

## Этап 4. Отдельная Ethereum EOA research lab

Для будущего EOA профиля добавлены отдельные адаптеры Taurus CMP и BNB GG18. Они используют secp256k1 threshold ECDSA и не активируются через FROST service API.

Лабораторные сценарии охватывают:

- отдельные worker processes и DKG;
- локальные encrypted shares и immutable key profile;
- EIP-1559 digest, low-s и восстановление адреса подписанта;
- signed intent, expiry, nonce/operation reservation и audit;
- local EVM receipts на go-ethereum и отдельном Anvil;
- crash/restart, replay, competing processes, tampered share и corrupt audit.
- DKG crash recovery для CMP и GG18: SIGKILL на восьми durability checkpoints, восстановление новой парой процессов, сверка terminal journal states, encrypted share/key ID, activation marker и exactly-once audit; отдельно проверяется abort при потере peer share и возможность начать новую церемонию.

В исследовании выявлен availability-риск в Taurus alpha worker pool. Вместо сокрытия проблемы выбран документированный nil-pool режим внутри каждой стороны; независимые участники по-прежнему выполняются параллельно. Это mitigation для лабораторного стенда, а не upstream fix или security audit.

Подробности и версии: [DURABLE_EOA_REPORT.md](DURABLE_EOA_REPORT.md), [MULTI_BACKEND_REPORT.md](MULTI_BACKEND_REPORT.md).

## Этап 5. Многопрофильный runner

Добавлены явный registry профилей и CLI runner:

- `frost-ed25519`;
- `taurus-cmp`;
- `bnb-gg18`.

Неизвестный backend и попытка запустить ECDSA профиль через FROST API отклоняются. Нет неявного fallback или повторного использования ключа между алгоритмами. Общие runner suites запускают применимые проверки каждого профиля и сохраняют локальные JSONL/summary в игнорируемый `data/lab/`.

## Этап 6. Проверки и устранение найденного расхождения

### Свежие проверки 28.12.2026

| Команда | Результат |
| --- | --- |
| `make check` | **PASS** — root tests, `-race`, `go vet`, dependency checks, process demo |
| `go test -run '^TestDurableEOAPipeline$' -count=1 -v -timeout=8m` из `research/eoa` | **PASS** — CMP и GG18 |
| `go test -run 'TestDurableDKG(CheckpointCrashes\|RecoveryRequiresBothShares)$' -count=1 -timeout=15m` из `research/eoa` | **PASS** — восемь DKG checkpoints для CMP/GG18 и negative recovery case; 169.603 s |
| `make lab-check` | **PASS** — FROST, Taurus CMP, BNB GG18; run ID `20261228T145836Z-1762186660` |
| `make verify` после Git rebase | **PASS** — `make check` + all-profile `lab-check`, `lab-race`, `lab-faults`, `lab-fault-race`; все три backend PASS. Run IDs: `163939Z-179170412`, `164320Z-4219476676`, `165900Z-84033938`, `170306Z-4007630607` |
| `cd research/eoa && go test ./... -count=1 && go vet ./... && go mod verify` после rebase | **PASS** — полный EOA module test suite 547.223 s; vet и module integrity тоже PASS |
| `cd third_party/bytemare-dkg && go test ./... -count=1 && go vet ./...` | **PASS** — context-aware proof tests: same-session acceptance, cross-session rejection, exact-context verification-key derivation |
| `go test ./internal/node -run '^TestDKGRejectsPeerTranscriptSubstitution$' -count=1 -v` | **PASS** — stale FROST Round-1 proof rejected before a secret Round-2 package is sent |
| `go test -run '^(TestCMPDecoderAndSession\|TestBNBNonceMismatch)$' -count=1 -v` из `research/eoa` | **PASS** — CMP cross-session rejection; BNB v4 nonce mismatch rejected in both DKG and signing (34.696 s) |
| `go vet ./...` из `research/eoa` | **PASS** |

В первом all-profile запуске `make lab-check` тестовая проверка encrypted-share corruption ожидала текст `share authentication rejected`, хотя реальный startup recovery корректно завершался сообщением `committed DKG share authentication failed`. После проверки кода assertion исправлен на фактический контракт отказа. Проверка не ослаблена: оба процесса должны завершиться с ошибкой, а владелец повреждённой доли — вернуть ожидаемую ошибку аутентификации. Повторный E2E и all-profile check прошли.

### Ранее подтверждённые расширенные проверки

Предыдущие race/fault/stress/Anvil прогоны и их точные run IDs приведены в [DURABLE_EOA_REPORT.md](DURABLE_EOA_REPORT.md) и [MULTI_BACKEND_REPORT.md](MULTI_BACKEND_REPORT.md). Они отделены от свежих результатов выше. Локальные полные логи не включаются в Git.

## Что осталось за пределами готовности

- независимые административные/аппаратные trust domains и реальные key ceremonies;
- HSM/СКЗИ с подтверждённой поддержкой именно необходимых MPC-операций;
- внешний monotonic anti-rollback anchor и независимый append-only audit sink;
- protocol-level DKG session binding внутри доказательств выбранной DKG зависимости;
- независимый аудит точных dependency commits, side-channel review и полная malicious-peer матрица;
- ротация/resharing, backup/restore, multi-host и WAN/network-chaos проверки;
- production EOA signing API, policy service, мониторинг и эксплуатационные процедуры.

**Custody gate C3 остаётся BLOCKED.** Нельзя использовать лабораторные профили для реальных средств.

## Воспроизведение

Из корня репозитория:

```bash
make run       # два FROST participant process и проверка подписи
make check     # основной FROST test/race/vet/demo набор
make verify    # полный последовательный FROST + CMP + GG18 acceptance набор
make lab-stress
make lab-anvil # нужен Docker и предварительно загруженный pinned Anvil image
```

Список всех команд и детали — в [README.md](README.md).
