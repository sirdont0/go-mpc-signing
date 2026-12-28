# Выбор схемы подписи и threshold-протокола

Дата исследования: 2026-12-26. Цель — выбрать криптографический профиль для самостоятельного Go MPC-модуля из этого проекта. Это инженерное сравнение по RFC, спецификациям сетей и документации библиотек, а не независимый криптографический аудит.

## 1. Короткий вывод

**Для текущего учебного задания и текущей SPEC правильный выбор — FROST Ed25519.** Он уже реализован, выдаёт обычную Ed25519-совместимую подпись, проверяемую стандартным `crypto/ed25519`, имеет двухраундовый signing protocol и не требует сложной арифметики threshold ECDSA.

Но это не универсальный выбор для всех блокчейнов:

- **Solana и системы, ожидающие Ed25519:** FROST Ed25519 подходит.
- **Ethereum EOA / обычные EVM-кошельки:** нужна threshold ECDSA на secp256k1 (например, GG18 или CGGMP21). FROST secp256k1 не заменяет её: это Schnorr, а не ECDSA.
- **Bitcoin Taproot:** нужна BIP-340 Schnorr на secp256k1; threshold-реализация должна быть специально совместима с Taproot/BIP-340.
- **Ethereum PoS validator keys:** это отдельная задача с BLS12-381, не Ed25519 и не ECDSA.

Поэтому сначала выбирают не «самую безопасную кривую», а **формат ключа и подписи, который обязан принимать конечный потребитель**. Если продукт будет мультичейновым, правильная архитектура — несколько изолированных криптографических профилей за единым публичным интерфейсом, а не попытка заставить одну схему подписывать всё.

## 2. Четыре разных понятия, которые нельзя смешивать

В обсуждении обычно звучат названия из разных уровней:

| Уровень | Что это | Примеры |
| --- | --- | --- |
| Кривая / группа | Математическая группа, в которой выполняются операции с точками и скалярами | Edwards25519, secp256k1, Ristretto255, BLS12-381 |
| Схема подписи | Правила получения и проверки цифровой подписи | EdDSA/Ed25519, ECDSA, Schnorr, BLS |
| Threshold-протокол | Способ получить подпись несколькими участниками, не собирая у одного из них полный ключ | FROST, GG18, CGGMP21 |
| DKG / key generation | Способ распределённо создать ключ и локальные доли без доверенного генератора | Pedersen DKG, другие DKG-протоколы |

Из этого следуют важные различия:

1. **Ed25519 — не альтернатива FROST.** Ed25519 — схема подписи, FROST — протокол пороговой подписи семейства Schnorr. FROST можно настроить на Ed25519-compatible ciphersuite.
2. **secp256k1 — не схема подписи.** Это кривая. На ней можно использовать ECDSA или Schnorr. Результаты этих схем несовместимы.
3. **ECDSA secp256k1 и FROST secp256k1 — разные вещи.** Первое — ECDSA на secp256k1; второе — Schnorr threshold protocol на той же кривой.
4. **DKG не является частью FROST RFC.** FROST описывает подписание уже распределённым ключом. DKG выбирается отдельно и должен быть совместим с группой и форматом долей FROST.

Ed25519 и secp256k1 дают сопоставимый порядок классической криптографической стойкости — примерно 128 бит. Поэтому в нашей задаче нельзя обосновать выбор тем, что одна из этих кривых «на порядок безопаснее». Основные критерии — совместимость подписи, качество реализации, модель угроз, эксплуатация и сертификационные требования. Обе схемы не являются постквантовыми.

## 3. Ed25519 / EdDSA

### Что это

Ed25519 — конкретная конфигурация EdDSA на эллиптической кривой Edwards25519 с SHA-512. RFC 8032 определяет генерацию ключей, подпись, проверку и тестовые векторы.

Типичные размеры:

- private seed: 32 байта;
- public key: 32 байта;
- signature: 64 байта.

В Go `ed25519.PrivateKey` обычно представлен 64 байтами (seed и публичная часть), поэтому размер внутреннего типа Go не надо путать с 32-байтовым seed из RFC.

### Как работает в обычном режиме

Упрощённо:

1. Из seed через SHA-512 получается секретный scalar и дополнительный секретный префикс.
2. Одноразовый signing scalar детерминированно выводится из префикса и сообщения.
3. Формируется точка `R`, вычисляется challenge и scalar `S`.
4. Подпись — `R || S`, всего 64 байта.

В сокращённой математической записи `S = r + H(R || A || M)·s (mod L)`, где `s` — секретный scalar, `A` — public key, `M` — сообщение, а `r` — детерминированно полученный nonce.

Обычная Ed25519-подпись детерминирована: для одного ключа и одинаковых байтов сообщения результат будет одинаковым. Это убирает зависимость каждой отдельной подписи от нового внешнего random nonce. Однако случайность всё равно нужна при создании ключа, а реализация должна корректно защищать секретный seed и операции с ним.

### Плюсы

- Высокая производительность и небольшие ключи/подписи.
- Простые и компактные форматы.
- Есть зрелые реализации и стандартный verifier в Go (`crypto/ed25519`).
- Детерминированная генерация nonce в обычной Ed25519 уменьшает риск ошибок с RNG во время каждой подписи.
- Хорошо подходит для систем, где Ed25519 — нативный формат подписи.

### Минусы и ограничения

- Нельзя заменить ECDSA-подписью в системе, которая ожидает именно Ed25519, и наоборот.
- Обычная Ed25519 сама по себе не распределяет секретный ключ между несколькими сторонами. Для MPC нужен отдельный threshold-протокол, например FROST Ed25519.
- У Ed25519 нет Ethereum-style восстановления публичного ключа из `(r,s,v)`; verifier обычно получает public key отдельно.
- Ed25519 не является постквантовой схемой.
- Нужно не путать Ed25519 с X25519: это разные назначения и разные операции. Не следует механически переиспользовать один и тот же ключевой материал между ними.

### Где применяется

- Solana использует Ed25519 для ключей кошельков и 64-байтовых подписей транзакций.
- Также Ed25519 широко используется в SSH, системах аутентификации и прикладных протоколах.
- В Ethereum обычные EOA-транзакции не используют Ed25519.

Источник: [RFC 8032 — EdDSA: Ed25519 and Ed448](https://www.rfc-editor.org/rfc/rfc8032.html), [Solana Wallets & Signatures](https://solana.com/developers/docs/core/wallets).

## 4. ECDSA на secp256k1

### Что это

ECDSA — схема цифровой подписи. secp256k1 — конкретная эллиптическая кривая, на которой ECDSA используется в Ethereum EOA и многих Bitcoin-кошельках.

Основные размеры:

- private scalar: 32 байта;
- public key: обычно 33 байта в compressed encoding или 65 байт в uncompressed encoding;
- ECDSA signature: пара 32-байтовых чисел `(r, s)`; для recoverable-формата добавляется recovery ID.

### Как работает в обычном режиме

Подписант имеет секретный scalar `d`, а публичный ключ — точку `Q = d·G`. Для каждого сообщения нужен секретный одноразовый scalar `k`. Из него получается `R = k·G`, затем формируются `r` и `s`.

Упрощённая формула ECDSA: `r = x(k·G) mod n`, `s = k⁻¹(z + r·d) mod n`, где `z` — signing digest. Здесь особенно заметна критичность `k`: если он повторится или станет предсказуемым, приватный scalar `d` может быть восстановлен.

Критическая особенность: **повтор или предсказуемость `k` может раскрыть приватный ключ**. Для обычной ECDSA существует детерминированная генерация `k`, например RFC 6979. Но это не означает, что можно просто применить RFC 6979 независимо на каждой MPC-стороне: в threshold ECDSA nonce должен быть сформирован совместным протоколом так, чтобы ни одна сторона не узнала полный `k`.

### Плюсы

- Это требуемый формат для Ethereum EOA и совместимых EVM-кошельков.
- Большая экосистема: кошельки, ноды, hardware wallets, библиотеки, инструменты аудита.
- Ethereum использует recoverable ECDSA: по хэшу и подписи можно восстановить публичный ключ, а адрес получается из Keccak-256 публичного ключа.
- Threshold ECDSA может выдать обычную ECDSA-подпись, не требуя от блокчейна специальной логики multisig.

### Минусы и ограничения

- ECDSA математически и протокольно сложнее threshold Schnorr.
- В MPC нужны совместные операции с секретными scalar и nonce, secure multiplication, дополнительные доказательства с нулевым разглашением и, в распространённых протоколах, Paillier.
- Больше раундов, сообщений, состояний, сложнее recovery после crash и выше стоимость независимого аудита.
- Для Ethereum важны не только `(r,s)`, но и точное сообщение для подписи, recovery ID, `v`, chain ID и правила low-s. Неправильная сериализация даст подпись, которая математически валидна, но не подходит конкретному transaction format.
- Нельзя безопасно «сделать ECDSA threshold» простым Shamir-разделением ключа и последующим сложением обычных подписей.

### Где применяется

- Ethereum EOA: ECDSA/secp256k1; адрес строится как последние 20 байт Keccak-256 от uncompressed public key.
- Bitcoin использовал ECDSA/secp256k1 до Taproot; ECDSA остаётся в старых типах выходов.
- В Ethereum transaction signatures действуют правила low-s (EIP-2), а EIP-155 включает chain ID в signing payload и recovery value.

Источники: [Ethereum Accounts](https://ethereum.org/developers/docs/accounts/), [Ethereum Yellow Paper](https://github.com/ethereum/yellowpaper), [EIP-2](https://eips.ethereum.org/EIPS/eip-2), [EIP-155](https://eips.ethereum.org/EIPS/eip-155), [RFC 6979](https://www.rfc-editor.org/rfc/rfc6979.html).

## 5. Schnorr на secp256k1 и Bitcoin Taproot

На secp256k1 можно использовать не только ECDSA, но и Schnorr. Bitcoin Taproot стандартизировал вариант Schnorr в [BIP-340](https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki): 32-байтовый x-only public key и 64-байтовая подпись. Taproot использует эту подпись при key-path spending.

Упрощённое уравнение Schnorr: `s·G = R + H(R || P || M)·P`. Линейная структура этого уравнения — одна из причин, почему threshold Schnorr обычно проще threshold ECDSA.

Преимущества Schnorr по сравнению с ECDSA:

- линейная структура уравнения подписи упрощает threshold-подписание;
- естественно сочетается с FROST и агрегированными ключами;
- BIP-340 задаёт canonical encoding, tagged hashes и защиту от некоторых related-key атак;
- подпись компактная — 64 байта.

Но **Schnorr на secp256k1 не равен ECDSA на secp256k1**. Ethereum EOA не примет BIP-340 подпись вместо ECDSA. И ещё одна тонкость: сам факт использования FROST(secp256k1) по RFC 9591 не гарантирует совместимость с BIP-340/Taproot. Нужны соответствующие encoding, x-only key rules, Taproot tweak и конкретная реализация, которая заявляет BIP-340 compatibility.

В `taurushq-io/multi-party-sig` есть отдельные `KeygenTaproot` и `SignTaproot`, где авторы специально адаптировали FROST под Taproot/BIP-340. Это отдельный профиль, не ECDSA.

Источники: [BIP-340](https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki), [BIP-341](https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki), [Taurus multi-party-sig](https://github.com/taurushq-io/multi-party-sig).

## 6. Что такое FROST и почему он подходит для Ed25519

FROST — Flexible Round-Optimized Schnorr Threshold. Это threshold signing protocol: каждый участник хранит свою долю общего signing key, а итоговая подпись выглядит для внешнего verifier как подпись одного ключа.

### Упрощённый процесс

1. **DKG:** участники совместно создают group public key и свои secret shares. Полный приватный ключ не должен появляться у координатора или собираться в обычном процессе.
2. **Round 1:** каждый подписант создаёт два свежих одноразовых nonce — hiding и binding — и отправляет публичные commitments.
3. **Round 2:** участники проверяют общий список commitments и одинаковое сообщение, затем каждый вычисляет свою signature share.
4. **Aggregation:** координатор проверяет shares и объединяет их в одну подпись.
5. **Independent verification:** результат проверяется обычным verifier выбранной ciphersuite.

FROST требует два раунда подписи. Первый раунд можно подготовить заранее, поэтому при готовых commitments online-часть может быть короче. Но предварительные commitments тоже одноразовые и требуют безопасного учёта.

### FROST Ed25519

RFC 9591 Section 6.1 определяет ciphersuite `FROST(Ed25519, SHA-512)`. Она специально формирует подписи, совместимые с RFC 8032: обычный Ed25519 verifier может проверить итоговую подпись.

При этом FROST Ed25519-подписи **не детерминированы**, в отличие от обычного Ed25519: в threshold-схеме детерминированное повторное получение nonce может привести к восстановлению ключа. Поэтому FROST использует свежие случайные nonce каждого участника.

Важная тонкость RFC 9591: рекомендуемая ciphersuite — `FROST(ristretto255, SHA-512)`. Ed25519-вариант включён ради совместимости с RFC 8032; в нём один из hash steps не использует обычное domain separation именно для сохранения совместимости. Для нашего задания это осознанный обмен: выбираем Ed25519-compatible output, а не рекомендованный RFC вариант Ristretto.

### Плюсы FROST

- Два раунда подписи и относительно простой Schnorr transcript.
- Не требуется Paillier и тяжёлая secure multiplication, характерная для threshold ECDSA.
- Естественно поддерживает t-of-n; 2-of-2 — лишь один профиль.
- Внешний verifier не узнаёт, какие именно участники сформировали подпись: видит одну подпись общего публичного ключа.
- Координатору не требуется знать приватные доли.
- Ed25519 ciphersuite совместима с обычной Ed25519-проверкой.

### Минусы и ограничения FROST

- FROST — не DKG: распределённую генерацию ключа нужно выбрать и проверить отдельно.
- **Nonce reuse критичен.** RFC требует secure randomness, запрещает повторное использование nonce и требует удалить nonce/commitment после завершения. Crash, timeout и abort должны приводить к безвозвратному сжиганию соответствующего nonce state.
- FROST не обеспечивает robustness: отказавший или злонамеренный участник может сорвать конкретную подпись. Некорректный share можно обнаружить; молчание участника само по себе не даёт криптографического доказательства его злого умысла.
- При 2-of-2 недоступность любого участника означает отсутствие новой подписи. Для доступности нужен другой threshold, например 2-of-3, и другая операционная модель.
- FROST не является постквантовым протоколом.
- RFC 9591 — IRTF Informational RFC, не Internet Standards Track. Это подробная спецификация протокола, но не сертификат безопасности конкретной Go-библиотеки.

### Модель безопасности

RFC 9591 предполагает, что ключевые доли получены безопасно, а атакующий контролирует меньше участников, чем signing threshold. Для 2-of-2 это означает, что модель допускает компрометацию не более одной signing party; компрометация обеих долей разрушает секретность ключа по определению.

Координатор не должен получать приватную информацию, но может влиять на доступность, выбор состава участников и доставку сообщений. Канал при signing должен быть аутентифицированным и надёжным; confidentiality для собственно FROST signing не обязательна. Для DKG требования выбранной DKG-библиотеки могут быть строже.

Источники: [RFC 9591](https://www.rfc-editor.org/rfc/rfc9591.html), [bytemare/frost](https://github.com/bytemare/frost).

## 7. Threshold ECDSA: GG18 и CGGMP21

Threshold ECDSA нужен, когда конечная система принимает ECDSA, а не Schnorr. Это не один универсальный протокол: существуют разные поколения и конструкции, например GG18 и CGGMP21. Их нельзя смешивать по названию библиотеки.

### GG18 / `bnb-chain/tss-lib`

`bnb-chain/tss-lib` описывает реализацию threshold ECDSA по Gennaro–Goldfeder CCS 2018 (GG18), а также EdDSA-путь, keygen без trusted dealer, signing и resharing.

Не путать названия: `bnb-chain/tss-lib` описывает GG18 (работа CCS 2018), а не GG20. GG20 — отдельная работа/линия протоколов; отдельная реализация GG20 здесь не исследовалась.

Особенности:

- библиотека рекомендует предварительно генерировать safe-prime/Paillier pre-parameters, потому что это может занимать заметное время;
- приложение обязано реализовать broadcast и pairwise channels, end-to-end encryption, уникальный session ID и reliable broadcast;
- `Parameters.SetSessionNonce` должен быть задан до `Start()` и связывает ZK proofs с конкретным запуском;
- timeouts и обработка ошибок остаются ответственностью приложения;
- README указывает на аудит Kudelski 2019 года для v1.0.0, но это не доказывает безопасность текущей версии автоматически: в README описана несовместимая миграция pre-parameters для v2.0.

### Почему здесь особенно важна версия

У `bnb-chain/tss-lib` есть история серьёзных implementation-level проблем, которые нужно учитывать при выборе:

- `GHSA-h24c-6p6p-m3vx` (Critical): для версий `<= 1.3.5` описано восстановление secret shares через взаимодействие с участником, сформировавшим некорректный Paillier modulus с малыми множителями. Ремедиация требует доказательств, что Paillier modulus — произведение простых и не содержит малых факторов. GitHub Advisory Database указывает `Patched versions: None`; отдельно существует исправляющий commit в fork `threshold-network/tss-lib`, а не автоматически подтверждённый безопасный релиз исходного пакета.
- `CVE-2023-26556`: timing leakage в scalar multiplication до v2.0.0; advisory указывает исправление в v2.0.0.
- `CVE-2023-26557`: timing leakage в операциях `big.Int` до v2.0.0; advisory также указывает исправление в v2.0.0.
- `CVE-2022-47931`: collision issue в старых версиях; advisory указывает исправление в pseudo-version `v1.3.6-0.20230324145555-bb6fb30bd3eb`.

В release notes v2.0.0 перечислены protocol/security updates и breaking migration для существующих vaults; текущая GitHub release page уже показывает и более новые версии. Это не означает, что текущий релиз уязвим, но означает, что выбирать `tss-lib` по одному лишь названию GG18 нельзя: нужно зафиксировать конкретный module path, tag/commit, включённые проверки Paillier proofs, constant-time arithmetic и все security fixes. Аудит Kudelski 2019 для v1.0.0 не покрывает автоматически эти более поздние изменения. Trail of Bits отдельно проверяла remediation commit в fork `threshold-network/tss-lib`, но её отчёт подчёркивает узкую область проверки — исправления конкретной уязвимости, а не полный аудит библиотеки или протоколов.

Плюс — Go-экосистема и ECDSA-совместимый результат. Минус — сложный протокол и существенные требования к transport, параметрам, обновлениям и storage. Для нашего текущего 2-of-2 учебного стенда это более тяжёлый путь без пользы, пока не выбран EVM/ECDSA-потребитель.

Источники: [bnb-chain/tss-lib README and security notes](https://github.com/bnb-chain/tss-lib), [GHSA-h24c-6p6p-m3vx](https://github.com/advisories/GHSA-h24c-6p6p-m3vx), [CVE-2023-26556](https://github.com/advisories/GHSA-3w84-4mjc-rjw7), [CVE-2023-26557](https://advisories.gitlab.com/golang/github.com/bnb-chain/tss-lib/CVE-2023-26557/), [CVE-2022-47931](https://github.com/advisories/GHSA-cvcx-g7wh-x8rf), [tss-lib releases](https://github.com/bnb-chain/tss-lib/releases), [Trail of Bits remediation review](https://www.threshold.network/blog/content/files/2023/09/Thesis-tss-lib-BitForge-Remediation-Summary-Report.pdf).

### CGGMP21 / `taurushq-io/multi-party-sig`

Go-библиотека Taurus документирует threshold ECDSA/secp256k1 через CGGMP:

- 4-round online signing;
- 7-round presigning, где тяжёлая подготовка делается до того, как известен message hash;
- presigning flow поддерживает identifiable aborts;
- есть `Keygen`, `Refresh`, `Sign`, `Presign`, `PresignOnline`;
- отдельно реализован FROST path для Taproot/BIP-340.

Presigning полезен для latency-sensitive custody: подготовить одноразовый материал заранее, а после появления transaction hash выполнить более короткую online-часть. Но pre-signature — критичный одноразовый секретный ресурс: нужны inventory, атомарная выдача, защита от повторного использования, recovery и безопасное удаление.

Важная оговорка: README библиотеки прямо говорит, что ей нужны дополнительные тестирование и аудит перед production. Наличие CGGMP21 и constant-time arithmetic в dependency не заменяет независимую оценку всей интеграции.

Источник: [taurushq-io/multi-party-sig](https://github.com/taurushq-io/multi-party-sig), [CGGMP paper](https://eprint.iacr.org/2021/060).

## 8. Где что используется

| Сеть / сценарий | Что ожидает verifier | Подходящий профиль |
| --- | --- | --- |
| Solana wallet transaction | Ed25519, 64-byte signature | FROST Ed25519 |
| Ethereum EOA transaction | Recoverable ECDSA/secp256k1, chain-specific signing hash and encoding | GG18 или CGGMP21 threshold ECDSA/secp256k1 |
| Ethereum smart account | Зависит от `validateUserOp` / ERC-1271 implementation | Может быть custom verifier; это не стандартный EOA и требует отдельной интеграции |
| Ethereum PoS validator | BLS12-381 signatures for validator duties | Отдельный threshold BLS protocol; не этот Ed25519/ECDSA модуль |
| Bitcoin legacy / SegWit ECDSA paths | ECDSA/secp256k1 | Threshold ECDSA |
| Bitcoin Taproot key-path | BIP-340 Schnorr/secp256k1 | FROST, адаптированный именно под BIP-340/Taproot |
| Generic API / document signing | Определяется контрактом потребителя | Ed25519/FROST часто проще, если verifier свободно выбирается |

Источники: [Solana transaction signatures](https://solana.com/developers/docs/core/transactions), [Ethereum accounts](https://ethereum.org/developers/docs/accounts/), [Ethereum PoS keys](https://ethereum.org/developers/docs/consensus-mechanisms/pos/keys/), [BIP-340](https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki), [BIP-341](https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki).

## 9. Сравнение для выбора

| Критерий | FROST Ed25519 | Threshold ECDSA/secp256k1 | FROST Schnorr/secp256k1 |
| --- | --- | --- | --- |
| Тип итоговой подписи | Ed25519-compatible EdDSA | ECDSA | Schnorr |
| Нативная совместимость | Solana и Ed25519 consumers | Ethereum EOA, Bitcoin ECDSA paths | Bitcoin Taproot только при BIP-340-compatible profile |
| Threshold protocol | FROST | GG18 / CGGMP21 и другие | FROST, но нужны chain-specific tweaks/encoding для BIP-340 |
| Signing rounds | 2; первый раунд можно precompute | Обычно больше; зависит от протокола/режима | 2 для FROST; Taproot adaptation отдельно |
| Тяжёлые компоненты | Group operations, hashes, one-time nonces | Paillier, ZK proofs, secure multiplication, pre-parameters | Group operations, hashes, one-time nonces |
| Сложность реализации и эксплуатации | Ниже из этих трёх вариантов | Наиболее высокая | Ниже ECDSA, но Taproot integration добавляет свои требования |
| Стандартный verifier | `crypto/ed25519` | ECDSA verifier / Ethereum recovery | BIP-340 verifier, если exact ciphersuite/encoding совпадают |
| Главный риск | Nonce lifecycle, DKG, отказ участника | Distributed nonce generation, Paillier/ZK, session binding, presign lifecycle | Nonce lifecycle, BIP-340/tweak correctness |

## 10. Что именно уже реализовано в нашем проекте

Проверено по текущему коду и `go.mod`:

- `github.com/bytemare/frost` — pinned pseudo-version `v0.0.0-20260616005703-316cadd937fd`;
- ciphersuite — `frost.Ed25519` / `ecc.Edwards25519Sha512`;
- threshold=2, maxSigners=2;
- `github.com/bytemare/dkg` — pinned pseudo-version `v0.0.0-20260615011009-183ce3f7e6d0`;
- DKG dependency описывает 2-round Pedersen DKG с ZK proofs, без trusted dealer;
- два participant процесса хранят локальные secret shares; Round-2 DKG package передаётся адресно между ними по mTLS;
- coordinator агрегирует signature shares и проверяет результат стандартным `crypto/ed25519`;
- `SigningRequest.SigningBytes()` включает session ID, operation ID, purpose, context и message в однозначный length-prefixed формат;
- публичный `pkg/mpc` возвращает публичные данные и подписи, а не secret shares.

**Важно при переносе параметров между библиотеками:** у `bytemare/dkg` threshold — минимальное число участников, необходимое для DKG/signing profile (в нашем случае 2 из 2). В README `bnb-chain/tss-lib` и `taurushq-io/multi-party-sig` параметр `threshold` описан как максимальное число потенциально скомпрометированных участников, поэтому для подписи требуется `threshold + 1` участников. Для 2-of-2 там обычно соответствует `threshold = 1`, а не `2`. Всегда сверять семантику конкретной версии API, иначе можно случайно настроить другой порог.

Это хорошо соответствует текущей SPEC: два участника, dealerless DKG, стандартная подпись, независимый verifier, отсутствие полного приватного ключа у coordinator.

### Что важно не перепутать в текущем коде

- Обычная Ed25519 детерминирована, но FROST Ed25519 — нет. Для FROST нужны свежие случайные nonce на каждый signing session.
- FROST DKG `session_id` входит не только в application transcript: локальный `bytemare/dkg` fork получает `dkgProofContext` через `NewParticipantWithContext`, а versioned length-prefixed context добавляется в Fiat–Shamir challenge вместе с ciphersuite, threshold, max signers и ordered roster. Unit tests проверяют, что proof проходит с тем же context и отклоняется с другим; integration test проверяет cross-session substitution до выдачи Round-2 secret package. Round-1 wire format не меняется.
- EOA CMP передаёт phase/session ID в `NewMultiHandler`; Taurus `round.NewSession` включает его в SSID/hash state вместе с protocol ID, group, party roster и threshold, используемым при proof verification. BNB GG18 требует fresh positive `SessionNonce`, смешанный в SSID для DKG proofs; lab nonce строится из независимых случайных вкладов обоих участников и phase. CMP cross-session и BNB nonce mismatch (DKG и signing) проверяются negative tests. Это лабораторная protocol binding, не независимый аудит или доказательство WAN identity/rollback guarantees.
- `SigningRequest.SigningBytes()` сейчас — собственный generic signing envelope проекта, а не signing payload конкретного блокчейна. Для Solana нужно подписывать точные сериализованные transaction message bytes; для Ethereum — точный chain-defined transaction signing hash (например, EIP-1559 typed transaction payload). Нельзя добавлять к этим байтам собственный префикс/session ID и ожидать, что сеть примет подпись. При blockchain-интеграции operation ID, purpose и локальную policy нужно аутентифицировать и проверять отдельно от chain-defined signing bytes; оба участника должны независимо убедиться, что подписывают именно разрешённую транзакцию.
- Текущий профиль — строго 2-of-2. При остановке, потере или отказе любого участника подпись невозможна. Это не баг FROST, а выбранная политика threshold.
- DKG dependency требует confidential/authenticated channels и предполагает, что участники корректно следуют протоколу; это отдельные требования от FROST signing channel.
- `make check`, race tests и demo подтверждают наблюдаемое поведение текущего стенда, но не доказывают криптографическую безопасность или production readiness.

Источники по зависимостям: [bytemare/dkg](https://github.com/bytemare/dkg), [bytemare/frost](https://github.com/bytemare/frost).

## 11. Рекомендация для нашего проекта

### Для текущего задания

Оставить **FROST Ed25519 + Pedersen DKG**. Причины:

1. SPEC не требует Ethereum EOA или ECDSA; она требует стандартную подпись, которую может проверить независимый verifier.
2. FROST Ed25519 удовлетворяет этому буквально: итог проходит стандартный Ed25519 verifier.
3. Это проще, чем threshold ECDSA, и позволяет сосредоточиться на ключевом учебном результате: DKG, изоляции shares, nonce lifecycle, session binding, mTLS, persistence, replay protection и audit.
4. Реализация уже существует и проходит текущие проверки; переписывать её на ECDSA без требования потребителя — необоснованный риск и лишняя сложность.

### Если целевой продукт — криптодепозитарий с Ethereum EOA

Тогда FROST Ed25519 не может быть основным signing backend для EOA. Следует сделать отдельный PoC threshold ECDSA/secp256k1 и сравнить GG18 и CGGMP21 на одинаковом сценарии 2-of-2: keygen, Ethereum address derivation, EIP-1559 transaction signing, `v/r/s` or recovery ID, low-s, restart, replay, failed/malicious participant, pre-signature lifecycle, performance and audit evidence.

### Если целевой продукт мультичейновый

Не выбирать один алгоритм «на всё». Разделить ключи и адаптеры:

- `frost-ed25519` — Ed25519 consumers / Solana;
- `threshold-ecdsa-secp256k1` — Ethereum EOA и ECDSA-based chains;
- `frost-bip340-secp256k1` — Bitcoin Taproot, только с BIP-340/Taproot-compatible implementation;
- `threshold-bls12-381` — отдельное направление, если действительно понадобится Ethereum validator signing.

Для каждого ключа неизменяемо хранить профиль: algorithm, ciphersuite, curve, threshold/participants, key ID, public-key encoding, signature encoding, hash/prehash rules, chain/domain, derivation rules, DKG protocol/version и допустимые purposes. Не позволять запросу клиента незаметно переключать ciphersuite или verifier. Не переиспользовать один secret key/share между разными схемами и сетями.

Общий API может иметь операции `GenerateKey`, `Sign`, `Verify` и `GetPublicKey`, но криптографические типы, state machine, DKG, nonce/pre-signature store и сериализация должны оставаться внутри конкретного backend. Не делать универсальный `[]byte` без строгого algorithm/profile binding.

## 12. Безопасность, регуляторика и HSM

- Ни Ed25519, ни ECDSA/secp256k1, ни FROST сами по себе не означают соответствие требованиям ФСБ, ФСТЭК, Банка России или сертификацию СКЗИ. Для регулируемого российского применения нужно отдельно определить нормативный режим, требуемые алгоритмы/сертификаты и допустимое оборудование. Если обязательны российские сертифицированные алгоритмы, может потребоваться отдельный профиль на ГОСТ, а не выбор между этими двумя иностранными схемами.
- Стандартный PKCS#11 `C_Sign` не гарантирует MPC: участнику нужно выполнять операции над secret shares и protocol nonces. Нужна проверка конкретного HSM/SDK и модели размещения долей.
- Два процесса на одном компьютере — логическое разделение, но не два независимых домена компрометации. Для custody нужны отдельные хосты/сегменты/идентичности и независимые каналы управления.
- Все перечисленные схемы основаны на классической криптографии на эллиптических кривых и не являются post-quantum.
- Независимый криптографический аудит должен проверять не только библиотеку, но и всю интеграцию: protocol state machine, transport, key storage, backup/restore, access policy, logging, nonce inventory, recovery и release provenance.

## 13. Источники

- [RFC 8032 — EdDSA / Ed25519](https://www.rfc-editor.org/rfc/rfc8032.html)
- [RFC 9591 — FROST](https://www.rfc-editor.org/rfc/rfc9591.html)
- [RFC 6979 — deterministic ECDSA nonce generation](https://www.rfc-editor.org/rfc/rfc6979.html)
- [bytemare/dkg](https://github.com/bytemare/dkg)
- [bytemare/frost](https://github.com/bytemare/frost)
- [bnb-chain/tss-lib](https://github.com/bnb-chain/tss-lib)
- [GHSA-h24c-6p6p-m3vx — Paillier modulus validation](https://github.com/advisories/GHSA-h24c-6p6p-m3vx)
- [CVE-2023-26556 — non-constant-time scalar multiplication](https://github.com/advisories/GHSA-3w84-4mjc-rjw7)
- [CVE-2023-26557 — non-constant-time big integer operations](https://advisories.gitlab.com/golang/github.com/bnb-chain/tss-lib/CVE-2023-26557/)
- [CVE-2022-47931 — hash collision issue](https://github.com/advisories/GHSA-cvcx-g7wh-x8rf)
- [Trail of Bits — narrow review of tss-lib remediation](https://www.threshold.network/blog/content/files/2023/09/Thesis-tss-lib-BitForge-Remediation-Summary-Report.pdf)
- [taurushq-io/multi-party-sig](https://github.com/taurushq-io/multi-party-sig)
- [CGGMP21 paper](https://eprint.iacr.org/2021/060)
- [Ethereum Accounts](https://ethereum.org/developers/docs/accounts/)
- [Ethereum PoS Keys](https://ethereum.org/developers/docs/consensus-mechanisms/pos/keys/)
- [Solana Wallets & Signatures](https://solana.com/developers/docs/core/wallets)
- [Bitcoin BIP-340](https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki)
- [Bitcoin BIP-341](https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki)
- [EIP-2](https://eips.ethereum.org/EIPS/eip-2)
- [EIP-155](https://eips.ethereum.org/EIPS/eip-155)
- [EIP-1559](https://eips.ethereum.org/EIPS/eip-1559)


## 13. Custody update — 26.12.2026

Исходный вывод о FROST справедлив для самостоятельного тестового задания, но новый приоритет для будущего Ethereum EOA custody — ECDSA/secp256k1. Не заменяем один алгоритм другим без отдельного backend. [EOA_SPEC.md](EOA_SPEC.md) определяет обязательную сравнительную проверку Taurus CMP и BNB GG18, EIP-1559 compatibility, independent sender recovery, protocol state lifecycle и security gates. Это изменение цели и требований, не результаты benchmark, audit или security approval.

## 14. Измерения EOA research lab — 26.12.2026

Изолированный lab `research/eoa` проверил обе библиотеки (BNB v4 и Taurus CMP) на dealerless DKG и стандартной EIP-1559 подписи. BNB v4 — lead дальнейшей инженерной оценки, не одобренный backend. Реальные метрики, точные зависимости, ограничения и security gate — в [EOA_RESEARCH_REPORT.md](EOA_RESEARCH_REPORT.md); отсутствие подтверждённого аудита конкретных версий и незакрытые EOA acceptance items не позволяют объявить C3 завершённым.
