---
title: Account Data
status: candidate
normative: true
stability: v1
updated: 2026-09-20
---

`ak.account_data.set` 的 payload 不接受 `updated_at`。写入意图的时间取已签外层创建时间。接纳结果的 `updated_at` 由 Station 产生，客户端不得用本地时间覆盖该值或替代版本比较。

参数化键逐个点号切分，参数槽非空且不得含点号。严格按 account-data-key-registry.json 的槽数、顺序及各族声明的类型、长度、编码校验。Typed-ID 槽内的冒号保留。derive_account_data_key 输入及隐私派生不变，不得直接写入明文 target_ref。

## 0. 规范语言

本文中的规范关键字（**MUST** / **SHOULD** / **MAY** 等）按 [normative-language.md](../conformance/normative-language.md) 解释；仅大写形式具规范约束力。

## 1. 范围与存储模型

六个 actor-private Event 的统一 owner、唯一键、value projection、CAS/merge、exact retry 与拒绝事务
合同见 [`actor-private-effects.md`](./actor-private-effects.md)；本章定义其中 Account Data 的领域规则。

本文是 principal/actor-private Account Data 的存储、寻址、加密与 key 派生单一真相源。标准 data type 与产品语义仍由消费方文档定义，并登记在 [`account-data-key-registry.json`](../../artifacts/registry/account-data-key-registry.json)。

账户私有数据 SHOULD 作为 encrypted account data 或 actor-private Event 保存。通常只有 holder 的受信任设备有权读写；Sync / Station 只存储闭合加密 envelope 或不透明 bytes，不解析明文。唯一的例外形态是 registry 中 `storage="plaintext_account_data"` 且 `writer_authorities` 含 `station_cas` 的条目：这类 current state 由服务端在投递流程中写入（例如 `ak.account.invite_delivery`、`ak.account.holder_quarantine`），其明文内容本就是服务端基础设施已持有的材料，服务端不因此获得任何超出其既有信任域的信息；客户端 MUST 按该条目的 `plaintext_schema` 校验后再使用。`holder_event` writer 通过 `ak.self.actor_private_events.command.submit.v1` 提交原签 `ak.account_data.set`。
每个值写入要求 key 的 `holder_self_operations` 包含 `put`，物理删除要求包含 `delete` 并满足 §5.3。
`expected_server_revision` 始终取自 signed Event payload。Station-CAS writer 只能从受限的内部投递事务携带同名字段。

接收站在 notify 投递事务内按固定锁序锁住 (holder, ak.account.invite_delivery)，读取最新 server_revision 与列表，重核接收策略、Consent、拒收名单与幂等记录。清过期、按 invite_id 去重替换并追加、按最旧 received_at 逐出至不超过 200 条，同交 server_revision + 1、account_data.station_cas 投影及去重记录。锁等待必须有界；超时或等效乐观 CAS 至多三次冲突耗尽时投递零写，禁止自旋或覆盖旧修订。一次码绑定、隔离与丢弃的固定时序和不透明响应保持不变。客户端整键 CAS 仍由本人解决冲突，服务端不得代合并。
创建一个从未写入的 key 使用 `expected_server_revision="0"`。该整数是 account-private `server_revision_cas`
的唯一名称，shared Realm current state 使用 `expected_commit_id: StreamCommitId`，二者不得互换、别名、双写或在验签后改名。

## 2. Namespace key 与不透明寻址（normative）

需要从私有对象引用、集合名、搜索索引 shard 或其它敏感输入派生 account-data key 片段时，producer MUST 使用同一 principal 的 `account_data_namespace_key`。该密钥属于 client-local `secret_storage/account_data_namespace/v1` 子域，并按 [`../identity/key-backup.md` §1.1 / §1.10](../identity/key-backup.md#11-备份内容) 进入备份与轮换；server、Directory、Search 与 relay MUST NOT 获得。

标准 primitive：

```text
derive_account_data_key(input) = base64url(HMAC-SHA256(account_data_namespace_key, input))
```

`input` MUST 是 canonical JSON、typed id 或消费方逐项定义的规范化 bytes。不同 principal 的 namespace key MUST 独立。轮换后，客户端 MUST 先用新 key 写入相应 encrypted value，确认新 key 的 CAS 已接受后，再 tombstone 旧 key。v1 不声称两个不同 account-data key 具备跨 key 原子性；若在两步之间崩溃，恢复客户端 MUST 以新 key 的 accepted revision 为依据重试旧 key tombstone，直到旧 key 不再持有 live value。过渡窗口内读取方 MUST 优先采用已验证的新 key，不得把双 key 状态解释为两个独立对象；也 MAY 保留有界只读迁移索引。

## 3. Value encryption（normative）

registry 中 `storage="encrypted_account_data"` 的 value MUST 使用 `ak.schema.account_data_encrypted_value.v1`，不得以摘要或固定字符串冒充 ciphertext。Envelope 使用 `ak.aead.xchacha20_poly1305.v1`，每次写入 MUST 生成新的 24-byte 随机 nonce。AEAD key 由同一 principal 的 32-byte account secret 通过 HKDF-SHA256 派生：

- salt = `arkret-account-data-value-hkdf-v1`
- info = `canonical_json({schema:"ak.schema.account_data_encrypted_value.v1",actor_id,account_data_key})`

account secret 属于 `secret_storage`，MUST 进入 key-backup / recovery lifecycle；不同 principal 与不同 `account_data_key` 的派生 key MUST 域隔离。

AEAD AAD 由终端重建。线上信封仅含 §3 所用 [闭合 schema](../../artifacts/schemas/account-data-encrypted-value.schema.json) 规定的六项，MUST NOT 携带 `aad`、`aad_digest` 或 `ciphertext_digest`。双方 MUST 仅使用 `RFC8785_JCS({actor_id, account_data_key, schema, version})` 的 UTF-8 字节作为 AAD。这四项构成 [encoding.md §10.2](../conformance/encoding.md) 的 **pre-encryption immutable header**，在加密前全部固定。

- `actor_id` 取已认证读写上下文中数据归属者的完整结构化 [ActorId](../../artifacts/schemas/common-ids.schema.json#/$defs/actor_id)，不得使用裸 DID 或 `account_id` 字符串。
- `account_data_key` 取同一上下文的完整存储键。写入前按所属键规则规范化参数、执行所需派生并组键，所得字符串即 `ak.account_data.set` 的 `key`。读取时须核对请求与响应的归属及完整键。双方 MUST 先按 [键登记表](../../artifacts/registry/account-data-key-registry.json) 验证唯一匹配模式及全部参数，再将同一个完整键原样用于 HKDF 与 AAD，不得二次规范化或用模式串替代。HKDF `info` 和 AAD 的成员名均固定为 `account_data_key`，不得写成 `key`。
- `schema` 和 `version` 在加密前分别固定为字符串 `ak.schema.account_data_encrypted_value.v1` 与 `1.0`，解密时从通过闭合校验的信封取得。

`key_ref` MUST 是底层 32 字节 CSPRNG `mls_account_secret` 的稳定核心秘密承诺，编码为 `sha256:` 加 64 位小写 hex。令 `S` 为该秘密，`K_commit = HKDF-SHA256(salt="arkret-core-secret-commitment-v1", ikm=S, info="ak.key_ref.secret_storage.mls_account_secret.v1", L=32)`，`key_ref = "sha256:" || lowerhex(SHA-256(K_commit))`。该引用与逐字段 AEAD 密钥派生独立，同一 S 的所有存储键使用相同引用。

Consumer MUST 在调用解密原语前核对已经认证的外层完整 ActorId、完整存储键与请求、注册键及存储类别。在 AEAD open 前验证闭合六字段 schema、版本、`aead_profile`、`key_ref` 命中并重算本地已验证的核心秘密代次、规范 Base64URL、24-byte `nonce` 和至少含 16-byte 认证标签的 `ciphertext`。同一 S 下错绑实际密文的上下文由逐键 HKDF 和 AAD 在 AEAD 认证阶段拒绝。认证标签校验失败 MUST 立即终止，不得改变上下文、换钥试解、输出明文或覆盖本地已验证状态。Server MAY 验证信封元数据，但 MUST NOT 获得 account secret、派生 key、AEAD 结果或明文。互操作正反例见 [Account Data CAS 夹具](../../artifacts/fixtures/account-data-cas-convergence-fixture.json) 的 `encrypted_value_kat`，其中固定密钥和 nonce 仅用于测试。

## 4. 文档放置规则

**加密值的结构分派（normative）**。持有者按完整存储键及参数匹配唯一的 `key_pattern`，将 `encrypted_value_schema` 解析为 artifacts 下的文件与可选 `#/$defs/<name>`。两者必须精确命中一个 active schema 登记，且其 `consumer_binding.kind=account_data_plaintext`、`selector` 等于原模式。先加载完整文档，再在该文档上下文中解析片段及其引用。禁止退回共享根、试探其它分支或套用写命令。缺少索引的旧键仍遵守领域合同，不接受任意明文。

首次写入、每次 CAS 重试合并后的最终值均须在加密前验证，读取须在 AEAD 验证解密后、合并或应用前执行相同检查。另核原键参数、身份与派生规则，失败不写入、不应用。物理删除无明文值。Station 和中继不取得明文或密钥，写权、AAD 和版本比较不变。

新的 principal/actor-private data type：基础存储、namespace derivation、value encryption 与 merge primitive 归本文；字段语义放在最接近功能域的消费方文档；机器索引统一写 `account-data-key-registry.json`。消费方 MUST 引用本文，不得重新定义 namespace key、HKDF/AAD transcript、默认存储边界或 §5 的并发写入契约。

## 5. 并发写入与收敛契约（normative）

服务端只看到不透明密文，因此它 MUST NOT 执行任何领域 merge。跨设备收敛由**服务端强制的 compare-and-set**加上**客户端在明文上的领域规则**共同完成。

### 5.1 Revision register

每个 `(actor_id, account_data_key)` 是一个 whole-value register，带一个单调非负整数 `revision`。账号数据、设备推送路由与 Agent 参与选择的 `server_revision_cas` 使用相同的线型。JSON 中 `expected_server_revision`、`current_revision` 和对应的 `revision` 均为 `nonnegative_int64_decimal` 规范十进制字符串，拒绝 JSON 数字、符号和多余前导零。比较与加一按整数执行。接受的修订从 `"1"` 开始，达到 `"9223372036854775807"` 后仍可读和精确重放，禁止继续递增或回绕。

- `revision = 0` 表示该 key 从未被写入。
- 每次被接受的写入（包括 tombstone 写入）存储 `expected_server_revision + 1`。
- `revision` 是**高水位**：MUST NOT 回退。即使 tombstone 已被 GC，服务端仍 MUST 保留该 key 的最后 `revision`。

`holder_event` writer 的 `ak.account_data.set` payload MUST 携带 `expected_server_revision`。只有 registry row 的 `holder_self_operations` 显式包含相应操作时，`ak.self.actor_private_events.command.submit.v1` 才可承载该 key 对应的 signed `ak.account_data.set` Event，`expected_server_revision` 因此始终取自该 Event 的 payload，没有并行的 query 参数入口。`station_cas` writer 从其受限内部投递事务携带同名 `expected_server_revision`，不得构造 holder Event，也不得经 self PUT/DELETE surface 暴露为客户端可写。创建一个从未写入的 key 使用 `expected_server_revision="0"`。该整数是 account-private `server_revision_cas` 的唯一名称；shared Realm current state 的 `expected_commit_id: StreamCommitId` 是另一合同，二者不得互换、别名、双写或在验签后改名。

服务端 MUST 先按 [actor-private-effects.md §2](actor-private-effects.md#2-共同事务规则) 与 canonical `exact_retry` 合同处理已接受 Event 的精确重试：相同 Event ID 与相同 canonical Event bytes MUST 返回首次保存的 revision 和 outcome，MUST NOT 重写当前值、推进 revision 或重复 fanout；即使另一设备已接受后继写入，也不得把旧 outcome 重新应用到当前值。未命中该已接受 Event outcome 的新写入，MUST 在同一 key 上原子地比较并写入：`expected_server_revision` 不等于当前 `revision` 时 MUST 以 `cas_conflict` 拒绝，MUST NOT 存储任何内容、MUST NOT 推进 `revision`，也 MUST NOT 向其它设备 fanout。因此携带过期 revision 的不同 Event 必然失败；旧 Event 的精确重试只返回原 outcome，不会把 key 整体退回旧值。

### 5.2 冲突响应与客户端重试

`cas_conflict` 与 `resource.get` 的 `not_found` MUST 使用闭合的 Problem 扩展片段
[`account-data-operations.schema.json#/$defs/account_data_revision_problem_extensions`](../../artifacts/schemas/account-data-operations.schema.json)：字段平铺于 RFC 9457 Problem 的顶层扩展成员，不增加 details 包装。至少包含 `account_data_key` 与 `current_revision`；当前持有存储值（包括加密的 `value_tombstone`）时 MUST 附带 `current_entry`，使客户端无需第二次往返即可解密、合并并发出**恰好一次**新的 CAS 写。仅 key 未设置或处于物理删除的存储墓碑时 MUST 省略 `current_entry`，`current_revision` 仍然权威。

客户端重试循环 MUST 是：读取当前 `(revision, content)` → 解密 → 按该 data type 的领域规则（例如 HLC last-writer-wins、delete-wins、集合并）在明文上合并 → 用 `expected_server_revision = current_revision` 重新加密写回。领域规则因此运行在客户端，而不是被伪装成服务端能力。

### 5.3 删除与不可复活终态

`deletion_mode` 由 registry row 声明：

- `physical_delete`：提交带 `tombstone: true` 的 `ak.account_data.set` 写入一个有版本的 tombstone，`revision` 推进；`resource.get` 返回 `not_found` 并在 Problem 的顶层扩展成员中给出 `current_revision`。服务端 MAY 在不短于 `account_data_tombstone_retention_ms`（见 [`../conformance/scalability-constraints.md` §7](../conformance/scalability-constraints.md)）后 GC tombstone 元数据，但 MUST 永久保留 `revision` 高水位。该 key 之后 MAY 被重新创建：调用方以 `expected_server_revision = current_revision` 写入即可。
- `value_tombstone`：删除态本身是一个通过 `ak.account_data.set` 写入的 value（例如 `status="deleted"`）。这类 key MUST 拒绝带 `tombstone: true` 的物理删除，因为其领域要求删除是**不可复活的终态**，必须在 tombstone GC 之后仍然可被任何设备观察到。

### 5.4 登记要求

`account-data-key-registry.json` 的每一行 MUST 声明 `writer_authorities`、`holder_self_operations` 与 `deletion_mode`。`writer_authorities` 的 v1 闭集是 `holder_event | station_cas`；一行允许多个 authority 时必须逐项列出。`holder_self_operations` 的闭集是 `put | delete`，空数组禁止所有 holder 写入，权限以登记的数组为准。`station_cas` MUST 配 `storage="plaintext_account_data"`、非空 `plaintext_schema`，其 `write_event_kinds` 必须为空；`holder_event` MUST 显式列出非空 `write_event_kinds`。v1 的 merge primitive 恒为 `server_revision_cas`。引入任何无协调 merge primitive MUST 通过 registry 版本化重新引入机读分支，并同时登记比较 transcript、tombstone 规则与 active conformance vector；MUST NOT 使用"CAS/LWW"一类不指定比较键与冲突返回的模糊表述。

可执行覆盖见 [`../conformance/conformance-vectors.md` §5.10](../conformance/conformance-vectors.md) 的 `ak.vector.account_data.cas_convergence.v1`。

### 5.5 Station-CAS 同步投影（normative）

registry 中 `writer_authorities` 含 `station_cas` 的 row 必须进入 `ak.self.account.stream.subscribe.v1` 顶层 `account_data.station_cas`。服务端 MUST 在 accepted CAS 写入的同一事务中推进 per-exact-AccountId 投影位置并保存可重放的 upsert 或 remove；replay cursor 覆盖该位置。initial sync 省略 `after` 且 `catchup_requested=true` 时，服务端 MUST 以 client-sync §2.3 的分段 baseline 覆盖 registry 当前全部 holder-readable Station-CAS live row（允许为空），仅 completed_channels 声明 station_cas 完成后执行完整集合协调，不得由 filter 截断。带 `after` 的 catch-up 返回 cursor 之后各 key 的最终 revision，允许同 key 窗口内合并，但不得改变最终状态。

upsert 必须复用 `account_data_entry`；remove 必须显式携带 key、revision 与更新时间。客户端 MUST 按 key 单调应用 revision：较高 revision 替换，较低 revision 拒绝；同 revision 只有 canonical 内容/删除态完全相同时才是幂等 replay，否则为同步冲突并 fail closed。frame payload、各 key revision 与 cursor 必须在同一本地事务提交。

Station MUST 将增量记录保留至少 `max(cursor_ttl, account_data_tombstone_retention_ms)`；无法从有效 `after` 连续恢复时只能返回 `dropped` / `resync_required`。`ak.self.account_data.read.list.v1` 与 `.resource.get.v1` 是同一权威 register 的诊断/定点恢复面；to-device `ak.account_data.update` 是低延迟加速，不得替代 subscribe baseline、cursor-covered delta 或 list/get。
