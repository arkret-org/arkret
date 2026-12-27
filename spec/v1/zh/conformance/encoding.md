---
title: Encoding, IDs, Hashes, and Signatures
status: candidate
normative: true
stability: v1
updated: 2026-09-25
sidebar:
  label: Encoding & IDs
---

# 编码、标识、摘要与签名

规范关键字按[规范语言](./normative-language.md)解释。本页只定义仍进入 v1 wire 的基础规则；Event
接纳和逐 stream 提交规则见[治理提交日志](../sync/authority-commit-log.md)。

## 1. 适用范围

Canonical encoding 用于 Event ID、StreamCommit ID、authority handoff、snapshot、detached proof 和
幂等摘要。实现不得在签名或内容寻址边界使用平台默认 JSON 序列化。

## 2. Canonical JSON

接收方 MUST 在建立映射前逐层拒绝解转义后同名的成员，拒绝名称和值中的孤立高、低代理项。合法代理对解为对应标量，禁止替换错误字符或静默归一化。按 RFC 8785 §3.2 对每层未转义名称按无符号 UTF-16 代码单元字典序排序，递归处理数组元素而保持数组顺序。

Canonical JSON MUST 使用 UTF-8、无 BOM、无无意义空白、拒绝重复 key，并按 RFC 8785 等价规则排序
object key。Arkret v1 wire 只允许 JSON integer；小数用整数与显式 scale 表达。整数必须位于 JSON safe
integer 范围（-9007199254740991..9007199254740991）。逻辑 uint64 与非负完整 int64 MUST
使用 `decimal-integers.schema.json` 的 `uint64_decimal`／`nonnegative_int64_decimal`，在 JSON 中为
规范十进制字符串：分别为 0..18446744073709551615 与 0..9223372036854775807，禁止正号、前导零、
指数、空白、舍入或 number/string 双表示。字段的正下界／较小上界继续叠加；同一逻辑值在 CBOR
中按其原 uint64 合同保持原生整数，不把 JSON 表示误套入 CBOR。签名、JCS、摘要与 KAT MUST
使用实际 JSON 字符串原值，禁止先转浮点数。递增必须 checked_add，耗尽拒绝写入，不回绕、饱和或
重置。Agent participation 处于最大 int64 version 时 MUST 省略 next_replace_input，不能发布不可能
执行的下一次写入；替换请求的 `expected_server_revision` 最大为 9223372036854775806。绝对时刻固定为 UTC 毫秒形式 `YYYY-MM-DDTHH:MM:SS.sssZ`，验证方不得先宽松解析再正规化。

Schema 中的 `additionalProperties: false`、closed union discriminator 和 required 字段均在 canonicalize
之前验证。未知 critical 字段必须拒绝；`x_` extension 只在所属 schema 明确允许时存在。

### 2.1.1 Optional nullable 字段的 presence 语义

JSON Schema 同时允许 property 省略和显式 `null`，只表示两种 wire spelling 都合法，并不自动创造
两套业务状态。为避免每个 SDK 为普通 projection、期限或可选附件复制三态状态机，v1 使用以下闭合
规则：

- optional + nullable 且没有 `default` 的 property，默认把 absent 与显式 `null` 归一为同一个空值；
  canonical producer MUST 省略该 property，receiver MUST 接受并按同一语义处理两种输入。
- 若该 property 在适用的 `if/then`、`oneOf` 或其它分支中被 `required`，则分支要求优先：missing
  是 schema violation，显式 `null` 才是该分支的空值。SDK 可以用判别 enum 表达分支，但不得让普通
  `Option<T>` 绕过入站 Draft 2020-12 校验。
- 只有 property 明确声明 `"x-arkret-presence-semantics": "distinct"`，且正文逐项定义 absent、null、
  value 三者效果时，三种 wire 状态才具有不同业务语义。producer/receiver 的类型系统此时 MUST 使用
  `Missing | Null | Value(T)` 等价表示，禁止用二态 optional 折叠。
- 不得仅因字段名称包含 `expected`、`state`、`proof` 或 `ref` 就推断三态；安全关键 CAS 若确需
  omission 表示"无断言"，必须显式使用上述扩展并提供三种正向与交叉负向 vector。

未登记字段不使用 `distinct` 规则。

### 2.1.2 全闭合 Schema 与 `v1.0.0` 发布后不可变符号演进契约（normative）

- **`v1.0.0` 发布前唯一版本纪律**：在 `v1.0.0` 正式冻结前，全协议目录符号与 canonical JSON Schema 唯一锁定于 `.v1` 代际，禁止引入更高版本后缀符号、兼容过渡分支或双版本并存路径。
- **全协议永久闭合（`additionalProperties: false`）**：从签名原像与状态载体（`Event`、`StreamCommit`、`RealmStateSnapshot`、`CurrentState`、独立 proof／receipt）、写入请求体（`*RequestBody`）到全部只读 HTTP 响应对象（`*View`、`*Page`、`*ResponseBody`），除显式登记的开放键值槽（如受控扩展 `metadata.fields` 与外部 RFC 9457 `Problem` 顶层扩展成员）外，所有对象在 `v1.0.0` 发布后亦 **MUST** 永久保持 `additionalProperties: false` 严格闭合，禁止对任何已发布的 `.v1` 对象采取“原地静默追加可选字段、客户端宽松忽略未知成员”的演进方式。这样可确保静态强类型反序列化（如 `deny_unknown_fields`）与内嵌已签名原件或 `next_*_input` 回传模板的 RFC 8785 JCS 字节在任意语言 SDK 间始终一致，绝不因静默丢弃未知字段导致重算摘要或验签分裂。
- **已发布 `.v1` 符号的不可变冻结与显式协商扩展**：一旦 `v1.0.0` 正式发布，每一个已发布的 `.v1` 目录符号（`schema`、`event_kind`、`operation`、`operation_bundle`、`profile`）的成员集合、必填性、闭合枚举与语义均永久不可变。`v1.0.0` 之后在同一 `protocol_version="1.0"` 代际内引入增量能力或扩展读取视图时，**MUST** 注册新的独立版本化目录符号并挂载在新的可选 `operation_bundle` / `profile` 下，由客户端与对端 Station 通过 `ServiceDescribe`（`supported_operation_bundles`、`supported_profiles`）及目标 Realm `schema_refs` 显式发现与协商；向未通告对应新符号的对端或未激活对应 schema 的 Realm 发送新请求／事件时，接收方 **MUST** 按未知能力失败关闭（返回 `unsupported_feature`、`unsupported_event_kind` 或未绑定路由 `404`），不得静默降级或裁剪字段。

### 2.2 String profile 与 Unicode

字符串继续由 `string-profile-registry.json` 中的领域 profile 约束；对象签名和 ID 计算使用通过 schema 验证的原值。

#### 2.2.1 网络标识与 IDNA

DID、URI、域名、email 和电话号码仍使用各自的外部 profile，不得使用通用大小写折叠改写签名字节。

## 3. Digest suite

Event、Event-derived object、Realm 与 StreamCommit identity 固定 current-v1 JCS + SHA-256，不由 Realm
genesis 的字段选择。Blob 内容寻址可使用 owning schema 允许的 active suite，并由 typed Blob ref 显式
携带；内容摘要写作 registry 定义的 suite-tagged digest，不同 suite 的摘要不能比较为相等。
Event、StreamCommit、handoff 与 snapshot 的 ID 都从各自 canonical body
计算，验证方 MUST 从 ID 恢复 suite 并重算。

### 3.1 内容寻址预映射

先验证 closed schema，再移除对象自身 ID 和签名字段，最后对 canonical JSON 求摘要。

预映射内**不得承诺 Event 标识**：自身标识与同一原子单元内的兄弟标识都会让摘要的原像包含该摘要自身的函数，按构造不可满足。唯一允许的两类例外是 envelope omission 与 forward declaration，且必须逐条登记在
[`tools/data/registries/preimage-identity-exemption-registry.json`](../../../../tools/data/registries/preimage-identity-exemption-registry.json)。**封闭例外清单**：下表是该 registry 的封闭列表投影，两侧 MUST 同批更新：

本规则的机器管辖面是 `event-envelope.schema.json#` 根与
`event-kind-registry.json` 全部 `payload_schema_ref` 的 JSON Pointer 级 `$ref` 传递闭包；
沿 `$ref` 只进入实际目标，不遍历文档根下未被引用的 `$defs`／`definitions` 兄弟。
闭包内 Event 标识候选属性 MUST 以封闭的 `x-arkret-preimage-commitment` 声明承诺方向，
描述文字不参与裁决。闭包外对象不受本规则管辖；若其描述声称某字段进入 Event 原像，
则必须由该对象的专门门禁证明这项结构事实，不能借 §3.1 的例外表取得许可。

| exemption_id | kind | 说明 |
| --- | --- | --- |
| `ak.exemption.preimage_identity.realm_genesis.v1` | envelope_omission | `ak.realm.create` 的 envelope `realm_id`、`scope_ref.realm_id` 与 create payload object id 都不进入原像；接收方从已接受的 `event_id` 正向派生 `realm_id`。 |
| `ak.exemption.preimage_identity.agent_provision_principal_control_realm_id.v1` | forward_declaration | 主人先在本地冻结 Agent PCR `ak.realm.create` 原像并算出 `principal_control_realm_id = retype(genesis event_id)`，再签署 `ak.agent.provision`；genesis 原像不含 provision 的任何标识、引用或摘要，依赖严格单向，两者仅允许经专用 `ak.self.agent.command.provision.v1` 在单次同站事务内共同验证提交，禁止经通用 `events.command.submit` 批次绕过控制人核验。 |

机器 fixture 声明的派生结论 MUST 以本节的原像与摘要规则被重算，而不是与输入并列书写；
证据形态与封闭的关系词表由 `ak.vector.encoding.derived_relation_evidence.v1` 承载。

### 3.2 Suite-tagged digest

具体 suite 由 owning domain 的规范与 typed ID／ref 唯一决定；实现不得尝试多种 suite 后择一通过。

### 3.3 Stream 链接与 Commit ID 承诺

每条 Realm 或 Sidecar stream 的完整性由 `StreamCommit.previous_commit_id` 与 `stream_position` 的链接
承诺给出：位置从 0 起在本 stream 内连续递增，每个 Commit 指向本 stream 的上一个 Commit。**区分内容地址与原签摘要**：`commit_id` 是对闭合 `StreamCommit` 正文**排除 `commit_id` 与 `signature` 自身后**的 canonical 摘要（`ak:stream_commit:<44-char-base64url-no-pad>`），承诺 Event ID、stream、位置、前驱、authority generation 与权威引用，**不承诺** `signature` 字节（更换签名字节不改变 `commit_id`，而原签覆盖该核心摘要与签名信封）。验证方据此先验证 closed schema 与规范编码，从 typed ID 恢复 suite 并重算无自身 ID 与签名的核心摘要，再独立验证 `signature` 与流链接。

对 `EventEnvelope` 的 `producer_proof`，线路形式省略可由 `event_id` 唯一还原的重复 `event_digest`：验证方先核对封闭 Event、规范编码、33 字节 suite-tagged token 与固定 `0x01` 前缀，重算不含 `event_id` 与 `producer_proof` 的正文摘要并比对后，再将带 suite 的摘要注入原签名 binding 验签（不得从未核 ID 直接信任正文；完整已签 Event 的 JCS 随之变化，入群许可、审批、转发、证据与幂等摘要须基于新完整原件重算，禁止恢复旧线路成员后再算摘要）。

仅 `StreamCommit`、`RealmStateSnapshot` 及合法 `RealmAuthorityHandoff` 的新旧两签这四个域统一使用重算并验证的无自身 ID、无本对象签名的核心摘要（由完整类型化 ID 唯一确定算法与摘要），签名信封继续承诺域、算法、方法、时间与该摘要，禁止双算法猜测。所有 [detached object 签名](../../artifacts/schemas/detached-object-signature.schema.json) 的线路对象均只携带 `verification_method`、`created_at`、`signature`。验证方按宿主确定 `context`，以 `Ed25519` 为 `signature_algorithm`，按各域规定的唯一投影或接受转录重建 `signed_digest`。其它域不得据此删除自身的 ID。

**原生签名封套（normative）**：Arkret 自有证明 MUST 使用 `Ed25519(UTF8(domain_tag || "\n") || RFC8785_JCS(unsigned))`。域标签由注册表按对象族指定，必须匹配 `^[a-z0-9._-]+$`。分隔符是单字节 LF。unsigned 是该族登记的无签名对象或绑定对象，保留所有已登记的上下文、签发者、目标与时刻。不得用请求方指定的域覆盖登记域。

线路仅允许必填的 `signature`，编码为 64 字节签名的 86 字符无填充 Base64URL，末位约束见 schema。先检查载体与长度，再检查算法、密钥用途、签名。拒绝缺域、重复域、错误分隔符和未登记的载体。RFC 9449 DPoP、RFC 9421 HTTP 消息签名、RFC 9420 MLS 与 did:webvh Data Integrity 仅在各自原生载体内按外部标准处理。

验签前必须验证公钥编码规范、主子群及非小阶条件，并校验签名标量规范性。

首次登记、换钥、独立解析或恢复原生证明依据时，MUST 在授权、安装和写入前以经验证的实现核实实际签名公钥资格。平台不足须由 SDK 补足，否则关闭能力。静态结果只可按算法、规范公钥字节及验证规则本地复用，未命中重验，不作线上凭据。每次仍须核对用途、授权实例、域和原签，历史按原任期、原方法和原件验证，禁止用当前钥补证。提前检查不改变五步顺序，仅结构违规属第一步，用途和资格均失败报第四步，仅资格失败报第五步。无签名登记不套用此序列。

| 入口 | 必核依据和失败边界 |
| --- | --- |
| Station 的 service_to_service 与 Commit、快照、交接、回执 | 分别按用途核请求方法和原签，传输不授予代签权。请求认证失败按认证合同拒绝，历史证据不足不得推进可信头。 |
| 受管 Bot／桥接设备 | 受管授权、applet_managed_device、Event 和 MLS 叶须绑定同一授权实例，白名单不授予会话或服务权限。 |
| realm_actor_direct | 按接纳的控制关系、控制钥及登记私有命令核对，控制流另验原签，不得代签设备业务。 |
| 自有 Agent | 运行钥授权、会话签发和刷新、Event、MLS 叶分别绑定完整 Agent、授权事件与方法。认证站和治理站依登记证据独立验证，禁止跨库或新增私有查询。 |
| Principal／Organization | 登记、轮换、审批、组织创世和当前控制逐项核方法、主体和适用时间切面，解析成功不授予权限。 |
| 设备与恢复叶 | 设备登记、KeyPackage 发布和领取、Add、换叶、恢复 External Commit 及 Event 验相同端点授权下的实际长期设备钥。即使未经领包也须在入树前核验。会话钥独立，禁止互代，仍须完成 MLS 自身验证。 |

未通过时不得登记、替换、发放、入树或接纳。HTTP 沿用操作登记的认证、授权、不可枚举和错误披露顺序，必要证明无效依通用 `signature_invalid`，不得直返离线码、泄露公钥资格细因或以此覆盖专用错误。离线解析或历史验证失败不产生可信状态。

跨 stream 的协调只经由已提交引用与显式补偿 Event：不存在共享 root、共享 position，也不存在隐含的跨 stream
原子提交。Realm 与每个 Sidecar 各自独立，两条 stream 的位置之间没有可比较关系。

### 3.4 Canonical 展示顺序（normative）

Event digest 只是 producer 可控内容的摘要：producer 要击败一个已知随机 digest，期望约两次尝试。因此本节
定义的顺序只提供**跨实现确定性**，不提供中立、公平或不可操纵的 winner。

- 比较输入是 §5 的 canonical event digest（移除 `event_id` 与 `producer_proof` 后的 canonical Event body
  摘要）。digest preimage MUST 逐字使用该 canonical body，实现不得额外加入或移除业务字段。
- 比较对象是**解码后的 digest octets**，按 unsigned lexicographic order 升序。octets 完全相同而 suite 不同时，
  以 canonical suite id 的 UTF-8 unsigned bytewise 升序作第二键。实现 MUST NOT 直接比较 `<suite>:<hex>` 或
  base64url wire string——字符串顺序与 octet 顺序可以相反。

  **第二键的适用范围（说明性）**：§3 规定 Realm genesis 固定该 Realm 的 active digest suite，因此在**单个
  Realm 内部**这个第二键不可达。它只在把多个 Realm 的候选聚合到同一个展示面时才可能触发——跨 Realm 的
  统一时间线或审计列表——那时两个候选可以来自不同 suite。实现 MUST NOT 因为 Realm 内不可达就省略该第二键。
- 两个不同 canonical preimage 得到同一 suite、同一 octets 的 typed digest 是 collision，MUST fail closed，
  MUST NOT 回退到 `event_id`、`created_at`、到达顺序或实现私有 ID 补全顺序。canonical preimage 逐字相同、
  只有 `producer_proof` 不同的两个输入 MUST NOT 被报成 collision。

该顺序只允许用于 canonical set 序列化、审计列表与 timeline/展示的稳定排列，并且全部候选 MUST 保持完整可见。
**本节只定义一个 comparator，不是任何展示面的默认序**：这是 scope restriction（允许用在哪里），不是
「timeline 必须用此序」的义务。跨流展示序的唯一定义点是
[`../sync/client-sync.md` §6](../sync/client-sync.md)——同流按 `stream_position`，跨流无 protocol 序。
它 MUST NOT 决定授权、admission、finality、`stream_position`、`previous_commit_id` 或任何不可逆副作用，也
MUST NOT 从互斥候选中选出唯一 winner。需要单值语义的领域 MUST 使用已登记的 `expected_commit_id` compare-and-set
或该领域自己的 validator，不得把本节 comparator 包装成领域规则重新引入 winner。

Conformance 入口是 `ak.vector.encoding.canonical_event_tie_break.v1`（见
[`conformance-vectors.md` §3.7](./conformance-vectors.md)）。

## 4. Typed ID 与引用

Typed ID 的前缀、payload pattern、是否内容寻址只由
[`id-kind-registry.json`](../../artifacts/registry/id-kind-registry.json)决定。接收方必须拒绝未登记前缀、非法
payload、错误 suite 和大小写变体。

`ak:event:`、`ak:stream_commit:`、`ak:realm_authority_handoff:` 与 `ak:realm_snapshot:` 是内容寻址对象。
对象自身主键使用 `*_id`；指向既有不可变对象使用 `*_ref`。同一对象不得同时携内容寻址引用及可从该引用
恢复的 sibling digest。

### 4.0 Typed ID 通用规则

Typed ID 必须通过 `id-kind-registry.json` 登记的唯一 grammar 和 authority 分类。

#### 4.0.1 引用验证

`*_ref` 必须先验证类型前缀，再在调用者获权的 stream 中解析，不得跨 Sidecar 探测。

### 4.1 生产者分配的 ID

生产者分配 ID 必须在对应 producer proof 的签名投影内，治理 Station 不得代换。

### 4.2 服务分配的 ID

服务分配 ID 仅用于 registry 明确指定的非内容寻址对象，并受幂等索引约束。

### 4.3 定长无填充 Base64URL 载体的尾比特对齐与两层验收（normative）

Arkret v1 中定长无填充 Base64URL 字符串的末位字符集合完全由底层原始字节长度 $N \bmod 3$ 的比特对齐关系唯一决定，实现 **MUST** 严格按字节长度类别区分词法校验与内容校验，禁止跨长度类别混用末位字符白名单：

| 原始字节长度类别 | 典型协议载体 | Base64URL 字符数 | 比特对齐与尾填充位 | 末位字符词法约束 |
| --- | --- | --- | --- | --- |
| $N \equiv 0 \pmod{3}$（`33` octets） | `suite_tagged_full_digest` 与全部 `event_derived` 对象 ID（`ak:event:`、`ak:stream_commit:`、`ak:realm:`、`ak:space:`、`ak:strand:`、`ak:message:`、`ak:call:`、`ak:blob:`、`ak:signer_evidence:`、`ak:endpoint_bundle:`、`ak:account_status_record:`、`ak:realm_snapshot:`、`ak:realm_authority_handoff:` 等：`1-byte suite_wire_code \|\| 32-byte digest`） | `44` chars | $33 \times 8 = 44 \times 6 = 264$ bits，**`0` 个尾填充比特** | 第 44 个字符完整编码 `bytes[32] & 0x3f` 的真实摘要低 6 位，全部 **64 个** Base64URL 字符 `[A-Za-z0-9_-]` 在词法／解码层均合法；**MUST NOT** 套用 16 字符或 4 字符末位白名单 |
| $N \equiv 2 \pmod{3}$（`32` octets） | 原始 32 字节二进制载荷（共享定义 [`string-profiles.schema.json#/$defs/base64url_32_bytes`](../../artifacts/schemas/string-profiles.schema.json)，如 `session_grant_secret`、`content_key`、`content_key_salt`、`genesis_salt`、`mls_group_id`、`dpop_jkt`／`cnf_jkt`、`push_target_id` 载荷、裸 Ed25519/X25519 32 字节公钥等） | `43` chars | $32 \times 8 = 256 < 43 \times 6 = 258$ bits，末 sextet 低 **2 位**填充比特 **MUST** 为 `00` | 第 43 个字符闭合为 **16 字符集** `[AEIMQUYcgkosw048]`（`^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$`），拒绝非零填充位产生同字节别名 |
| $N \equiv 1 \pmod{3}$（`64` / `19` / `16` octets） | 原始 64 字节 Ed25519 签名（`86` chars，`#/$defs/ed25519_signature`）、19 字节 STREAM `nonce_prefix`（`26` chars，`#/$defs/base64url_19_bytes`）与 16 字节 KDF `salt`（`22` chars，`#/$defs/base64url_16_bytes`） | `86` / `26` / `22` chars | $64 \times 8 = 512 < 86 \times 6 = 516$ bits；$19 \times 8 = 152 < 26 \times 6 = 156$ bits；$16 \times 8 = 128 < 22 \times 6 = 132$ bits，末 sextet 低 **4 位**填充比特 **MUST** 为 `0000` | 末位字符闭合为 **4 字符集** `[AQgw]`，拒绝非零填充位产生同字节别名 |

全部 JSON Schema 定长无填充 Base64URL 字段 **MUST** 统一 `$ref` `string-profiles.schema.json` 中的上述四个共享定义，禁止在各业务 Schema 内手写宽松的 `[A-Za-z0-9_-]{22|26|43|86}$`。此外，34 字节 X25519 公钥 multicodec（`0xec 0x01` + 32-byte raw key，首字节 `0xec > 0` 无前导零字节）的 Base58BTC multikey 编码固定为精确 48 字符 `^z6LS[1-9A-HJ-NP-Za-km-z]{44}$`，解码后长度非 34 octets 或前缀非 `0xec01` 均在词法／解码层拒绝。

对 33 字节 `suite_tagged_full_digest` / `event_derived` 类型化标识符，接收方 **MUST** 按以下两层职责分离执行校验：

1. **第一层（词法与首字节头部准入，Schema／Decoder 层）**：校验精确 `ak:<kind>:` 前缀与 44 字符 `[A-Za-z0-9_-]{44}` 载荷（拒绝任何 `=` 填充或长度偏差）、解码得到恰好 33 octets 且满足规范往返 `base64url_no_pad(decode(token)) == token`、首字节保留高半字节 `bytes[0] >> 4 == 0`（因此第 1 个字符必然落在 `[A-D]` 内，例如 `0x01` SHA-256 对应 `'A'` 打头，`0x02` BLAKE3 对应 `'A'` 打头），且低半字节 `suite_wire_code = bytes[0] & 0x0f` 属于该 `<kind>` 在 `id-kind-registry.json` 中允许的 active suite 集合（拒绝 `0x00`、未登记代码或该 `<kind>` 禁用的 suite，例如 `EventId` / `RealmId` / `StreamCommitId` 上出现 `0x02`）。违反上述任一条件均在结构校验层以 `422 schema_violation` 拒绝；词法层对第 44 个字符不施加子集裁剪，否则会误拒 $3/4$（若误套 16 字符集）或 $15/16$（若误套 4 字符集）的真实 SHA-256 / BLAKE3 摘要。
2. **第二层（内容寻址原像摘要绑定，Content-Verification 层）**：当校验所涉完整原像已到达（如接纳或验证 `Event`、`StreamCommit`、`RealmStateSnapshot`、`RealmAuthorityHandoff` 或 Blob 字节）时，验证方按首字节确定的唯一算法对规范无自身 ID／签名原像重算 32 字节 `expected_digest`，并要求 `bytes[1..33] == expected_digest`；若词法与 suite 合法但 32 字节摘要与原像重算结果不符，**MUST** 在内容验证层按摘要失配（如 `event_id_digest_mismatch` / `digest_mismatch`）拒绝，不得将原像摘要不符与词法 `schema_violation` 混同，也不得在仅有外键引用、尚未持有目标原像时凭末位字符拒绝合法 44 字符引用。

## 5. Event ID

Event ID 从 producer 已签名的 canonical Event body 派生。接收方先校验 closed schema，再重算 Event ID，
最后验证 producer proof。治理 Station 不得修改 Event 后重新计算身份；接纳结果通过单独的 StreamCommit
表达。

Event ID preimage 不含 StreamCommit、接收时间、stream position 或 authority proof，因为这些值在 producer
签名之后才产生。

跨语言共享一致性入口为 `ak.vector.encoding.tagged_digest_terminal_sextet.v1`（[`tagged-digest-terminal-sextet-fixture.json`](../../artifacts/fixtures/tagged-digest-terminal-sextet-fixture.json)）。

## 6. Detached signature

每个 proof context 必须在
[`proof-context-registry.json`](../../artifacts/registry/proof-context-registry.json)登记 domain separation、
canonical projection 和 signer role。签名验证必须同时验证 domain、payload digest、verification method、
key purpose、有效期与撤销状态。验证 transport 身份不能替代对象 proof，反之亦然。

StreamCommit 只接受当前 authority generation 的治理 Station proof。Handoff 同时要求 old/new Station 对同一
transition body 的 proof；snapshot 与 private full-stream-head manifest 的摘要也必须进入该 transition body。

#### 6.0.1 Detached proof 投影

投影必须从已验证 typed object 构造，不得从宽松 JSON map 或本地默认值构造。

#### 6.0.2 Proof binding object 的统一构造（normative）

本节是对 [`proof-context-registry.json`](../../artifacts/registry/proof-context-registry.json) `contexts[]`
**每一行都生效**的唯一构造规则。各对象族正文只补充本族特有的取值约束（例如 `audience` 必须是哪个 service
DID），MUST NOT 改写下面四条的编码语义。

**(a) Unsigned projection**：当某族的 `binding_fields` 含 `payload_digest` / `event_digest` /
`receipt_digest` / `envelope_digest` 之一时，该 digest 的原像按下列顺序得到：

1. 取被签对象，**整体删除 proof carrier 成员**。carrier 名由该族 schema 决定（`proof` / `proofs` /
   `signature` / `governance_proof`）；Event Envelope 另按 §5 删除 `event_id` / `producer_proof`。
2. 删除的是**成员本身**，MUST NOT 置为 `null`，也 MUST NOT 保留空对象或空数组占位：`null` 与缺席在
   canonical JSON 下是不同字节，两种写法会产生两个互不验证的 digest。
3. 实际存在的 optional 字段逐字保留；缺席的 optional 字段 MUST NOT 被补写默认值、空串、`0` 或 `null`。
   发送方与接收方 MUST 对同一 wire bytes 得到同一原像。
4. digest 按 §3 的 suite-tagged 形态编码，算法由该 Realm 的 active digest suite 决定。

`binding_fields` 不含上述任一 digest 字段的行，其 binding object 本身就是完整 transcript，不存在 unsigned
projection，MUST NOT 另行发明一个 payload digest 字段。

**(b) 可选 binding field 的缺席形态**：`binding_fields` 中以 `?` 结尾的成员缺席时，binding object MUST
**整体省略该 key**，MUST NOT 写入 `null`、空串或空数组。接收方 MUST 按同一规则重建 binding object，
MUST NOT 为求形状齐整补键。

**(c) `audience` 的两种形态**：`audience` 封闭为单个非空字符串，或非空、无重复的字符串数组。**恰好一个
受众时 MUST 使用单值形态，MUST NOT 写成单元素数组**；两个及以上受众时 MUST 使用数组，元素顺序在 canonical
bytes 中逐字保留，接收方 MUST NOT 重排或去重后再验签。

**(d) Context 常量与逐族签名输入**：`contexts[].context` 或 `domain_separations[].domain` 是签名原像的首段。若登记的绑定对象还含 `context`，其值必须与该常量相同。原像一律按 §3 的域标签、LF 和 JCS 顺序拼接。

因此对同一未签名 body，一个族的 context 下产生的签名在任何相邻族的 context 下 MUST NOT 验证通过；
domain 或 audience 任一不同也 MUST NOT 互相验证。

### 6.1 领域分离

每个 proof context 使用 registry 登记的唯一 domain string；Event、StreamCommit、handoff 和 snapshot 不得共用 context。

## 7. 时间

`created_at` 是 producer 声明的审计/展示时间，不提供排序或 finality。Commit 的顺序只来自同一 stream 的
`stream_position` 与 `previous_commit_id`。未来偏移与过期限制只用于 admission/DoS 防护，不得改变历史中
既有 Commit 的顺序。

### 7.1 HLC 编码与使用边界（normative）

v1 的 Event Envelope **不携带 `hlc`**。HLC 只出现在不参与共享治理排序的私有或临时材料中：read cursor
（[`../discovery/read-receipts.md` §6.5](../discovery/read-receipts.md)）、客户端在 encrypted account data
compare-and-set 循环中对解密明文执行的领域合并（[`../models/account-data.md` §5](../models/account-data.md)）、
加密草稿／文件传输／notification inbox 等领域当前值、可选 read receipt，以及 Sidecar 加密 exchange binding
的 `request_context.source_hlc`。HLC 即使位于共享 Event 的加密 payload 内，也仍只是接收方私有展示或合并线索，
治理 Station 不得解读它来排序、授权或接纳。

Hybrid Logical Clock 的 wire 形态固定为 `<unix_ms_hex>-<logical_hex>-<node_id_hash>`，例如
`01970e589d21-0004-a13f9c2e`：

- `unix_ms_hex` MUST 是 12 位小写十六进制毫秒时间戳。
- `logical_hex` MUST 是 4 位小写十六进制逻辑计数器，取值范围 `0000..ffff`。
- `node_id_hash` MUST 是 8 位小写十六进制稳定节点哈希，只用于同一 `(unix_ms, logical)` 下的确定性
  tie-break。它 MUST 从 Realm-scoped 或 deployment-scoped 的本地 node secret 派生，MUST NOT 直接使用
  principal DID、公开 handle、长期 device id 或任何跨 Realm 稳定标识作为 hash 输入。
每个独立节点实例 MUST 从 CSPRNG 生成至少 32 字节并持久化自有 `local_node_secret`。生成、导入和加载均 MUST 拒绝不足 32 字节或全零秘密；重启 MUST 复用同一实例秘密，不同实例 MUST NOT 共享秘密。取 `HMAC-SHA256(key = local_node_secret, msg = UTF8("ak.hlc.node_id.v1\n") || UTF8(scoped_domain))` 的前 4 字节，编码为 8 位小写十六进制。Realm 作用域的 `scoped_domain` 为 `"realm:" || realm_id`，独立部署作用域为 `"deployment:" || service_id`（完整规范标识）。不得混入长期设备 ID、principal ID 或 handle。该 32 位值允许碰撞，不是身份或唯一性证明。


排序按 `(unix_ms, logical, node_id_hash)` 字典序。任一字段宽度、大小写或分隔符不符的输入 MUST 以
`schema_violation` 拒绝，验证方不得先宽松解析再正规化。

**写入保护（normative）**：服务端与端侧推进前 MUST 对远端物理分量和本节点持久化水位各自同时应用 `ak.time_tolerance.hlc_warning.v1` 和 `ak.time_tolerance.hlc_hard_limit.v1`，写入前再检查候选值。越过告警界告警，越过硬界拒绝推进。每次推进同时比对启动以来 UTC 增量与单调经过量，前者超出后者超过硬界则停止持久化并告警。重启时水位超前越过硬界须等待确认，不得回退或清零。

**溢出（normative）**：生产者若在同一 `unix_ms` 内需要把 `logical_hex` 从 `ffff` 再递增，MUST NOT 回绕到
`0000`，也 MUST NOT 复用任何已发出的 HLC tuple。生产者 MUST 在生成 canonical bytes 前返回可重试的 `hlc_logical_overflow` 本地错误，禁止人为向物理毫秒进位。`ffff` 本身合法。
MUST NOT 为逃避溢出伪造更大的 wall clock skew。消费者观察到同一 producer 的 `unix_ms` 不变而 `logical_hex`
从 `ffff` 回绕到更小值时，MUST 视为无效 HLC 并拒绝，MUST NOT 当作正常排序值接受。

**使用边界（normative）**：HLC 是不可信的 advisory 字段，**只在某领域已登记的两个候选因果不可比时**用于
选出确定性 winner；因果可比时 MUST 取因果支配者，MUST NOT 用 HLC 反转。时钟偏移不能证明真实先后；领域在
无法建立因果闭包或安全决定 winner 时 MUST 保留 provisional／冲突副本并在补齐材料后重算。HLC MUST NOT 进入
授权决策、admission、finality，MUST NOT 决定共享协议状态的 winner，也 MUST NOT 替代同一 stream 的
`stream_position`。encrypted account data 服务端不参与明文 tie-break，只比较 `expected_server_revision`；CAS
冲突后由获准解密的客户端按领域规则合并并重新写入。read cursor 则先比较同一 stream 上的 `stream_position` 支配，只在互不支配时比较 HLC，
全等时再以 `device_id` 决胜；read receipt 与 Sidecar `source_hlc` 不得反向改变治理历史。

### 7.2 绝对时刻

Arkret 自有时刻使用 UTC 毫秒 spelling；时间只用于展示、过期与审计，不代替 stream position。

### 7.3 时间边界

外部协议时间表示只能在 adapter 边界保留；进入 Arkret typed object 后使用所属 schema 的固定格式。

## 8. Cursor

Cursor 是签发服务端可验证的不透明 continuation token。v1 core 只使用 stateful opaque handle 形态：wire body
是 `{v, cursor_kind, issued_at, expires_at, h}`（`v` 与 `h` 为 [`cursor.schema.json`](../../artifacts/schemas/cursor.schema.json) 精确路径登记的高频 URL/Query 紧凑传输键，同步录入 `canonical-lexeme-registry.json` 结构词表，不构成其它普通 JSON 对象使用单字母属性名的先例），`h` 由签发服务端解析成它绑定的
`(account_id, device_id, filter_digest, cursor_kind, positions, target?, expiry)`——**句柄查表本身就是完整性检查**，
没有内联 MAC 或签名可验。字段 schema 与 TTL 硬上限的唯一 canonical 数值定义点是
[`cursor.schema.json`](../../artifacts/schemas/cursor.schema.json)，本节不重复数值。客户端不得解析 cursor 来
推导 position。Cursor 不是 authority、Commit 或 snapshot 的替代品。

签发服务在 base64url 编码前按[通用 Wire 上限](scalability-constraints.md#2-通用-wire-上限)检查完整 canonical JSON 的 UTF-8 字节数。接收服务去除 `ak:cursor:` 前缀，先对无填充 base64url 后缀执行有界长度预检，再在解析 JSON 或忽略私有字段前检查实际解码字节数。超过上限按 [client-sync §12.2](../sync/client-sync.md#122-校验流程-normative) 的第一阶段返回 `400 invalid_request` 与 `reason_code=cursor_invalid`。

**cursor 的适用面（normative）**：v1 只有两处用 cursor——account 聚合流的续传（`cursor_kind=stream`）与列表分页，
外加写后读屏障（`cursor_kind=barrier`）。**单条 stream 的扫描不用 cursor**：治理 Station 在每条 stream 上给出严格
+1 的 `stream_position`，位置本身就是完整续传凭据，`ak.self.committed_event.read.scan.v1` 与
`ak.peer.committed_event.read.scan.v1` 因此收 `after_position` / `before_position` 整数而不是 token，见
[`../sync/api-conventions.md` §7.2](../sync/api-conventions.md)。

### 8.3 Cursor 范围绑定

Cursor 必须绑定调用方（完整 `AccountId` 与 device）、cursor_kind、operation 与 filter digest，不得跨调用方、
跨 operation、跨过滤条件或跨签发服务重放；任一项变化都要求新 cursor。

服务按 [`../sync/client-sync.md` §12.2](../sync/client-sync.md) 的唯一阶段顺序先校验 syntax/schema、TTL 与 context cursor_kind，再核对 wire `expires_at`，再查本服务的 `h` 绑定并逐毫秒核对不可变时间与适用面的私有签发会话身份。未知句柄（包括新鲜的外站正常签发 token）、存储绑定过期、跨会话或绑定不匹配 MUST 零状态推进返回 `cursor_integrity_invalid`；wire 过期使用 `cursor_expired`；不透明 wire 没有公开 issuer，接收站 MUST NOT 将未知外站句柄与未知篡改句柄分成不同错误，也不能信任 caller、私有辅助字段或 Account Station 来推断签发者。跨站恢复仍单独验收，见 client-sync §12.3.1。

**stream 绑定按面区分**：列表分页 cursor 绑定它那一个列表；account 聚合 cursor 绑定的是一**组**获准 stream 的
位置（`positions` 是复数），服务端把它解析成每条流各自的位置后逐流推进——这不构成跨流位置比较，也不得被
实现折叠成任何单一聚合位置。聚合 cursor 之所以必须保持不透明，理由不是"事件没有确定顺序"，而是：N 条独立
stream 没有可明文表达的标量位置；明文位置向量会让调用方从 gap 推断它看不见的 private stream
（[`../sync/client-sync.md` §4](../sync/client-sync.md)）；句柄还绑定 `filter_digest` 与 device，换了过滤条件
复用位置会静默漏事件。这三条都不随全序 commit 消失。

### 8.6 Resource selector 投影

Selector 先经闭合 grammar 解析，再由 typed reducer 映射到领域主键；不对外暴露 current state key。

## 9. Rank 与复合键

本节定义两件互不相关的编码：手动排序位置 rank（§9.1），以及 typed current 业务主键与复合键（§9.5）。

### 9.1 Rank 编码（normative）

列表排序 rank MUST 使用 [`schema-registry.md`](./schema-registry.md) 登记的 `ak.rank.lexofractional.v1`
profile，除非 Realm schema 显式声明其它 rank profile。rank 是 **producer 自己选定的排序令牌**，不是任何派生值：
它与 Event 的接纳位置、深度或因果关系无关，实现 MUST NOT 从 Commit 位置、`created_at` 或任何摘要推算 rank。

- 字符集固定为 ASCII `0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz`，按该字符集顺序比较。
- Rank MUST 是 1..128 字符的字符串，每个字符 MUST 来自上述字符集；超过 128 字符的 rank MUST 被拒绝。
- 排序 MUST 使用逐字符字典序；一个字符串是另一个的前缀时，较短者在前。
- `rank_between(left, right)` MUST 返回严格满足 `left < rank < right` 的 rank，或返回
  本地分配结果 `rank_exhausted`，表示区间内没有合法 rank。
  `left` 或 `right` MAY 为空，表示容器开头或结尾的哨兵边界。
- midpoint 算法 MUST 有界，不得在无间隙边界上无限循环。参考伪代码：

```text
alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
base = len(alphabet)
min = -1
max = base

rank_between(left, right):
  assert left == "" or all chars in alphabet
  assert right == "" or all chars in alphabet
  assert right == "" or left == "" or left < right
  prefix = ""
  right_bounded = (right != "")
  while len(prefix) < 128:
    i = len(prefix)
    l = value(left[i]) if i < len(left) else min
    r = value(right[i]) if right_bounded else max
    if r - l > 1:
      mid = floor((l + r) / 2)
      prefix += alphabet[mid]
      if mid != 0:
        return prefix
      right_bounded = false
    else if i < len(left):
      prefix += left[i]
      if right_bounded and l < r:
        right_bounded = false
    else if right_bounded and i + 1 < len(right):
      prefix += alphabet[0]
    else:
      break
  if prefix != "" and left < prefix and (right == "" or prefix < right):
    return prefix
  # The lower prefix reached the length limit. Try its least legal successor.
  for j from len(left) - 1 down to 0:
    if left[j] != alphabet[base - 1]:
      candidate = left[:j] + alphabet[value(left[j]) + 1]
      if right == "" or candidate < right:
        return candidate
      break
  return rank_exhausted
```

`rank_between("", "0")` MUST 返回 `rank_exhausted`：start sentinel 与最小 rank `"0"` 之间不存在合法 rank。
当区间内存在不以 `0` 结尾的合法键，MUST 返回此类键；只有合法键全部以 `0` 结尾时，才可返回区间内的尾零键。遇到 `rank_exhausted` 时 MUST NOT 生成非法 rank；只有区间内没有合法键时才返回耗尽。左界为 A 后接 127 个 z、右界为 B0 时，B 是合法中间键。分配函数不修改相邻项；写入方按容器合同处理失败。共享 Board／List 遇 `rank_exhausted`（或同秩碰撞无法插入）时拒绝本次 `ak.strand.move` / `ak.strand.reorder`，客户端应先提交容器级确定性保序重排事件 `ak.space.rebalance_ranks`（见 [`../models/realm-and-space.md` §3.6](../models/realm-and-space.md#36-strand-位置)）再重试移动；非 Board/List 容器仍按容器合同另核写权限。

- **同 rank 的展示 tie-break（normative）**：同一容器内 rank 完全相同的条目 MUST 按**该条目所标识对象的
  typed id** 的 canonical bytewise 升序继续排序。每个承载 rank 的 payload 由其自身合同指明这个 typed id，
  封闭对应关系如下：

  | 承载 rank 的 payload | 排序条目所标识的对象 | tie-break 使用的 typed id |
  | --- | --- | --- |
  | `ak.pin.add` / `ak.pin.reorder` | 被 pin 的目标对象 | `payload.target_ref` |
  | `ak.relation.create` | 物化后的 Relation | Relation 的 `id`（由 create Event 的 `event_id` 重类型派生） |
  | `ak.relation.update`（更新 rank） | 已存在的 Relation | 原 Relation 的 `payload.relation_id` |
  | `ak.strand.create` / `ak.strand.update`（平铺 Chat 的 `chat_rank`） | discussion-primary Strand | 完整 Strand ID（见 strand-and-message §9.4.7，含缺省键与显式键同序） |
  | `ak.strand.move` / `ak.strand.reorder` | 被移动的 Strand | `payload.strand_id` |
  | `ak.strand.update`（整体 set `topic`） | 该 Topic 内的 Chat | `payload.strand_id` |
  | `ak.space.create` / `ak.space.update`（Board 或 Topic 自身的 rank） | Board 或 Topic Space | 创建时的 Space ID 或更新的 `payload.space_id` |
  | `ak.space.rebalance_ranks`（List 内批量重排的 `strand_position`） | 该 List 内的 Strand | 各自 `strand_id`（`O_before` 按 `(rank, strand_id)` 升序，重排后赋唯一 6 字符定长 `canonical_even_ranks(N)`） |

  该 tie-break **只用于展示序**，MUST NOT 进入 canonical state，也 MUST NOT 参与授权判断。相同 rank 不构成
  互斥冲突，也不需要人工修复。新增承载 rank 的 payload 时 MUST 同批在上表登记它的 tie-break typed id，
  未登记即该容器的同 rank 顺序未定义。
- **并发同 gap 插入抖动（normative）**：两个客户端在同一 `(left, right)` gap 并发调用 `rank_between` 会算出
  相同 rank，落到上一条的 tie-break，体验上表现为顺序抖动。为降低碰撞概率，`rank_between` 在该 gap 仍有剩余
  编码空间时 SHOULD 在所选 rank 尾部追加一段短随机 jitter 尾缀（合法 base62 字符，且不破坏
  `left < rank < right` 与 1..128 长度上限）。jitter 是最终 rank 字符串的一部分，MUST 进入 canonical payload
  bytes 与 event digest，但它不是独立字段，也不改变字典序比较规则。jitter 只降低碰撞概率，不替代 `object_id`
  tie-break；编码空间耗尽时 MUST 按上文 `rank_exhausted` 规则处理，MUST NOT 用 jitter 绕过 128 字符上限。
- **CAS 字段**：`expected_rank`、`expected_position.rank` 等前置条件与当前 rank 做**逐字节相等**比较；它们是
  可选的显式 compare-and-set，缺席即不做并发保护，实现 MUST NOT 把缺席补成隐式 CAS。

### 9.5 Collection 与复合键

Typed current 的业务主键只由对应 reducer schema 明确定义。wire 与 reducer 上不存在通用 current state
subject、通用复合键 hash 或 caller 选择的组件名；出现这三者中的任意一个 MUST `schema_violation`。

#### 9.5.1 通用规则

Typed reducer 直接读取 kind 对应的封闭 Event payload 和 envelope；subject 来源由该 kind 的 payload schema 明确定义。

subject 的 registry 字段来源必须显式命名：payload 来源写成 `payload.<具名路径>`，Event Envelope 来源写成
`envelope.<字段>`；裸字段名与"先查 payload、再查 envelope"的 fallback 求值一律未定义并 MUST
`schema_violation`。
v1 的 envelope 来源白名单包含 `envelope.scope_ref.realm_id`（仅私人流上下文与交互控制）、`envelope.event_id`（仅作私人交互控制复合键的第三分量，取验讫的控制事件 ID）、`envelope.actor_id` 与 `envelope.actor_id.account_id`（仅限已认证的账号分支，取完整 AccountId）；`envelope.realm_id`、`envelope.executed_by` 及其它未登记字段均不得用于 subject。

需要多字段业务键时，schema 必须列出固定字段、顺序与正规化方法；实现按 typed reducer 构造数据库唯一
键。该数据库键不是 wire ID，也不得作为跨实现授权材料。

##### 9.5.2 复合键编码

复合业务键的成员、顺序和正规化由具体 schema 封闭定义，不使用通用 current state subject hash。
registry 中的 `state_selector.kind="composite"` 只是对应 `state_family` 的 **family-specific closed ordered
descriptor**：它声明 reducer 从哪些 schema-validated 字段、按什么顺序和正规化取得数据库 row locator 的输入，
不把任意 component 数组开放给 caller。

需要跨 producer／reader 复算 opaque current-row locator 的 family，MUST 先在
`event-kind-registry.json#typed_current_key_derivations` 登记唯一 `derivation_id`、typed 参数、固定 component
来源／顺序／正规化、family domain、family-specific API 名与 KAT。已登记 profile 的唯一算法是：

```text
preimage = UTF8(family_domain) || 0x0A || RFC8785_JCS(normalized_components)
locator  = base64url_nopad(SHA-256(preimage))
```

generated SDK API MUST 在求 hash 前按 typed signature 拒绝参数类型错误、缺项和额外 component；不得暴露接受
`&[T]`、`Vec<Value>` 或 caller-selected JSON 的 `composite_subject`／等价入口。重排 component 或换用另一
family domain 必须得到不同输出。派生结果只是不透明数据库 current-row locator，不是 wire typed ID、Event／
StreamCommit 签名 basis、revision、tenure、proof、capability 或 governance authority；current governing Station 的
accepted StreamCommit 与权限门仍是唯一 authority。

当前登记的 closed API 是：

| result family | family-specific typed API | 固定参数顺序 |
| --- | --- | --- |
| `member_state` | `derive_member_state_current_key` | `(member_actor_id: ActorId)` |
| `agent_status` | `derive_agent_status_current_key` | `(agent_actor_id: ActorId)` |
| `agent_key` | `derive_agent_key_current_key` | `(agent_id: DidCoreId, key_id: AgentKeyId)` |
| `key_backup_active_series` | `derive_key_backup_active_series_current_key` | `(actor_id: ActorId, backup_kind: BackupKind)` |

生成器只为登记的 family 生成派生函数。

## 10. 大小与拒绝

实现必须在分配大对象、解析递归结构或验证昂贵证明之前执行 transport 与 canonical byte 上限。非法编码、
未知 suite、ID 重算不符、proof projection 不完整均 fail closed，并且不得创建 Event、Commit、typed current
或 outbox 的部分写入。

### 10.1 JSON 字节限制

在进入验签、解密或 reducer 前执行登记的 canonical byte 上限。

### 10.2 集合限制

数组、map、分页和 batch 上限以 schema 与 scalability registry 为准，超限整体拒绝。

## 规范审计规则

| 规则 | 约束 | 关联检查（仍须复核语义） |
| --- | --- | --- |
| `AUD-STRUCT-01` | 上下文从外至内排列，主体在设备之前，游标在限制之前，签名和证明在业务字段之后。声明顺序不改变 JCS 排序。 | `check_field_order` |
| `AUD-STRUCT-02` | 业务联合应有封闭判别。互斥的标准原件可以通过已验证的结构唯一选择，不能按尝试顺序择一。 | `check_one_of_branch_discriminability` |
| `AUD-STRUCT-03` | 集合先于续页元数据。游标分页中 has_more 当且仅当 next_cursor 存在。 | `check_collection_field_contracts` |
| `AUD-STRUCT-04` | 单流用位置扫描，不能混用跨流游标。历史缺口与当前窗口完成分别表达。 | `check_cursor_wait_bindings` |
| `AUD-STRUCT-05` | 批处理结果按输入逐项对应。结果名称不得与业务对象集合混用，原子失败不能被报告为部分成功。 | `check_operation_dto_closure` |
| `AUD-STRUCT-06` | 禁止无语义包装和无消费者定义。单独签署、可验证或独立版本约束的对象必须保留自身边界。 | `check_schema_root_reachability`、`check_registered_context_schema_duplicates` |
