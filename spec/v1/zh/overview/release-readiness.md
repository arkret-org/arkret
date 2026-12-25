---
title: 实现就绪与发布门槛
status: candidate
normative: true
stability: v1
updated: 2026-09-25
---

## 0. 规范语言

本文中的规范关键字（**MUST** / **SHOULD** / **MAY** 等）按 [conformance/normative-language.md](../conformance/normative-language.md) 解释；仅大写形式具规范约束力。

## 1. 目标

本文定义 Arkret v1 的当前发布基线、机器工件覆盖范围、实现不变量与稳定发布门槛。

## 2. 当前发布基线

发布与认证 MUST 分别列出产品核心基线、显式声明的可选能力与各自完整依赖闭包。未声明的可选能力不计入该产品认证；一旦声明，必须执行其全部适用向量与角色依赖。WebSocket 可选绑定（`ak.profile.binding.websocket.v1`）、隔离部署、PQC、CBOR 属于可按需声明的活动可选能力；`candidate_profiles` 中的盲索引（`ak.profile.search.blind_index.v1`）与前向隐私搜索（`ak.profile.search.forward_private.v1`）仅保留候选占位符标识，在 v1 严禁声明、协商或写入活动策略。既有已承诺的完整安全执行范围不能靠改标签免验。MIMI 保留现有版本绑定、签名域与互通向量；普通 Station 可不声明网关，声明网关的产品必须验完整收发路径。受管 Bot 持有独立 Realm 身份。轻量 Ghost 的业务须分别验证被代表者、实际网关、原签与撤销证据。

实现者应从机器工件与中文规范读取同一套协议事实模型：

- 唯一共享 wire fact 是 Event Envelope
- reducer、snapshot、sync、federation 和 fixture 以 `CommittedEventRef`、独立 authority stream 与 StreamCommit position 为语义单位
- `operation` 仅表示服务 canonical operation 或 SDK 内部幂等标识
- 标准 Event kind、服务 operation、schema id、typed ID prefix 均有机器 registry
- OpenAPI、非 HTTP binding、fixture 与中文规范均可回指这些 registry

当前仓库维护单一 candidate v1 规范线，尚未发布 `v1.0.0`（`v1.0.0` 仅是通过 promotion gate 后使用的 release tag；它与 wire-level `protocol_version` 字段值 `"1.0"` 是不同维度，见 [`index.md` §5](../index.md)，两者 MUST NOT 互换）。`spec/v1/artifacts/` 与 `spec/v1/zh/` 必须同时通过 `python tools/artifact_pipeline.py check`（registry drift 检查 + public catalog snapshot hash/count gate + fixture digest gate + `tools/artifact_lint/` 注册表交叉引用 / Markdown 链接 / OpenAPI 形状 lint），核心 profile、schema、fixture、OpenAPI 与中文规范才能共同晋升为正式 v1 发布契约。仓库不同时维护 candidate / stable 两套 public catalog；任何更新都只落在当前 v1 canonical catalog 与唯一 public v1 snapshot 上。

candidate v1 目标基线下，机器 registry 的当前覆盖范围由下表索引。**计数列由 `tools/artifact_lint/`（`check_release_readiness_counts`）对照各 Canonical registry 自动校验**：本表数字与 registry 不一致即为 drift，`artifact_pipeline.py check` 会失败，必须在合并前修复。引用本节时仍 MUST 以各 Canonical 文件为权威来源；本表是受 CI 校验的镜像快照，不得改为自由近似值，MUST NOT 写成 `~N` 等自由近似形态（否则 `check_release_readiness_counts` 无法解析）。

| Registry | 计数（CI 校验，与 registry 精确一致） | Canonical 文件 |
| --- | --- | --- |
| Event kind（active） | 111 | `artifacts/registry/event-kind-registry.json` |
| Schema | 234 | `artifacts/registry/schema-registry.json` |
| Typed ID kind | 36 | `artifacts/registry/id-kind-registry.json` |
| Service operation | 195 | `artifacts/registry/operation-registry.json` |
| Claimable conformance profile | 58 | `artifacts/profiles/conformance-profiles.json` |
| Profile id references | 76 | `artifacts/profiles/conformance-profiles.json` |

上表的 `Schema` 是 **registered schema id** 计数。`artifacts/schemas/` 下的 raw JSON Schema artifact file 数由 pipeline 单独核验；bundle schema id 可登记到现有 schema artifact 的 `$defs`，因此 registered schema id 数可大于 raw file 数。以 `schema-registry.json` 与目录实际内容为准，由 `artifact_pipeline.py check` 精确校验；其中 `ak.schema.event.v1` 直接登记到 `event-envelope.schema.json`（schema body所在文件，不另占独立文件）。发布站点仍然 MUST raw 发布 registry 声明的 JSON Schema 文件及其同目录 `$ref` 目标，registry consumer 也必须递归解析同目录 `$ref`，MUST NOT 只下载 registry 直接列出的文件后停止。

以下三项约束适用于线上数据。(1) HandleClaimCore 中 `claim.kind` 的合法取值不含服务 / 资源可读名（服务 / 资源可读名使用独立的服务 / 资源 schema；组织分配给用户或 principal 的 handle 使用 `organization_handle`）；(2) `ak.member.identity.update` payload 不重复可从 `identity_payload` 本体推导的 carrier digest，roster cache 使用独立的 `member_display_state_digest`；(3) 定向账号邀请（`ak.schema.invite.v1`）MUST 携带 exact `invitee_account_id` 与 `introduction_evidence_digest`，route material 仅在私有投递链路消费，不进入 durable Invite，使 base invite 不依赖 handle resolve 作为投递授权。current parser 只接受当前 registry/schema 中存在的 canonical 形态，不运行草案迁移层。

`conformance-profiles.json` 另含一组 `profile_requirements` block（74）与 `profile_sets` 分组（3），并通过顶层 `certification_tiers` 将全部可声明 profile 无重叠地划分为三层认证基线；上述计数与分区不变量同样由 pipeline 与 `tools/release_gate.py` 精确校验（非自由近似值），权威计数以该文件为准，这些矩阵必须与上表中的 claimable profile 集合保持一致。`Profile id references` 是整个 registry graph 内出现的 `ak.profile.*` 字符串去重数，用于交叉引用检查，不等同于实现可直接声明的顶层 profile 数。

> `python tools/artifact_pipeline.py check` 输出按实现 / 部署 / hardening 三类 profile 汇总可声明（claimable）profile；`vector-group`（第 16 组）只用于组织测试向量，不是可声明 profile。`tools/artifact_lint/` 同时校验 registry graph 中所有 `ak.profile.*` 引用，防止 profile requirement、继承或候选 profile 文本漂移。

执行 `python tools/artifact_pipeline.py check` 时，CLI 输出与上表必须一致；任何不一致都说明 canonical catalog 或派生工件出现 drift，必须在合并前修复。每次新增或删除 registry 项，运行同一变更的 `artifact_pipeline.py generate` 自动同步表格和 profile 计数。上表计数是 current-v1 canonical tree 的受检快照；其权威性以 canonical 文件与 pipeline 输出为准。操作及操作包的闭包从当前注册表、Schema 和错误映射计算。

规范稳定不等于任一实现已经获得完全互操作认证。当前仓库的本地工具只提供 artifact / schema / registry / fixture digest 发布门禁；reference validator、reference reducer、reference authz evaluator 与 conformance runner 尚未作为完整认证工具链发布。实现若宣称通过某个 profile，仍必须通过对应 reference validator、reference reducer、reference authz evaluator 与 conformance runner；这些工具和测试结果属于实现认证门槛，而不是降低或替代本规范的 wire contract。

## 2.1 最小实现路径

实现者不需要一次实现全部 v1 surface。推荐按以下 profile 递进，每一阶段只声明自己实际支持的 profile、event kind、schema 和服务 operation。

> 下表「阶段」列使用 profile 短名（如 `core_event_store`、`full_client`），均为全限定 profile id `ak.profile.<name>.v1` 的简写（例如 `full_client` = `ak.profile.full_client.v1`）；wire / describe 声明 MUST 使用全限定 id。

| 阶段 | 必须实现 | 可暂缓 |
| --- | --- | --- |
| `core_event_store` | Event Envelope 验证、canonical JSON / proof、`ak.realm.create`、`ak.member.state`、events submit/get/list/checkpoint、backfill。 | Strand UI、View projection、MLS、federation、blob、push、agent。 |
| `chat_mvp` | Strand discussion track、Message create/revise/redact、reaction、redaction、client sync、history visibility、基础 capability check。 | Board/List、高级展示模式、MIMI、auditable E2EE、agent runtime。 |
| `kanban_mvp` | Strand create/update/move/reorder、Relation create、container rebalance、内置看板集合投影、rank conflict handling。 | Discussion track、message timeline、E2EE、push、federation。 |
| `full_client` | chat + kanban、blob/media、account-private data、read cursor、notification projection、offline queue 和 conflict records。 | Enterprise governance、MIMI、agent interop、高安全 witness。 |
| `e2ee_client` | MLS KeyPackage lifecycle、proposal/commit/welcome/epoch、decryption_pending、encrypted payload、key withholding/share audit。 | 固定 MLS GroupContext binding 和 MIMI E2EE interop。 |

任何服务或客户端若只实现上表前几阶段，MUST 在 describe / profile discovery 中明确声明不支持的 event kind 和 optional extension，并按 `unsupported_feature`、`unsupported_event_kind`、`projection_incomplete` 或 fail-closed 语义处理，而不是接受后静默丢弃。这些标准状态 / 错误标识的 canonical 语义详见 [`artifacts/registry/error-code-registry.json`](../../artifacts/registry/error-code-registry.json)。

## 3. 工件矩阵

> 「对应工件」列同时列出规范正文与机读工件，权威性按领域划分而不是按扩展名划分：标识符集合、字段形状、operation binding 与 profile membership 以 registry / schema / `contract-registry.json` 为 canonical；状态机、授权、因果、失败恢复与安全语义以 `normative: true` 的中文正文为 canonical；生成的 catalog、站点视图与报告只作 informative 镜像。跨领域不一致必须阻断发布并修复两个来源，不得以“机器文件总是覆盖正文”掩盖语义冲突。

| 主题 | 对应工件 | 当前要求 |
| --- | --- | --- |
| 唯一事实 envelope | `zh/sync/operations-sync.md`, `artifacts/schemas/event-envelope.schema.json`, `artifacts/schemas/event-payload.schema.json` | Event Envelope 是唯一共享 wire fact；Operation 只用于服务 operation 或 SDK 内部构造路径。 |
| Event kind 与 payload | `artifacts/registry/event-kind-registry.json`, `artifacts/schemas/event-payload.schema.json` | active 标准 kind 必须选择对应 payload class，失败即 `schema_violation`。 |
| 服务 operation 映射 | `artifacts/registry/contract-registry.json`, `artifacts/registry/operation-registry.json`, `artifacts/openapi/arkret-service-api.openapi.yaml` | `contract-registry.json#operation_registry` 是 operation 的 canonical source；按每条 operation 的 schema refs 直接解析 DTO 字段集合。 |
| Schema registry | `artifacts/registry/schema-registry.json`, `zh/conformance/schema-registry.md` | 对象、Event、snapshot、moderation、MIMI 等 schema 已注册。 |
| Typed ID prefix | `artifacts/registry/id-kind-registry.json` | 标准 `ak:<kind>:` prefix 以机器注册表为准。 |
| Profile 矩阵 | `zh/conformance/conformance-profiles.md`, `artifacts/profiles/conformance-profiles.json` | `core_event_store`、`chat_mvp`、`kanban_mvp` 与客户端/服务角色可独立声明。 |
| Conformance vectors | `artifacts/fixtures/*.json` | encoding、crypto、authority-commit projection、redaction、capability、sync、privacy/security、federation、MIMI 均有机器 fixture 入口。 |
| Snapshot 约束 | `artifacts/schemas/realm-state-snapshot.schema.json`, `zh/conformance/realm-state-snapshot-schema.md`, `zh/sync/operations-sync.md` | snapshot 绑定 `governance_generation`、可见 stream heads 与 history floor，由当前治理 Station 签名；验证失败整份丢弃。 |
| Privacy / security | `artifacts/fixtures/privacy-security-fixture.json`, `artifacts/fixtures/fanout-route-miss-fixture.json`, `zh/conformance/conformance-profiles.md` | 公开 Realm 查询的不可枚举性、plaintext-visible service、private blob、blind push、membership ActorId routing projection 有回归向量。 |

## 4. 必须保持的不变量

- 标准 `ak.*` Event kind 必须出现在 `event-kind-registry.json`，MUST NOT 只写在 Markdown 中
- Event Envelope 必须先验证 envelope schema，再验证 kind-selected payload schema，最后才进入 auth / reducer
- Snapshot 签名不能单独证明无遗漏；实现必须逐 stream 用同 stream tail 承接每个 `visible_stream_heads[]`
- Sync、Directory、Blob、Push、Moderation、Agent 和受托 search / projection 等服务 MUST NOT 绕过 capability、Realm policy、history visibility、plaintext-visible service 或 E2EE 边界
- canonical object schema 未声明的未知字段必须被 schema validation 拒绝；具体 schema 按 [`sync/api-conventions.md` §11.3](../sync/api-conventions.md#113-v100-冻结后的不可变-v1-符号与零例外闭合-schema-演进合同normative) 显式登记的受限扩展槽（`x_*` 或反向域名键，配 `additionalProperties: false`、最大属性数与 JCS 字节上限）中的未识别非关键内容必须在 canonical bytes、签名校验、存储、转发和 backfill 中无损保留；`x_crit_*` 未知关键扩展与任何归约器保留键注入必须 fail closed 拒绝；current-v1 不存在通用 `requirements` / `critical_extensions` carrier
- 未知 critical extension 必须 fail closed

## 5. 发布门槛

### 5.1 `v1.0.0` 目标 stable promotion gate

- `zh/` 与 `artifacts/` registry lint 通过
- 官方最小 reference validator、reducer、authz evaluator 与 conformance runner 已发布，并由发布 CI 实际执行 core behavioral vectors；仅校验 registry/schema/digest 不满足 stable promotion。
- [Event 原子接纳向量](../../artifacts/fixtures/event-acceptance-fixture.json) 与 [安全根向量](../../artifacts/fixtures/crypto-signature-fixture.json) 分区覆盖活跃 Event，每种仅有一个主用例。严格自测核对主用例、Envelope、内容寻址、原签及负例。原子接纳向量的 `input` 是完整签名 Event，`prestate.verified_authority` 提供预先验证的签署者、公钥、作用域与准入分支，`confirmed_event_id` 是对应处理方已确认的候选身份（私人服务不据此获得共享流提交）。逐案验证签名、准入分支选择、确认绑定、精确重试与失败零写入。`expected_state.writes` 观察条件写入的状态族、选择器输入、操作及适用的迁移目标或值摘要，不是线上存储格式。严格自测还用独立的 `tools/data/event-authority-cuts.json` 作为各用例的可信前态，核对签署者、方法、代次、时间窗和范围，并按所选路径核对授权动作与约束、委托、来源角色或公开加入条件。保持签名输入不变，撤销授权或替换前态必须拒绝新写入。专项行为向量与主用例共用对应的签名 Payload，另核对业务结果。可信前态是测试输入，不能据此声称已验证其来源、完整 DID 解析、授权签发链、所有内嵌原签或所有业务分支。该层不替代各域完整 reducer 与实现互操作测试。仅结构或仅签名、嵌套引用其它事件均不闭合行为缺口。
- `tools/data/registries/event-kind-vector-gap-registry.json` 由 `tools/checks/check_event_kind_vector_gaps.py` 从活跃事件种类及带已登记 runner、活跃 vector、可复现输入、前态、期望状态及作用断言的可定位正向 `admission_and_state` fixture case 机器推导（不再采用全文子串/末两段启发式，显式区分 `shape_only`、`cryptographic_proof`、`admission_and_state` 与实现运行结果 `runtime_execution_result`；权限表、profile/正文提及、仅拒绝例、失活向量与无断言用例均不计覆盖）。候选期如实登记并审定风险分级与理由，未分级不得以空表过关；`release_tag` 切换为 `v1.0.0` 后，`tools/release_gate.py` 机械阻断任何漏行、重复行、未分类或剩余 `critical`/`high` 缺口。`normal` backlog 可保留，但 release notes MUST 明确列出且不得把登记本身称为行为覆盖证据。
- 至少两个相互独立、共享代码不构成同一实现的实现必须通过同一 runner 的 `core_event_store`、sync/state/capability 与安全负向向量；结果必须以绑定实现 artifact digest、spec revision 与 contract digest 的签名 conformance claim 留档（`artifacts/reports/core-interop-evidence.json`）。
- **三层一致性认证解耦基线（normative，机器真源 `conformance-profiles.json#certification_tiers`）**：`tools/release_gate.py` 按以下互不重叠的三层分区判定 `v1.0.0` 晋升与扩展认证：
  1. **Tier 0（`tier_0_core_interop`，`v1.0.0` promotion-blocking 核心互操作基线）**：仅覆盖核心事件存储、基础 Station/客户端同步、最小聊天与看板、基础 MLS E2EE 客户端、最小联邦与 Identity Registry 共 9 项核心 profile，以及 `core_event_store`、`sync`、`state`、`capability`、`security_negative` 五套核心行为测试集；客户端会话认证基线固定为默认 RFC 9449 `DPoP`（`Authorization: DPoP <ak.session.grant>` + `DPoP` proof）。
  2. **Tier 1（`tier_1_product_extensions`，标准可声明产品扩展层）**：覆盖 WebSocket 可选实时传输绑定（`ak.profile.binding.websocket.v1`）、受权明文搜索（`ak.profile.search.authorized_plaintext.v1`）、客户端加密索引（`ak.profile.search.client_index.v1`）、Synthesis 实时协作（`ak.profile.synthesis_realtime_collab.v1`）、通话媒体、推送、Applet、Agent 等活动可选产品扩展 profile（不含 `candidate_profiles` 占位符）；未声明时不阻塞 Tier 0 核心晋升，一旦在 `ServiceDescribe.supported_profiles` 或 SDK 认证声明中宣告，MUST 100% 通过该 profile 的依赖闭包、Schema、操作与测试向量。
  3. **Tier 2（`tier_2_bridge_and_sovereign`，外部草案桥接与主权高保障单签层）**：覆盖演进中的外部 IETF 草案桥接（`interop_bridge` 类的 `ak.profile.mimi_interop.v1`）以及要求 `Authorization: Arkret-Session <ak.session.grant>` + RFC 9421 `client_session_pop` 单签出示的主权/高安全组织 profile（`ak.profile.sovereign_deployment.v1`、`ak.profile.high_security_organization.v1` 及其关联主权 profile）。Tier 2 与 Tier 0 核心 `v1.0.0` 晋升严格解耦：未实现 MIMI 网关或主权 RFC 9421 会话单签模式的通用实现与客户端 SDK，仅凭标准 RFC 9449 `DPoP` 即可完整满足 Tier 0 与 Tier 1 互操作认证。
- `core_event_store`、`chat_mvp`、`kanban_mvp` 的 schema、fixture、profile 已冻结；若 accepted proposal 改动这些 surface，必须在 freeze 前同步 schema / fixture / profile / vector，而不是只更新 prose
- OpenAPI MUST NOT 包含未发布生成器报告、占位 body 说明或 operation-level 非法字段
- fixture 与 Markdown JSON 示例 MUST NOT 使用非 active wire 字段、未注册 Event kind 或任何 schema-invalid wire shape。所有标记为正向的 fixture / vector MUST 先通过本地 JSON Schema resolver 校验；负向 fixture MUST 先满足基础 envelope shape，并在声明的目标错误处失败，MUST NOT 被更早的 schema 错误掩盖。
- 站点构建产物与线上 `$id` URL MUST 以 raw JSON 发布所有 registry 声明的 JSON Schema artifact，Content-Type SHOULD 为 `application/schema+json`，至少为 `application/json`；MUST NOT 让 schema `$id` 解析到 HTML 文档。
- Public catalog snapshot MUST 与发布状态一致：`spec/v1/release-metadata.json#release_tag` 是规范工具、release gate、站点展示与 public snapshot 命名共同消费的唯一机器源，site-local TypeScript MUST NOT 复制或从其它站点常量推断版本字面量。Git 仓库仅跟踪权威 `artifacts/registry/contract-registry.json` 与 `spec/v1/release-metadata.json`，**MUST NOT** 将 `site/public/v1/contract-registry-*.json` 纳入 Git 跟踪（由 `artifact_pipeline.py check` 强制阻断）。`site/public/v1/contract-registry-<version>.json` 仅为站点构建输出（由 `site/scripts/gen-public-catalog.mjs` 生成）；发布前 MUST 验证构建输出目录中仅存在对应当前 `release_tag` 的唯一版本文件、无残留 candidate 或错误名称快照、文件内容与 `artifacts/registry/contract-registry.json` 逐字节相等且路由可访问。stable promotion 只能在所有 gate 通过后原子切换 `release_tag` 为 `v1.0.0`，并在隔离构建输出中验证 `contract-registry-1.0.0.json` 与路由。外围 CI 打包步骤与 `tools/release_gate.py`（`tools/data/release-tool-manifest.json`）各自承担不同范围，不以重复执行或删除现有检查消除表面差异。
- `/en/v1/...` 页面 MUST NOT 作为英文 normative 文本发布；权威 prose 仍是 `spec/v1/zh/`。除非未来另行接受新的语言政策提案，本规范不承诺提供完整英文版。
- 站点生产依赖 MUST NOT 存在未处理的 high / moderate `npm audit` finding；如需例外，必须在 release-readiness report 中记录影响面与补偿措施。
- current-v1 尚未发布；本仓的 canonical schema、registry、正文、fixture 与 SDK 必须在 promotion 前保持单一自洽合同，不维护替代合同或双解释路径。

### 5.2 `v1-interop-preview` 实现互操作预览

> **门槛依赖（normative）**：本 gate 与 §5.3 依赖 §6 的 reference validator / reducer / authz / conformance runner 交付；如 §2 所述这些工具**尚未**作为完整认证工具链发布。因此当前规范只能保持 candidate；§5.2 的双实现互操作证据与 §5.3 的可执行 runner 是 §5.1 stable promotion 的前置条件，工具或证据缺失时 MUST 阻断 `v1.0.0` tag。

- 至少两个独立实现通过同一 reference validator 的 `core_event_store` 向量
- 能重放官方 sync / state / capability fixture

### 5.3 `v1-conformance-certified` 实现认证

- reference validator、reference reducer、reference authz evaluator 与 conformance runner 已发布
- canonical JSON、Event Envelope negative vectors、authority-commit projection、capability、privacy/security、sync 与 snapshot vectors 由 CI 执行
- 公开发布的翻译与附属文档 MUST NOT 偏离同一 registry 与 fixture 基线

## 6. 工程交付要求

- 为实现认证提供官方 reference validator / reducer / authz 包
- 用 CI 自动校验 Markdown 示例、OpenAPI、registry、schema 与 fixture 一致性
- 从 OpenAPI / JSON Schema 生成 SDK 类型与 contract tests
- 对宽泛 payload schema 提供 reference validator 中的语义校验，MUST NOT 只凭 JSON Schema 宣称完全互操作
- **跨持久服务协调关系机器闭合**：所有跨越独立持久服务角色边界的公开 `/_arkret/*` 同步联调与耐久 outbox 异步收敛关系，MUST 完整登记于 `contract-registry.json#/operation_registry/coordination_relations`（排除 TCB 内部非 `/_arkret/*` 通道），并由 `tools/artifact_lint` 对服务角色、操作归属、下游/入口错误码映射及 `recovery_class` 执行零悬空校验。
- **`v1.0.0` 冻结后不可变 `.v1` 符号与显式扩展槽外的零例外闭合演进**：除逐槽登记了键词法、值域、属性数与 JCS 字节上限的受限扩展槽及外部标准载荷（JWK、RFC 9457 Problem、通用 Patch 映射等）外，包括只读 `*View`、`*Page`、`*ResponseBody` 在内的全部 wire JSON Schema 对象均强制 `additionalProperties: false`；`v1.0.0` 发布后严禁原地向已发布的 `.v1` DTO 追加未登记字段或放宽未知字段忽略规则，一切增量能力必须通过新增受 `ServiceDescribe` 能力协商门控的独立符号演进（详见 [`sync/api-conventions.md` §11.3](../sync/api-conventions.md#113-v100-冻结后的不可变-v1-符号与零例外闭合-schema-演进合同normative)）。

发布前 MUST 冻结协议类型、字段、枚举与编码合同：名称、类型、必填性、缺省和 null 语义、范围、单位、集合顺序与唯一性、扩展槽及签名覆盖范围均属于 v1 稳定边界。以发布标签所指的 Schema、注册表、OpenAPI 与一致性向量共同确定已发布合同。候选期按语义校验与变异测试评审变化；发布后不得以刷新候选工件改写已发布合同。
