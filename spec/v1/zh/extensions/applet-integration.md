---
title: Applet Integration
status: candidate
normative: true
stability: v1
updated: 2026-11-12
---

> **状态：extension profile（非 v1 core 互操作必需）**。Applet registry、审核 SLA 与 capability
> 注入流程仍在演进。Arkret v1 core 互操作 **不要求** 实现本 profile；声称 v1 core 的
> 实现可以完全不接 Applet，仅通过 capability + actor 模型表达 bot / bridge / agent。
> `ak.profile.applet_service.v1` 视为可选 extension（见 `artifacts/profiles/conformance-profiles.json`
> 的 `profile_sets.extension_profile_implementation`）。Applet v1 家族用继承关系分层:
> base bot-only 使用 `ak.profile.applet_service.v1`，bridge / delegated / E2EE join / widget / commands
> 分别通过 `ak.profile.applet_bridge.v1`、`ak.profile.applet_delegated.v1`、
> `ak.profile.applet_e2ee_join.v1`、`ak.profile.applet_widget.v1`、`ak.profile.applet_commands.v1` 叠加。

## 0. 规范语言

本文中的规范关键字（**MUST** / **SHOULD** / **MAY** 等）按 [conformance/normative-language.md](../conformance/normative-language.md) 解释；仅大写形式具规范约束力。

## 1. 目标

Matrix 有 Application Service / Appservice，用于桥接 IRC、Slack、Discord 等外部网络，也用于 bot 和自动化集成。Arkret 需要类似能力，但不能继承 homeserver 中心化和 user_id namespace 的假设。

Arkret 将该能力定义为 **Applet**。

Applet 是一个受注册、受授权、可审计的集成服务。它可以：

- 作为 bot 参与 Realm
- 桥接外部网络
- 创建和管理 Ghost Actor
- 管理 portal realm
- 接收 Arkret 事件交易
- 把外部事件转换为 Arkret event
- 在获得明确授权时以受托 agent / device 方式执行操作

Applet / Agent / Ghost Actor 的选择边界如下，实现 MUST 按最窄概念建模：

| 场景 | 首选模型 | 不应使用 |
| --- | --- | --- |
| 高频外部事件桥接、多用户镜像、需要 namespace / capability 撤销 / portal Realm | Applet + Ghost Actor | Agent session 长期常驻 |
| 单次或低频外部对象导入、内容不可信、只需保留原文与映射证据 | Relation | Ghost Actor 写入协作历史 |
| AI / 自动化长任务、需要状态回流、产物归档、可取消会话 | Agent protocol session | Applet masquerading 成人类 actor |
| 外部人类用户在 Arkret 内可被 mention / 授权 / 审计 | Ghost Actor（按创建原件与当前状态核验） | 伪装为 native principal DID |


## 2. 与 Matrix Appservice 的对应关系

| Matrix Appservice | Arkret Applet |
| --- | --- |
| homeserver 本地注册文件 | signed `applet_registration` |
| sender localpart | applet controller DID / bot DID |
| user namespace regex | 外部 Realm／handle 路由与 accepted actor 管理关系 |
| room namespace regex | Realm / portal namespace |
| alias namespace regex | handle / portal alias namespace |
| `/transactions/{txn_id}` | `POST /_arkret/edge/applets/transactions` + `Idempotency-Key` header |
| `/users/{user_id}` | `POST /_arkret/edge/applets/actors/resolve`，正文携完整 `ActorId` |
| `/rooms/{room_alias}` | `/_arkret/edge/applets/realms/{realm_id_or_alias}` |
| third-party protocols | external protocol metadata |
| appservice masquerading | delegated agent / Ghost Actor capability |

关键差异：

- Applet 不自动拥有全网权限。
- Applet 的每个写入仍需签名和 capability。
- Applet namespace 只表示“该 Applet 可声明或接收这些对象”，不等于权限通过。
- Ghost Actor 必须是可审计 Actor，MUST NOT 伪装成人类 DID。

## 3. 角色

### 3.1 Applet Service

运行集成逻辑的服务端进程。它有自己的 service DID。

### 3.2 Applet Controller

管理该 Applet 的主体，通常是组织、开发者或企业管理员。

### 3.3 Bot Actor

Applet 创建的 Bot 是 [Realm 受管主体](./realm-actors.md)，由创建事件派生群内身份，使用获服务背书的端点，
完整身份为 ActorId.realm。它属于固定 Realm，由该 Realm 当前治理 Station 接纳授权与控制事实。
Applet 保管端点私钥，无须提供 Station 账号服务；没有 Bot Account 或独立 PCR。
安装不自动创建 Bot。管理员主动创建、自动 Ghost 许可与逐候选 review 按 Realm actors §3 执行。

### 3.4 Ghost Actor

外部网络用户在 Arkret 中的镜像 Actor。例如 Slack 工作区 `T123` 下的用户 `U123` 在 Realm 内通过 `ak.realm.ghost.create` 映射为唯一轻量 `ActorId(kind="ghost")`（见 [`realm-actors.md` §1.1](./realm-actors.md#11-ghost-actor-与共享安装级单-mls-叶子)）：

- Ghost 没有独立 DID、SCID、控制或恢复密钥、Device、会话、KeyPackage、Welcome、设备队列或 MLS 叶子。外部账号是机器人时同样适用。
- 治理站按接纳的创建 EventId 换前缀派生 `ghost_id`。唯一键 `(realm_id, protocol, external_instance_id, external_user_id)` 独立于 Applet 和 Service。换桥沿用完整身份、映射和状态，不继承旧网关的凭据与授权。
- 同一安装在每个目标加密作用域只使用一个明确授权的受管网关主体、一台设备和一个活跃 MLS 叶子，按 §12 验证。

#### 3.4.1 Agent、Bot 与 Ghost Actor 边界

`Agent` 恰好指 controller 通过 `ak.self.agent.command.provision.v1` 创建的一等个人 Agent，其 Actor Profile
使用 `actor_kind="agent"`。Applet 创建或托管的 AI/automation 是 `Bot`，其 Profile MUST 使用
`actor_kind="bot"`，不得借用 Agent 分类。外部主体镜像始终使用 §9 的 Ghost 身份与资料。
Applet Service 以 `ActorId.service` 和 registration 证明来源。Profile 分类不授予权限。
四类身份的生命周期、创建与治理路径不得合并。

Agent（见 [`../identity/agent-key-lifecycle.md` §1.1](../identity/agent-key-lifecycle.md#11-agent-runtime-授权与-sessionnormative)）与 Applet-managed Bot/Ghost
Actor 是不同 actor，生命周期与治理路径完全分离：

| 维度 | Agent | Applet-managed Bot / Ghost Actor |
| --- | --- | --- |
| 创建路径 | 主人设备生成 `did:key` 出生锚并本地冻结 Agent PCR genesis，经专用 `ak.self.agent.command.provision.v1` 一次原子提交主人 PCR 的 `ak.agent.provision` 与绑定同一出生承诺的 Agent PCR `ak.realm.create`（共同生效或整组回滚，无分步待创世态）。首次 key 授权、Profile 与其他业务子状态分别提交。 | 安装后，Service 原签 `ak.realm.actor.create` 建立 Bot，候选主体独立证明持钥。轻量 Ghost 由 `ak.realm.ghost.create` 建立，仅绑定外部 tuple，不建立个人 Device 或 PCR。 |
| Actor Profile `actor_kind` | `agent` | Bot 为 `bot`。轻量 Ghost 使用创建资料及后续资料更新，不建立独立 Realm Actor Profile。 |
| `accountable_principal_ids` | 指向 controller principal，显式 `ak.identity.accountability_grant` | Realm Profile 不得携此字段。按各自创建原件及当前管理关系核验，不使用账号 accountability grant。 |
| Runtime credential | Runtime 本地生成 key 并出具目标绑定 PoP；主人设备通过 `ak.self.events.command.submit.v1` 原签并提交 `ak.agent.key.authorize` | 管理调用使用 Service 签名。Bot 使用独立控制方法和 Device，轻量 Ghost 由受管桥接网关代发，widget 另用 §17 的 宿主代理授权。 |
| Session 路径 | `POST /_arkret/gate/account/session-grants` + `proof.proof_kind="agent_key_proof"` | Realm Bot、桥接网关与 Ghost 均无 SessionGrant，不借普通 Account 或个人 Agent 登录；Service、control 与 Device 凭据互斥，各按实际操作验独立权限，业务仍核当前安装、grant、双 gate 与 Device generation |
| 撤销 | 经 `ak.self.events.command.submit.v1` 提交 `ak.agent.pause` / 单一 `ak.agent.deactivate` lifecycle Event；terminal parent gate 使 child authority ineffective，cleanup 非前置 | 安装／业务 grant 撤销阻断对应 scope 的新业务；owner／governance gate、Device 撤销、代次重置与独立恢复许可分别执行；不因卸载抹掉身份或历史，也不隐式恢复业务 |
| Realm policy | Realm policy MUST 单独允许 Agent（`ak.profile.agent_provisioning.v1`） | Realm policy MUST 单独允许 Applet base Bot-only（`ak.profile.applet_service.v1`）；Ghost Actor / portal bridge 需额外声明 `ak.profile.applet_bridge.v1` |

**Realm policy MUST 至少能分别控制 Agent、Bot 与 Applet/Ghost provenance**：部署可以禁止用户创建或使用 Agent，同时允许管理员安装 Applet Bot/Ghost Actor，也可以反向配置；这些类别不得被合并为一个不可区分的 "automation allowed" 开关。

`ak.profile.agent_provisioning.v1` / `ak.profile.sidecar.v1` 只覆盖 Agent 路径；Ghost Actor / Bot 不走 Agent provisioning，也不得进入独立 Sidecar 对象的 desired/effective access。

面向 Realm 全体成员、并由组织或 Realm 运维的知识库问答、moderation、workflow 等共享机器人，不得建模为“没有 owner 的 Agent”。Agent 必须有可验证的人类 / 组织 controller，且不能脱离该 controller 的 Realm membership 单独存留。此类共享机器人 MUST 作为管理员安装的 Bot 接入：Applet service / registration 是其 lifecycle 与 accountability 根；只有需要代表外部网络中多个独立主体时才进一步 provision Ghost Actors。单一共享 Bot 不需要为了满足该规则虚构一个 Ghost Actor。

### 3.5 Portal Realm

外部网络 location 在 Arkret 中的镜像 Realm。例如 Slack channel、Discord guild channel、GitHub issue discussion。

## 4. Applet Registration

Applet MUST 有签名 registration。注册材料 MAY 由 Realm owner、组织管理员或 registry 验证；formal Realm Event 的准入与 capability 判定由 controlling Station 负责。

Applet 进入某个 Realm 的 capability MUST 由该 Realm owner、Realm admin 或 Realm policy 明确授权的 administrator actor 签发，并由 controlling Station 的 authorization capability 校验。仅凭 Applet 自签 registration、namespace claim 或外部 registry 收录不得写入 Realm；缺少该 grant 时，任何 Applet 通过 transaction push、Event submit 或 delegated signing 引入的 Realm 写入 MUST 拒绝，code=`applet_registration_unauthorized`。

**机读授权门(normative)**：上述"由 Realm owner/admin 授权 install / grant"绑定到机读 capability gate——`ak.applet.registration` 是 `ak.realm.admin` capability action 的目标 event kind(见 [`capability-action-registry.json`](../../artifacts/registry/capability-action-registry.json) 中 `ak.realm.admin.target_event_kinds`)。提交 formal fixed set 的 admin actor MUST 持有覆盖目标 Realm 的 active `ak.realm.admin` grant；Station 的 authorization capability 负责校验该授权，内部 worker 不产生独立 wire role 或替代授权门。reducer 校验失败时整个本地事务 MUST 拒绝，code=`applet_registration_unauthorized`。`ak.applet.registration` 在数据面仍是 `service_attested`(注册载体真实性),`ak.realm.admin` 门控的是"谁有权安装"，二者并存:注册被服务背书不等于被授权安装。

示例：

```json fragment
{
  "kind": "ak.applet.registration",
  "applet_id": "ak:applet:21532600-0000-7000-8000-000000000000",
  "service_id": "ak:did_core:webvh:z6Mkw8qTnL4rP2vXkBqM9wTyHfJgRdN3sV6cKuYi5oXtAeB1Z",
  "expected_commit_id": null,
  "controller_principal_id": "ak:did_core:webvh:z2dmjQyDxVnosYTzHAMbzYDRZkVrD32ea9Sr2XNs8NkgMB5mn",
  "base_url": "https://slack-bridge.example/applet",
  "claimed_profiles": [
    "ak.profile.applet_service.v1",
    "ak.profile.applet_bridge.v1"
  ],
  "protocols": [
    "slack"
  ],
  "namespaces": {
    "realms": [
      {
        "exclusive": true,
        "pattern": "slack:team:*:channel:*"
      }
    ],
    "handles": [
      {
        "exclusive": true,
        "pattern": "slack.acme.example/*"
      }
    ]
  },
  "events_subscribed": true,
  "signals_subscribed": false,
  "rate_limited": true,
  "requested_scopes": [
    "ak.realm.discover",
    "ak.object.read",
    "ak.strand.create",
    "ak.applet.bridge_error",
    "ak.message.create",
    "ak.relation.create"
  ],
  "registration_epoch": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "webhook_signature_policy": {
    "kind": "http_message_signature",
    "key_ref": "did:webvh:z6Mkw8qTnL4rP2vXkBqM9wTyHfJgRdN3sV6cKuYi5oXtAeB1Z:slack-bridge.example#server-key-1",
    "accepted_signature_algorithms": [
      "ed25519"
    ]
  },
  "proof": {
    "verification_method": "did:webvh:z2dmjQyDxVnosYTzHAMbzYDRZkVrD32ea9Sr2XNs8NkgMB5mn:acme.example#admin-key-1",
    "created_at": "2026-04-26T00:00:00.000Z",
    "signature": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
  },
  "created_at": "2026-04-26T00:00:00.000Z"
}
```
### 4.1 Registration 规则

- `applet_id` MUST 稳定。
- `service_id` MUST 是稳定 service `did_core_id`；注册时提供的 `did` 必须经 adapter 投影到它，当前endpoint通过method验证的DID服务入口取得并绑定package的HTTPS base_url。
- `controller_principal_id` MUST 是 controller `did_core_id`；复制到 registration 的 package proof VM 的 bare `did` 必须经 adapter 投影到它并通过签名验证。
- 归属须核 Bot 的 `ak.realm.actor.create` 或轻量 Ghost 的 `ak.realm.ghost.create`，并核当前管理关系；registration不钉住默认Bot，Service不能成为同主体Bot。
- `claimed_profiles` MUST 从已验证 package 原样复制到 durable registration，至少包含
  `ak.profile.applet_service.v1`；profile-bound authority 只读取 accepted Event，不得读取
  preview/package cache。
- `namespaces` MUST 明确声明，不能默认为全网。
- exclusive namespace 冲突时，registry 与执行安装准入的 Station MUST 拒绝后注册者，code=`applet_namespace_conflict`；冲突判定算法（含通配符对通配符）以 [`applet-schema.md` §2.1](./applet-schema.md#21-exclusive-namespace-冲突判定normative) 为唯一规范源。剩余 Realm／handle namespace 的每条 pattern MUST 满足 [`applet-schema.md` §2](./applet-schema.md#2-namespace-pattern) 的形状约束，否则 code=`applet_namespace_pattern_invalid`。
- `requested_scopes` 只是请求权限，不是实际授权。
- 实际权限 MUST 通过 capability grant 授予。
- `registration_epoch` MUST 进入 payload required 字段，并严格按 [`applet-schema.md` §1.0.1](./applet-schema.md#101-registration_epoch-transcript-与计算算法normative) 的 closed transcript、集合排序、JCS、域分离与 SHA-256 步骤覆盖 canonical derived registration、service DID Document digest/version evidence、accepted signing key set、endpoint/auth material。grant 存储与匹配只绑定该 epoch；reducer/verifier 仍 MUST 展开已接纳的 epoch evidence，校验其 DID Document digest / signing key 与 epoch 捕获值一致。初次接纳、续订、已知失效与明确 current 操作按 applet-schema 的刷新规则验证；同 accepted epoch 的普通发送不要求重新在线解析 DID。
- `proof` MUST 是已验证 package controller DID detached proof 的逐字副本，验签方在本地重算的 `payload_digest` 覆盖 canonical package（不含 package `proof` 自身）；空对象、旧 `event_digest` 或与同一安装 package 不同的 proof MUST 以 `schema_violation` / `proof_invalid` 拒绝。formal registration Event 由安装管理员自己的 Event proof 覆盖，并由接收 Station 加 admission proof；不得把 package proof 当作 Event proof。

## 4a. Applet Package 与安装聚合操作

开发者发布 Applet 时 SHOULD 发布 controller-signed **Applet Package**。Package 是分发对象，不是 Realm history event；进入协议事实前 MUST 派生为 `ak.applet.registration` payload，并由获授权的 Realm administrator actor 通过 Station 的安装聚合操作签发实际 grant。

Package 最小字段以 [`applet-schema.md` §1a](./applet-schema.md#1a-applet-package-schema) 的字段参考表为唯一规范源；本节不重复维护字段表。Package MUST NOT 自行授权写入 Realm。Package 接受、registry 收录、namespace claim 或 `requested_scopes[]` 出现某 action 都不得被 reducer 解释为 grant。`registration_epoch` MUST 随 claimed profiles、namespace、base URL、webhook auth、endpoint key、requested scopes、widget origin、E2EE request、receive/rate-limit 行为或 DID/key evidence 改变而改变。

Package -> registration 派生映射同样以 [`applet-schema.md` §1a](./applet-schema.md#1a-applet-package-schema) 的映射表为唯一规范源。本节只补充安装语义：派生出的 registration 成功写入仍不授权；只有随后签发的 grant 与 `(applet_id, service_id, effective_scope, registration_epoch)` 绑定并保持 active，Applet 才取得对应 scope 的 effective install。

registration 的历史资格使用 [current-state §2](../sync/current-state.md#2-领域-selector-与-revision) 的 `applet_registration` 实例。连续重申同一 registration_epoch 及全部 security bindings 不产生新实例；真正替换时关闭旧实例，改回相同业务值仍是新的 Event 实例。旧实例被关闭排除的 Event 不因同 epoch 再出现而复活。effective install 另展开实际 grant、scope、membership 与 controller 等依赖，不能合成 install generation 或以 service-local fence 冒充已确认 revoke。

## 4b. Install Preview / Commit / Revoke

**公开安装边界。** 在 Realm 治理下，安装的权威身份 MUST 为 (registration_instance_event_ref, parent_grant_id)。前者是 parent 接纳时活跃登记实例的创世 EventId，后者由管理员原签 parent 的 EventId 重标为 GrantId。安全重申保留创世引用。管理员撤销、卸载须在同一治理事务先将原签 ak.capability.revoke 提交到公开 realm 流，登记替换或撤销的公开 Commit 也关闭对应实例。重装必须签发全新 parent，已关闭登记重开还须全新创世引用。即使 epoch 相同，旧 child 亦不得沿用。install_handle 只标识管理回执，本地标志不能决定公共授权。

Service安装与managed主体创建 **MUST** 分离。安装只在一项exact effective_scope接纳管理员原签的
`ak.applet.registration`与实际`ak.capability.grant`；它不创建Bot/PCR/Profile、不要求默认Bot、不直接改写其它scope的grant。同 Service 登记替换对其它scope的epoch依赖失效，必须按下文预览并分别重新授权。
registration不携bot_actor_id或applet_actor_id。一个 Applet 可管理多个 Bot 和轻量 Ghost，也可以不管理任何主体。inventory 从已接纳的创建原件和当前管理关系派生；
新增主体不改变Service registration epoch。

preview 使用 `ak.self.applet.install.read.preview.v1`，输入 `applet_package` 与闭合未签名的管理员安装意图 `install_intent`（固定目标 Realm、Applet、Service、范围、授权主体、资源、动作、约束、签发时间、权威引用、`expected_registration_epoch` 与独立校验的 `expected_commit_id`，签名前即可看见精确影响，无需先预签管理员 Event），返回 canonical `InstallPlan`（使用闭合的 `planned_registration_projection` 保留预期 epoch 而省略仅提交时才携带的 `registration_epoch_evidence` 与管理员签名字节；成功体仅含 `{plan}`，不回显摘要；只披露当前治理站可证、有权披露且确实共用同一登记的失效影响，当前有效范围仅 Realm，若无共同依赖则为空）。
InstallPlan 的 `approved_scopes[].constraints` 是对应 scope 的 canonical `GrantConstraint[]`；预览、摘要和提交 MUST 保留每项原始约束，不得提升为未限定 scope 的根字段或跨 scope 合并。`planned_events[]` 仅携带已登记 durable `event_kind` 与其对应计划投影或 payload 的闭合联合，不是已签名的 `event_submission`，不得带 envelope、proof 或 HTTP 元数据。

安装意图的 `expected_registration_epoch` 必填，采用 `sha256_digest`。首次安装也须提交摘要，逐字匹配包、计划和提交时使用登记证据独立重算的安全版本。禁止将其转为十进制、截断或以包摘要替代。独立的 `expected_commit_id` 不得省略，显式 null 仅断言无当前登记，更新须精确匹配登记的 StreamCommitId。预览检查两项条件，接纳事务重新检查。任何不符均零写入拒绝。

安装授权按以下步骤投影。每项输入只允许 `actions` 和可选的 `constraints`，拒绝旧的 `resource` 和 `subject_actor_id`。

1. 对每项输入生成恰好一个 `ak.capability.grant` 和一个 `scope_grant`。授权的唯一资源为 `{"kind":"realm","realm_id":effective_scope.realm_id}`，主体为 `ActorId.service(service_id)`。授权的 Realm 取自有效范围，`issuer_actor_id` 取 `install_actor_id`，`issued_at` 取意图同名字段。按 `authority_ref` 解析同一 Realm 的已接纳权威来源，以该来源及其已验证的代次构造 `issuer_authority_refs`，不得推测代次或替换来源。
2. 单项动作须同时属于 `approval_request.approve_actions` 和包的 `requested_scopes`，按 UTF-8 字节升序去重。额外约束须是标准 GrantConstraint 数组，省略与空数组等价。投影必须含且仅含一个 `authority_control` / `applet_authority` 约束，绑定本意图的 `applet_id`、`executed_by=ActorId.service(service_id)`、`registration_epoch=expected_registration_epoch`。缺失则补齐，完全相同则去重，冲突即拒绝。约束按各项 JCS 字节升序去重，同一授权与计划中的约束逐项相同且非空。
3. 规范化后重复的授权整项拒绝，不得拆分、合并或裁剪。按每项 JCS 字节升序排列 `approved_scopes`。在 `planned_events` 中登记投影固定排首位，随后按各授权 payload 的 JCS 字节升序排列。客户端对实际展示的完整闭合计划 P 计算 `plan_digest = "sha256:" || lowercase_hex(SHA256(JCS(P)))`。Station 在提交锁内从原签事件集合、包及当前权威状态独立重建同一计划，核对摘要、`registration_epoch` 和 `expected_commit_id` CAS，禁止修改原签。展示依据有任何变化时必须重新展示并确认。遇到未知字段、非法约束、动作越界、绑定冲突或事件集不一致，均零写入拒绝。

commit 使用 `ak.self.applet.command.install.v1`，提交一次管理员完整原签 Event 集合（`registration_event`、`capability_grant_events`）、`plan_digest` 及 `Idempotency-Key`；
Station 在认证调用方并核验目标 Realm 当前 `ak.realm.admin` 与披露资格后，在提交锁内按固定优先级分派：
1. **同键查重**：命中同一 `(authenticated caller, operation, Idempotency-Key)` 保留窗口记录时，规范请求体逐字节一致则原样恢复首次 `200` `AppletInstallResponseBody`；规范请求体不同则立即返回 `409 duplicate_conflict`（`fail_terminal_no_retry`），零写入。
2. **换键同原签原件恢复**：`Idempotency-Key` 不同，但认证调用方、Station、安装目标 `(realm_id, applet_id, service_id)`、完整规范请求体以及全部内嵌原签 `registration_event` 与 `capability_grant_events` 字节均与本站在保留窗口内已接纳的一笔安装完全相同时，仅当该笔已接纳安装实例当前仍有效（未被卸载撤销且登记实例未被后继登记替换）且调用方仍具当前披露资格时，不重做 `expected_commit_id` 前态比较、不新增授权或推进修订，将新幂等槽绑定并返回原 `200` `AppletInstallResponseBody`；若该安装或登记实例已被撤销／替换，或仅业务字段相同而重新签署了新 Event，则严禁按原回执恢复（防止复活已撤销资格或虚报活跃安装），继续走下方首次接纳校验。
3. **首次接纳前态与计划重算**：对未接纳的新原签集合，在已核实 `ak.realm.admin`（失权返 `403 applet_registration_unauthorized`／`capability_denied`，权威切面暂不可用返 `503 revision_unavailable`）后，**先**核对已签 `registration_event.payload.expected_commit_id` 与目标 `(applet_id, service_id)` 当前 `applet_registration` 行的 `revision.commit_id`（`null` 仅匹配 `never_written`）；前态失配立即返回 `409 failed_precondition` 与 `reason_code="commit_revision_mismatch"`（`recovery_class="resync_state_and_rebase"`，自动重提预算为 `0`，禁止在 Problem 中泄露当前行），不得误报摘要错误。仅当前态 CAS 匹配后，才重算实际影响、package/controller proof、epoch/DID endpoint、安全网络目标与 namespace，并将重算的规范 `InstallPlan` 摘要与提交的 `plan_digest` 逐字比对；重算摘要不相等时返回 `409 failed_precondition` 与 `reason_code="applet_install_plan_mismatch"`（`recovery_class="resync_state_and_rebase"`，自动重提预算为 `0`），零写入并要求管理员重新预览确认。
basis.registration_event、capability_grant_events 的 Event bytes、issuer 和 actor **MUST** 是同一真实管理员原签，
Station 不得代签或重写。各 grant 的 concrete subject **MUST** 是本 Service `ActorId.service`，范围不超过审批与 exact install。registration／Grant／Revoke 原 Event.scope_ref 与 covering Commit MUST 使用所属 Realm stream；payload Grant.resources 与 plan.effective_scope 仍 exact 为获批 Realm，不能把效果 scope 当成治理位置。
失败零写；registration/grants、projection、幂等 accepted outcome 同一耐久事务可见；相同 canonical 请求恢复原结果，异内容 `duplicate_conflict`。
安装不需要先调用 managed author 接口，也不生成一个不存在的 Bot signer context。

有效安装键是`(applet_id,service_id,effective_scope)`。realm scope只含kind/realm_id；
不同scope拥有独立grant、current资格和撤销，不复用另一个scope的authority。安装主体必须是scope当前governance Station；
跨Station安装不是一个分布式原子事务。重申同一registration epoch仍按registration实例/current规则，替换关闭旧实例；
旧失效Event不得因业务值相同而复活。

Bot 由获准的 Applet Service 在本地完成候选创作（保留端点持钥证明、Service 原签、专用 `request_id` 与密钥/候选跨重启和换任的耐久冻结），通过配置执行响应交回原签创建候选。首次登记必须同时满足治理站签发依据与候选期限，禁止管理员代签。轻量 Ghost 创建使用 `ak.realm.ghost.create`，由实际安装范围的合法 issuer 授给 Bridge Service，按 [Realm 主体 §3.1](./realm-actors.md#31-轻量-ghost-创建接纳normative) 验证。
Realm admin可通过profile明确登记的创建action初始签发规则批准这两项；只拥有creation grant不能下放业务权限。
每项创建grant和业务parent均带applet_authority，exact applet/service/epoch，遵循[精细治理](../authz/managed-governance.md)。

G 必须在同一 Realm 权威流和安装锁内，以 `(applet_id, service_id, effective_scope, registration_event_id)` 分别限制三类活跃库存。初装及追加授权、受管主体创建／入群／管理权转入、Widget 令牌签发均须在落笔前核验整批变更后的有效安装授权及依赖该安装驻留的受管成员各不超过 64 项，活跃 Widget 令牌不超过 256 项。超过任一上限返回 `409 limit_exceeded` 并回滚全部写入。计数与预览、提交采用相同口径，按各自权威切面排除已撤销或过期的 Grant、转交或独立驻留的成员以及 `invalidated_at` 非空或 `expires_at <= evaluation_time` 的令牌。并发争用最后名额时只能有一个成功。

每份计划必含创世登记 `registration_event_id` 和按 `(registration_event_id, fence_scope)` 升序去重的闭合对象数组 `planned_fence_refs`。依模式只列新建围栏，运行期为 `{"registration_event_id": <registration_event_id>, "fence_scope": "runtime"}`，Widget 为 `{"registration_event_id": <registration_event_id>, "fence_scope": "widget"}`。全量模式取二者中尚未立起的子集，单模式只选自身。首次零令牌 Widget 撤销仍建围栏，同一安装再次预览则为空。两字段均纳入计划摘要。重装即使沿用登记 epoch 也须更换创世登记，旧计划以新键提交须返回 `409 failed_precondition` 并零写入。

卸载预览与提交使用同一 `AppletRevokePlan`。G 在同一 Realm 权威流锁内按当前完整快照重算计划，并核对 `sha256(JCS(plan)) == request.revoke_plan_digest`、管理员原签、成员状态机及每个 Grant 的 `expected_commit_id`。按计划顺序一一对应，不许重复、夹带或遗漏。过期或 CAS 失败整组零写，需重新预览、确认并签名。

- `revoke_widget_only` 只失效计划内 Widget 令牌并设置相应 Widget 围栏。两组 Event 与对应意图 MUST 均为 `[]`，不得触碰运行期授权和成员。
- `revoke_runtime_only` 和 `revoke_all` 覆盖本 `(applet_id, service_id, effective_scope)` 全部有效 Grant。仅当成员的 current manager 仍为该 Service、准入依赖本安装且丧失全部合法驻留资格时才列入退群计划。已转交或持独立资格的主体不得移出。前者保留独立 Widget 令牌，后者同时撤销计划内 Widget。
- G 在单一本地耐久事务内先按序提交能力撤销再按序提交退群，逐条分配同一 Realm 流的独立连续 `stream_position` 并签发各自 StreamCommit。同事务写入适用的令牌失效、围栏及终局回执，任一失败均回滚。生效即阻断所涉业务和材料交付，不等外站清理。受管端点丧失最后 MLS 持钥资格时，同事务推进相应作用域的 `current_key_access_revision`，获胜 Remove Commit 覆盖该修订前拒收新应用密文。保留其它 scope 独立合法路径与历史。
- G 将 `(caller, applet_id, Idempotency-Key)` 绑定到完整规范请求摘要。认证后先查重，同键同文重放原终局，同键换计划或任何正文均返回 `409 duplicate_conflict`，不得重新执行。响应见 [§1c](./applet-schema.md)。

registration current 在 Realm 内按 `(applet_id, service_id)` 独立定位。registration Event 的 scope_ref 与 current source_stream_ref **MUST** 为所属 Realm stream。登记与 scope grants 在同一治理事务接纳。管理员签名的 registration payload **MUST** 带 `expected_commit_id`：null 仅表示该 Service 从未登记，否则须等于该对的 current revision；它不进入 publisher package 或 registration_epoch。管理员通过原 exact current read 按该 selector 取前态，仍核目标 Realm 的 ak.realm.admin；缺项只能在完整历史证明下返回 never_written。首次并发登记或旧前态提交只有一个可接受，失败零写；exact 已接受请求重试恢复原结果。连续同 epoch 且全部安全绑定相同的重申保留原授权实例的起点，其它更新只关闭本 Service 的旧实例。实例连续性不等于 current revision 不变：每个新接受的登记 Event 都按 set 投影更新 current snapshot／source／revision；只有原 Event／原请求的 exact 重试复用原结果。

同 Applet 新 Service **MUST** 验 package proof 的 controller_principal_id 与原已验证 Applet 发布者相同及其当前合法签名权；仅相同 AppletId、名称或取得数据库副本不能通过。新增 Service 不修改旧登记／epoch，也不继承旧安装或 grants。同 Service 更新若使其它 scope 的旧 epoch 业务失效，preview warnings **MUST** 明示该 Service 实际受影响的 scope；scope 独立重新授权，不得影响另一 Service。

InstallPlan、revoke 请求／计划、Bot preview 和配置 intent **MUST** 明确 service_id，且与 basis、package、原签 Event、plan digest、原意图及目标 endpoint 一致。authority material 与入站 transaction 的 Service 唯一取自已认证 HTTP 来源；material outcome 回显该 Service，current_binding 只判断它自己的 scope。配置已有主体另核其 accepted manager；new_bot 的选择由 intent.service_id 固定，执行／重试不得改投“最新”Service。portal、widget 与非主体 transaction 亦按实际安装与来源选择，不向多个 Service 广播私有内容。配置意图的 Service 一旦固定，不能通过重试改写。非主体 alias／namespace 命中多个 Service 时，调用者必须先选定已有的精确 Service 安装；未能消歧则拒绝，不取首条、不以最新登记裁决归属。目标 Service 仍由实际 endpoint 和已签 Destination-Service-ID 绑定。

精确 installation Policy target **MUST** 包含 Service；明确的全 Applet／Realm Policy 和聚合 quota 继续覆盖所有 Service，不因多登记重置额度或规避 deny。省略 Service 的精确撤销请求不合法，不解释为撤销全部。Ghost tuple 唯一键为 Realm＋protocol／instance／external_user_id，Bot 创建幂等继续为 Realm＋Applet＋request_id（preview basis 与 `ak.realm.actor.create` 候选共享逐字相等的 `ak:request:<uuidv7>`），不增加 Service 维度；并发只能创建一个身份。其它 Service 查询同 tuple 不取得私有原件或管理资格，只有当前 caller／原意图有权的结果可交付，不能借 duplicate 恢复泄漏另一 Service 的结果。

## 5. Namespace

Namespace 用于决定：

- 哪些 Realm / portal alias 属于 Applet
- 哪些外部主体与位置可由 Applet 映射；namespace 不授权把群内容投递到 base_url

Namespace 不等于 capability。  
Namespace 命中只表示“这个 Applet 是该名称空间的处理方”。

**Namespace 命中不是归属证明（normative）**：namespace 命中只是**路由与排他判据**，**MUST NOT** 被解释为归属证明或授权。Bot 的归属由已接受的 `ak.realm.actor.create` 建立，轻量 Ghost 的归属由已接受的 `ak.realm.ghost.create` 建立（§9.1）；凡该证据可达的判定点，实现 MUST 展开并校验该证据，MUST NOT 以 pattern 命中替代。

namespace 仅用于路由候选和 exclusive 冲突检测，不证明主体已创建或已获授权。治理方从自己的私有控制流核验受管主体的完整 RealmActorId 与当前 manager，或按 §9 核验完整 Ghost 身份、映射与状态；获准业务接收方只取得必要历史 signer fact，不以 namespace 替代原件与当前授权。

该总则与 [`../authz/constraint-schema.md` §7.3](../authz/constraint-schema.md#73-applet-授权绑定constraint_subkindapplet_authority)（grant 的 `executed_by` 不得仅凭 namespace wildcard 签发）以及 §11 规则 4（delegated 代表真人时不得仅凭 wildcard 命中通过）的既有收紧一致；那两条是本总则在具体路径上的实例，不是例外。

### 5.1 Actor Namespace

Actor DID namespace 不属于 v1 Applet package／registration；`namespaces` 只含 realms 与 handles，携 actors（包括空数组）是未知字段并 MUST 拒绝。Realm Bot 依 accepted create 与 current manager 判归属，轻量 Ghost 依 §9 核验创建原件、映射与当前状态，不以 DID 地址匹配、排他占用或接管名单判定。普通账号委托继续核完整 Account、实际 executor、本人 grant 与全部授权上界，不新增账号域名限制，也不允许 Applet 查询或接管普通账号目录。

### 5.2 Realm Namespace

Realm namespace 适用于 portal Realm。

```json fragment
{
  "exclusive": true,
  "pattern": "slack:team:*:channel:*"
}
```
### 5.3 Handle Namespace

Handle namespace 适用于外部用户或 location 的人类入口。

```json fragment
{
  "exclusive": false,
  "pattern": "slack.acme.example/*"
}
```
## 6. Applet Capability

注册 Applet 后，Realm owner 或组织管理员 MUST 显式授予 capability。

示例：

```json fragment
{
  "issuer": "did:webvh:z2dmjQyDxVnosYTzHAMbzYDRZkVrD32ea9Sr2XNs8NkgMB5mn:acme.example",
  "subject": "did:webvh:z6Mkw8qTnL4rP2vXkBqM9wTyHfJgRdN3sV6cKuYi5oXtAeB1Z:slack-bridge.example:bot",
  "authorization_scope": {
    "realm_ids": [
      "ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5"
    ],
    "actions": [
      "ak.strand.create",
      "ak.applet.bridge_error",
      "ak.message.create",
      "ak.relation.create"
    ]
  },
  "constraints": [
    {
      "constraint_kind": "scope_limitation",
      "effect": "allow",
      "allowed_data_labels": [
        "public",
        "internal"
      ]
    }
  ],
  "expires_at": "2026-07-26T00:00:00.000Z"
}
```
scope 限制 MUST 只使用 [`authz/constraint-schema.md`](../authz/constraint-schema.md) 登记的 `scope_limitation` 字段（如 `allowed_data_labels` / `allowed_endpoints` / `allowed_*_container_refs` 等）；与具体 Applet install 的安全绑定 MUST 另外使用标准 `constraint_kind="authority_control" + constraint_subkind="applet_authority"`，完整携带 `applet_id`、`executed_by`、`registration_epoch`。创建 grant／Service 业务 parent 的 executor 为 accepted Service ActorId；受管 terminal child 的 executor 为其具体 Bot 或桥接网关 Realm actor subject，唯一受限重绑定与普通收窄按 [managed-governance §4](../authz/managed-governance.md) 校验。§5.1 accepted 主体／受管 current manager 与 §11 Event envelope 的 `applet_id` / `authorization_ref` 是使用时的交叉校验，不能替代 grant 自身的绑定。

普通业务写入时，除非 Applet 拥有 effective grant，或以委托授权身份显式代表已授权 actor 行事（此时 MUST 满足 [§11](#11-masquerading-与-delegated-agent) delegated agent 的全部字段 `executed_by` / `authorization_ref` / `applet_id` 与对应 reducer 校验），否则 Applet MUST NOT 向 Realm 写入。`ak.key_backup.active_series` 只限 Human `account_actor` 在自身 PCR 流内提交。

## 7. Applet API

`ak.self.applet.command.revoke.v1` 两组各至多 64 项。每个提交项只含 `event` 和可选 `approval_signatures`。事件必须是管理员 Account 原签的 `ak.capability.revoke` 或 `ak.member.state`（`leave`），可选成员仅限 Grant `authorization_ref`。必填的 `payload.reason` 与计划 `reason_code` 逐字相同，须匹配 `^[a-z][a-z0-9_]{0,63}$`。每票目标均为本 Event，绑定 EventId、`sha256(JCS(event))`、本撤销操作 ID 和对应动作。仅允许 grant、realm_governance 两层，各至多需要 8 票，允许按资格兼计，名单不交时最多合计 16 票。缺票不得放行，禁止借用其他专用准入证明。

按单项 8 票预留 27,568 B、16 票预留 52,216 B，外框预留 902 B 并为每项预留 1 字节分隔符。128 项双层预算为 6,684,678 B，小于 8,388,608 B 的非流式 JCS 硬上限。实现 MUST 另核完整正文，不能拆分原子操作。见 [满载签名向量](../../artifacts/fixtures/applet-revoke-atomic-fixture.json)。

Applet API 是 Arkret 节点调用 Applet 的接口。  
Applet 调用 Arkret 节点时使用常规 Events API / Station sync surface / authz API。

Base URL 来自 registration 的 `base_url`。

**出站网络目标策略（normative，SSRF 防护）**：node 在向 Applet registration `base_url` 主动出站（transaction push、ping、describe、resolve 等任意 server-side fetch，含 redirect / Alt-Svc 后实际目标）之前，MUST 执行 [`../sync/api-conventions.md` §11.2](../sync/api-conventions.md) 出站网络目标策略；命中云 metadata / 内网 / 回环等禁止地址类别时 MUST 拒绝出站，`base_url` / webhook endpoint 的 scheme MUST 限 `https`。§4b registration preview / commit 时 MUST 对 `base_url` / webhook endpoint 预检该策略。§7.3.1 的逐次来源签名只证明"是这个 Applet"，不证明"目标 IP 合法"，二者 MUST 同时满足。

**Applet 相关事件、动作和操作（normative 区分）**：必须先识别字段角色，不能从 `ak.applet.*` 前缀推导用途：

- **Event kind（进 Realm history）**：`ak.applet.registration` 与 `ak.applet.bridge_error`。这些是 durable Arkret Event，进入 Realm history，由 reducer 按 schema 校验；`ak.applet.bridge_error` payload 以 `artifacts/schemas/event-payload.schema.json` 与 `applet-schema.md` §7 为权威。Applet runtime 的调用进度、私有 session id、opaque params/detail 与实现状态只属于 operation response/stream 或部署本地状态，MUST NOT 写入共享 Realm history；跨实现有意义的业务结果必须落为既有 Event、Strand、Message、Relation 或封闭的 result artifact。
- **Capability action**：例如 `ak.applet.configure`、`ak.applet.join`；完整值和 Event 映射以动作表为准，不从 Event 或 HTTP 名称推导。
- **operation（HTTP，不进 history）**：本节表中的 edge operations 与 §4b 的 install/revoke operations 是 HTTP API operation 标识符，只描述 Arkret 节点 ↔ Applet 或 self/admin aggregate operation 的请求/响应绑定，本身不是 wire Event，不进入 Realm history。

`ak.edge.applet.transaction.command.submit.v1` 在 v1 artifacts 中只作为 operation 存在，指 §7.3 的 transaction push HTTP 调用；它 MUST NOT 作为 durable Event kind 或 transaction-origin Event 写入 Realm history。transaction push 的幂等记录属于 Applet service / transport audit log；Applet 写入 Arkret 的事实由具体 Event Envelope 的 signed `applet_id`、适用 `external_ref`、event signature 与其正式 admission 表达；普通业务另携真实 `authorization_ref`／capability grant。

字段级接口索引：

本表 **surface / 调用方向** 列区分 Applet `edge` 管理端点与 Station `self` aggregate。安装／撤销由管理员原签发起；Bot preview 与 Bot 创建由已安装 Applet Service 原签 RFC 9421 发起，不能用管理员 session 代替。transaction 的 Applet→Station 与 Station→Applet 方向也必须分别核验来源。各 operation 的认证合同以 operation registry 为准，实现不得套用同一鉴权模型。

| operation | surface / 调用方向 | 必填字段 | 可选字段 | 响应字段 | 约束 |
| --- | --- | --- | --- | --- | --- |
| `ak.edge.applet.read.ping.v1` | edge（节点→Applet） | 无 | 无 | `applet_id: id`; `service_id: did_core_id`; `protocol_version: string` | 可公开，但不得泄露 private namespace。 |
| `ak.edge.applet.read.describe.v1` | edge（节点→Applet） | 无 | 无 | SDK `ServiceDescribe` | public mode 只返回 canonical discovery capabilities；不得私定义 Applet describe DTO。 |
| `ak.edge.applet.transaction.command.submit.v1` | edge（双向） | `header.Idempotency-Key: string`; `applet_id: applet_id`; `source_id: did_core_id` | Applet→Station 携非空的 `events: EventEnvelope[]` 或 `signals: SignalEnvelope[]`，也可同时携带；Station→Applet 仅用独立的 `authoring_context` 管理分支（§7.3.2） | `status: enum(accepted,partial,rejected)`; `committed_event_refs: CommittedEventRef[]`（accepted/partial 必填，可为空）; `rejected: object[]?`; `retry_after_ms: int?` | 成功不能只返回 status；每个 durable accepted Event 都必须以 Event/Commit/stream/position 四元组定位。signals-only 成功返回空 refs。rejected 分支不得携 `committed_event_refs`。字段集权威来源是 [`applet-edge-operations.schema.json`](../../artifacts/schemas/applet-edge-operations.schema.json) 与 [`applet-schema.md` §7](./applet-schema.md)。除 §7.3.2 的历史创建结果确认外，接收方 MUST 以 exact `applet_id + source_id` 选择唯一 active registration/current epoch，再验证 full/VM 投影、HTTP signature、Event 与 Commit 签名和绑定、current manager 与对应 admission；普通业务另核真实 capability／普通账号委托；不得按 service id 任取首条 Applet。replay key 是 `(applet_id, source_id, Idempotency-Key)`。 |
| `ak.edge.applet.actor.read.resolve.v1` | edge（节点→Applet） | 无 | `actor_id: ActorId.realm` | `exists: boolean`; `actor_id: ActorId.realm?`; `display_name: string?`; `external_ref: object?` | 正文必须提供闭合的 ActorId.realm，受管分支按 accepted creation／current manager 路由，仅其当前治理 Station 可查；普通账号不使用此受管查询，不得只比较 principal。 |
| `ak.edge.applet.realm.read.resolve.v1` | edge（节点→Applet） | `path.realm_id_or_alias: string` | 无 | `exists: boolean`; `realm_id: id?`; `title: string?`; `external_ref: object?` | 必须命中 portal namespace 或授权查询。 |
| `ak.edge.applet.protocol.resource.get.v1` | edge（节点→Applet） | `path.protocol: string` | 无 | `protocol: string`; `display_name: string`; `icon_blob_ref: string?`; `field_definitions: object`; `instances: object[]?`（entry: `external_instance_id`, `display_name`） | instance list 可要求授权。 |
| `ak.edge.applet.ghost.read.resolve.v1` | edge（Bridge Service→治理站） | query.applet_id、realm_id、protocol、external_instance_id、external_id 均必填 | 无 | exists，命中必带 actor_id、external_ref 和 status | 按 §9 从本 Realm 控制流验证唯一映射，禁止列表与反向审计。 |
| `ak.edge.applet.third_party_location.read.resolve.v1` | edge（节点→Applet） | `query.protocol: string`、`query.external_id: string`、`query.external_instance_id: string?` | 无 | 命中时必须返回 `exists: true`、`realm_id` 和完整 `external_ref`，可附 `title`。确证缺失时只返回 `exists: false`。 | 查询字段必须在 portal namespace 内。实例歧义按 §7.5 拒绝。 |
| `ak.self.applet.install.read.preview.v1` | self（管理员→Station） | `applet_package`; `install_intent`（闭合未签管理员安装意图，签名前可见跨 scope 影响与冲突） | 无 | `{plan}`（契约 `applet-install-authoring.schema.json`） | Station 按未签 `install_intent` 计算精确 `InstallPlan`（使用 `planned_registration_projection`）与稳定 `plan_digest`（不依赖待生成签名字节或 `registration_epoch_evidence`）；`registration_epoch_evidence` 仅在后续 commit 提交的管理员原签 registration Event 中承载。 |
| `ak.self.applet.command.install.v1` | self（管理员→Station） | `Idempotency-Key`; `applet_package`; `authoring_request_basis`; `plan_digest` | 无 | install / commit response 的完整 required 字段集合以 [`applet-schema.md` §1b](./applet-schema.md) 与契约 `applet-install-operations.schema.json` 为权威源 | 只接纳 Service registration 与管理员原签 grants，独立验证 `registration_epoch_evidence` 并投影回同一计划，不创建或复用 managed Actor。 |
| `ak.self.applet.revoke.read.preview.v1` | self（管理员→Station） | `path.applet_id`; `effective_scope`; `service_id`; `reason_code`; `revoke_mode` | 无 | `revoke_plan` | 从同一 durable current snapshot 枚举 exact revoke intents；每个 capability intent 必填同一 Grant 的 `expected_commit_id`，并进入 caller 自算的 `revoke_plan_digest`；见 §4b。 |
| `ak.self.applet.command.revoke.v1` | self（管理员→Station） | `header.Idempotency-Key`; `path.applet_id`; `revoke_plan_digest`; `effective_scope`; `service_id`; `reason_code`; `revoke_mode`; `capability_revoke_events[]`; `membership_state_events[]` | 无 | `revoke_plan_digest`; `effective_stream_head`; `capability_revoke_commit_refs[]`; `membership_state_commit_refs[]`; `applied_fence_refs[]`; `revoked_widget_token_ids[]` | 重算 plan 并逐项校验 signed revoke 的 exact revision；stale 必须重新 preview／确认／重签。Event effect 使用 `CommittedEventRef`；服务本地围栏与已撤销 Widget 令牌分别由同构的 `AppletFenceRef[]` 与 `WidgetTokenId[]` 承载；见 §4b。 |

治理站发送 `ak.edge.applet.configuration.command.execute.v1` 时，仅在 `command=configure` 且 `intent.selection.kind=new_bot` 下必须内联 `authoring_request`。治理站锁定注册 epoch 和当前授权后签发依据，Service 校验签名、受众、有效期、治理站、代次、登记原件、授权、范围、显示名和请求标识与冻结意图一致。重试复用原候选和密钥，禁止反向同步请求。取消和恢复不得重建候选。交付原签结果不等于创建已获准，治理站仍须按提交时权限独立准入。
调用方分配的 `ak:request:<uuidv7>` 必须逐字贯穿预览依据、Applet 原签候选与持钥证明。治理站独立接纳创建时按 Realm、Applet 和请求 ID 去重，不按 Service 分区。同键不同候选字节拒绝为 `duplicate_conflict`，精确重试仍核当前披露权。

**Bot 预览。** 先执行 [服务 HTTP §8.2](../sync/service-http-binding.md)。验签后 effective_scope 或 service_id 缺失、形状非法返回 422 schema_violation。service_id 与已认证来源不一致返回 401 http_signature_invalid。按路径 Applet、已认证来源及精确作用域定位安装，无有效安装返回 403 applet_registration_unauthorized，登记 key_ref 与签名 keyid 不符返回 401 http_signature_invalid。随后验证闭合请求与 display_text_256，失败返回 422 schema_violation。拒绝不写预览、不占 request_id、不扣业务配额、不改审批与登记。防重放、审计和限流照常执行。可用新签名和原 request_id 合法重试。

### 7.1 Ping

```text
GET /_arkret/edge/applets/ping
```

返回：

```json fragment
{
  "applet_id": "ak:applet:21532600-0000-7000-8000-000000000000",
  "service_id": "ak:did_core:webvh:z6Mkw8qTnL4rP2vXkBqM9wTyHfJgRdN3sV6cKuYi5oXtAeB1Z",
  "protocol_version": "1.0"
}
```
### 7.2 Describe

```text
GET /_arkret/edge/applets/describe
```

返回 Applet 支持的协议、profile、namespace、最大交易大小和认证方式。

### 7.3 Transaction Push

```text
POST /_arkret/edge/applets/transactions
Idempotency-Key: <opaque-string>
```

Arkret Station 向 Applet 的 base_url 仅交付管理材料，包括按 §7.3.2 交付已确认 managed Actor 的 authoring 初始化结果；群组 Event／Signal 内容必须通过实际 Bot 或桥接网关的 Device 的原生接口接收，不得发送到 base_url。反向 Applet Service → Station 的 Event／Signal 批次沿既有独立 producer proof、authorization 与 scope 准入。轻量 Ghost 创建按照 [Realm 主体 §3.1](./realm-actors.md#31-轻量-ghost-创建接纳normative) 从具名 Grant 确定安装范围；成功回执的引用指向实际接纳的 realm_control 原件。命中逐条审批的创建使用带审批证据的 self Event submit。

以下是 Applet → Station 仅含 Signal 的请求及成功响应形状。proof 和密文为示例值。

```json schema=schemas/applet-edge-operations.schema.json#/$defs/applet_event_transaction_request_body
{
  "applet_id": "ak:applet:01904100-0000-7000-8000-aaaaaaaaaaaa",
  "source_id": "ak:did_core:webvh:z6Mkw8qTnL4rP2vXkBqM9wTyHfJgRdN3sV6cKuYi5oXtAeB1Z",
  "signals": [
    {
      "scope_ref": {
        "kind": "realm",
        "realm_id": "ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5"
      },
      "sender_actor_id": {
        "kind": "realm",
        "realm_actor_id": {
          "realm_id": "ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5",
          "bot_id": "ak:bot:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5"
        }
      },
      "sender_endpoint": {"kind": "device", "device_id": "ak:device:019640ed-8000-7000-8000-000000000001"},
      "authority_commit_id": "ak:stream_commit:AWn8zXw0Iuqoi0snySz3P5bT_ssUZS1nwhpXchPIvk48",
      "signal_class": "session",
      "sent_at": "2026-07-30T12:00:00.000Z",
      "expires_at": "2026-07-30T12:00:30.000Z",
      "encrypted_payload": {
        "encryption_profile": "ak.signal_exporter_aead.v1",
        "key_ref": {
          "group_state_ref": "ak:event:AWn8zXw0Iuqoi0snySz3P5bT_ssUZS1nwhpXchPIvk48"
        },
        "purpose": "ak.signal.v1",
        "aead_profile": "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519",
        "epoch": "7",
        "nonce": "AAECAwQFBgcICQoL",
        "ciphertext": "AQIDBAUGBwgJCgsMDQ4PEA"
      },
      "proof": {
        "verification_method": "did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd#ak:device:019640ed-8000-7000-8000-000000000001",
        "signature": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
      }
    }
  ]
}
```

```json schema=schemas/applet-edge-operations.schema.json#/$defs/applet_transaction_response_body
{
  "status": "accepted",
  "committed_event_refs": []
}
```
规则：

- `Idempotency-Key` MUST 作为同一 transaction push 的稳定业务幂等键使用，与逐次投递重新生成的签名 `nonce` 分离，并进入 HTTP Message Signature transcript（见 §7.3.1）。
- 幂等 identity MUST 至少绑定 `(operation, direction, Source-Service-ID, Destination-Service-ID, Idempotency-Key)`；接收方的幂等记录 MUST 同时保存 canonical body digest / `Content-Digest` 与本次验签得到的 `delivery_authentication_record`。
- 相同幂等 identity、相同 canonical body digest 且相同 `delivery_authentication_record_digest` 的重复投递 MUST 返回原 outcome 或等价成功，不得再次执行外部副作用。
- 相同幂等 identity 但 canonical body digest、source / destination service DID 或 `delivery_authentication_record_digest` 任一不一致时 MUST fail closed；若认证先通过则返回 `duplicate_conflict`，若签名 / source 绑定先失败则返回 §7.3.1 的认证失败 reason。
- 单事件级别仍以 `event_id` 去重；重复 `event_id` 且内容一致 MUST `accepted`，内容不一致 MUST 拒绝。
- 入站方向（`applet_to_arkret_inbound`）的 `signals[]`（`1..64` 条，[`applet-edge-operations.schema.json#/$defs/applet_inbound_signal_envelope`](../../artifacts/schemas/applet-edge-operations.schema.json)）**仅允许**同笔交易唯一所属协作群 `Realm R` 内当前有效安装的受管 `Realm` 主体设备（`scope_ref = {kind:"realm", realm_id: R}`、`sender_actor_id = {kind:"realm", realm_actor_id:{realm_id: R, bot_id}}`、`sender_endpoint = {kind:"device", device_id}`、`proof.verification_method = "<device_public_key_did>#<device_id>"`）。**永久禁止**经本入口提交或代转任何普通人类 `Account` 设备、自有 `Agent` 运行端（`sender_actor_id.kind == "account"`）、`Service`、`Ghost`、`agent_runtime` 端点、非 `realm` 作用域或跨群项：外层 RFC 9421 来源签名通过后，凡违反上述单群或受管设备闭合结构（或 `signals` 超出 `64` 条、`events` 与 `signals` 均缺席／为空、误带 `authoring_context`）均在**第 I 层**直接返回顶层 HTTP `422 schema_violation`（整批 `0` 持久写入、`0` Signal 扇出、`0` 幂等槽占用）。凡请求包含 `signals[]`（纯 Signal 或混合批次），`(applet_id, Source-Service-ID)` 在 `{kind:"realm", realm_id: R}` 必须具备当前有效活跃安装：从未接纳安装返 HTTP `403 capability_denied`（`applet_registration_unauthorized`），安装已撤销或已立起 `runtime` 围栏返 HTTP `403 capability_denied`（`applet_revoked`，禁止在卸载清理批次夹带 `signals[]`）。
- 进入**第 II 层**逐项独立准入后恒返 HTTP `200`（`applet_transaction_response_body`）：设总项数 `M = len(events) + len(signals) >= 1`，`0` 项拒绝时 `status = "accepted"`（必填 `committed_event_refs` 且禁带 `rejections`；纯 Signal 成功时 `committed_event_refs` 恒为 `[]`），`1..M-1` 项拒绝时 `status = "partial"`（同时必填已接纳持久事件的 `committed_event_refs` 与非空保序 `rejections`），`M` 项全部拒绝时 `status = "rejected"`（禁带 `committed_event_refs`，必填长度等于 `M` 的保序 `rejections`）。每条拒绝项通过 `event_id` XOR `envelope_digest`（`"sha256:" + lowerhex(SHA-256(RFC8785_JCS(signal_envelope 去掉 proof)))`）唯一定位：持久 Event 拒绝项必带 `event_id` 且 `reason_code` 闭合于 `{queue_full, external_rate_limited, invalid_membership_transition}`；受管设备 Signal 拒绝项必带 `envelope_digest` 且按 [`signal.md` §2／§3.0](../sync/signal.md) 的 `1 → 8` 确定性判定序闭合于 `{queue_full, signal_class_denied, proof_invalid, signal_ttl_out_of_range, param_invalid, signal_plaintext_forbidden, mls_governance_binding_stale, signal_scope_rate_limited, signal_delivery_unavailable}`。整笔请求的认证、Schema、幂等和安装门错误按操作映射返回顶层 Problem。
- 接收方入站处理队列饱和（backpressure）时，transaction 响应 MUST 对无法入列的每条 Event（带 `event_id`）与每条 Signal（带 `envelope_digest`）逐项返回 `rejections[].reason_code="queue_full"` 并必填携带 `retry_after_ms`（其余仅 `external_rate_limited`、`signal_scope_rate_limited`、`signal_delivery_unavailable` 可选携带 `retry_after_ms`，7 项终局非重试原因禁带 `retry_after_ms`）；整单背压拒绝在占用幂等槽前返回，不消费幂等 identity，推送方 MAY 在 `retry_after_ms` 之后以同一幂等 identity 重投。
- 幂等记录的保留窗口遵循 [`api-conventions.md` §6.1](../sync/api-conventions.md)：自记录创建起至少 24 小时，且不短于 [`../sync/service-http-binding.md` §8.3](../sync/service-http-binding.md) 共享窗口的签名寿命上限加最大允许时钟偏移；本节不定义更短窗口。
- Applet SHOULD 先持久化幂等记录，再执行外部副作用。
- Applet MUST 验证 source service DID 和 HTTP message signature。
- Applet MUST 独立验证 event signature，不得只信任推送方。

#### 7.3.1 逐次投递来源签名（双向对称，normative）

受管信封由 Realm 设备独立签署。交易来源签名不替代设备证明。接纳、转交、投递与终端产品投影均须通过[受管设备准入](../sync/signal.md)的安装、代际、双层授权与修订门。

transaction push 是 service↔service 调用，**两个方向**都 MUST 携带**逐次投递**的 RFC 9421 HTTP Message Signature（per-delivery source signature），接收方 MUST 在处理任何 event / 副作用前先验签；纯 `Authorization: Bearer`（无 `Signature`）的 transaction push MUST 被拒绝。两方向不可只靠 bearer，也不可只在首次握手时验签一次：

- **node → Applet**（§7.3 上文，Arkret 节点向 Applet 推送）：Applet 端 MUST 按 `Source-Service-ID` 的 accepted service key binding 取得当前有效 verification method，并逐次验证 HTTP Message Signature；逐次验签不等于逐次在线解析 DID。新 service / key、binding invalidation 或显式 freshness 失效时才进入 DID authority resolution。`Destination-Service-ID` MUST 等于接收 Applet registration 的 `service_id`。Applet registration 的 `webhook_signature_policy` 在该方向声明 transaction endpoint 要求 `http_message_signature` 与可接受算法；`webhook_signature_policy.key_ref` MUST NOT 被解释成任意 Arkret 节点的来源 key。
- **app/bridge → arkret edge inbound**（`POST /_arkret/edge/applets/transactions` 的入站方向）：入站 HTTP 必须先从原件已明确的 `(Realm, Applet, Source-Service-ID)` 当前 registration pair 取得合法 method-native key，验证完整 RFC 9421 signature、body digest／source／destination 与本次 freshness。这个 key 选择与安装 scope／历史 source epoch 无关，不读取未认证 child.resources、不枚举 scope、不新增路由字段。验签后，普通业务 transaction 仍必须用原 signed `applet_id`／Service 与 exact Event `scope_ref` 唯一选择 §4b 接受的 active install；缺失／revoked 仍在任何 effects 或幂等占位前按原 gate／code 拒绝，不因传输认证成功取得业务权限。有限治理按下文 accepted source 分支定位。各分支均以 `Source-Service-ID`（service `did_core_id`）验证其当前合法 Applet registration，要求签名 `keyid` / verification method 等于其 `webhook_signature_policy.key_ref`；接收方从该 DID URL 取得 bare controller `did`，用已登记 adapter 验证并要求 `project(did) == registration.service_id == Source-Service-ID`，不得把 DID 与 core header 直接比较，并逐次验签。缺签名、签名无效、投影不一致、registration／来源 key 无效均拒绝；普通业务缺 active install 亦拒绝。

**有限 Service 治理来源分支（normative）**：仅 [managed-governance §4](../authz/managed-governance.md) 的 Service terminal child Grant 与原 issuer child Revoke 适用。通过同一 `events[]` 入口，不新增字段、profile 或 operation。HTTP 先以 `(Realm, Applet, 原 Service)` pair 的当前合法 registration／method-native key 验完整逐次签名，然后才读取 accepted parent／原 child 定位历史安装来源并执行本次适用的原 full-source／business-install 门，不要求已经失效的 parent 业务许可或旧安装 active，不可退回裸 DID。逐 Event 的来源只能由实际贡献的 accepted parent 或指定原 accepted child／issuer／ancestry、唯一规范资源 scope、唯一 AppletAuthority Applet／Service／epoch、冻结 registration 原件及 parent→真实 accepted installation 实例的不可变关联导出；不能从 submitted resources、首条／最新／唯一剩余安装推断。新 Grant 仍满足当前安装、真实 parent、全部 lineage／role／约束／quota／审批；Revoke 只合法减少原 child 的权限，仍核 exact revision 和当前原 Service pair key，不能转为一般 revoke 权。 首次新 Revoke 的内层 producer_proof 与本次 HTTP 均取该 pair 当前真实合法 key／epoch，并将其冻结进本次 accepted Service signer fact；原 child／parent dependency 仍按历史 source epoch／实例解析。旧 accepted Revoke 的原 proof／fact 只按原 accepted cut 验证，换新 delivery 的当前 HTTP key 不能改判或代签历史。

普通业务与有限治理可同批，但每 item 必须分别证明同一完整历史来源 tuple；业务 Event.scope_ref exact 等于 tuple.scope，治理 Event／Commit 则为 Realm。旧 source epoch Revoke 与新 source epoch business 必须分投，当前 HTTP key 相同不合并来源。只做本次认证解析不授权限，事务内仍重读原 source/current。未知、缺材、冲突或不能唯一定位均 fail closed。 node→Applet 的纯历史创建结果确认仍按§7.3.2原 accepted creation signer fact／原 epoch 与当前治理来源／私有接收资格独立验证，不被本入站治理分支替代。

受管主体经本入口提交账号备份指针或请求备份操作 MUST 零写入拒绝（主体无权为 403，结构不合法为 422）。

**覆盖 header 集（MUST）**：本场景是 [`../sync/service-http-binding.md` §8](../sync/service-http-binding.md)
的 `ak.http_signature.scenario.service_to_service.v1`；签名 transcript MUST 覆盖以下
RFC 9421 derived components 与 header：

<!-- BEGIN ak-http-signature-covered-set ak.http_signature.scenario.service_to_service.v1 -->
- 必签 `@method`、`@target-uri`、`@authority`、`source-service-id`、`destination-service-id`。
- 带请求体必签 `content-digest`；要求或携带业务幂等头时必签 `idempotency-key`。跨信任域须同时携带并签署 `source-trust-domain`、`destination-trust-domain`，同域省略。
- 仅发行方读取 Agent 并指定授权事件时还须覆盖 `@query`。
- MIMI Provider 认证另须签署 `provider-id`，定址房间时还须签署 `mimi-room-uri`。各字段必须与已授权调用主体和请求目标一致。
<!-- END ak-http-signature-covered-set -->
签名 parameters MUST 含 `created` 与 `expires`；时效窗口判据是
[`../sync/service-http-binding.md` §8.3](../sync/service-http-binding.md) 的共享窗口，
本节不复制其数值。落在窗口外的逐字节重放即便 replay cache 已 evict，也 MUST 因
`created` / `expires` 校验失败而拒绝。

接收方 MUST 在 JSON 业务解析与验签前按 [`../sync/service-http-binding.md` §8.2](../sync/service-http-binding.md) 对 exact HTTP content bytes 重算并校验 `Content-Digest`，再严格解析并确认收到的 wire 本身就是 canonical JSON，最后验证签名 transcript；MUST NOT parse arbitrary JSON 后仅对 canonicalized value 求 digest。body 内 `source_id` MUST 与 header `Source-Service-ID` 及签名 transcript 一致。

**投递认证记录（normative）**：接收方在验签通过后 MUST 从已验证的 HTTP message、effective Applet registration 与实际 verification key 派生 closed `delivery_authentication_record`，并把该记录及其 digest 写入 transaction 幂等 / replay 记录；caller 不得提供或覆盖该值，它也不是 request body 字段。字段固定为：

```text
{
  operation, direction,
  source_id, destination_id,
  signature_label, verification_method, verification_key_digest, signature_algorithm,
  registration_epoch,
  idempotency_key, content_digest,
  covered_components, created, expires
}
```

- `operation` 固定为 `ak.edge.applet.transaction.command.submit.v1`；`direction` 只允许 `node_to_applet` 或 `applet_to_arkret_inbound`。
- `source_id` / `destination_id` 是已与 header、实际连接目标及 registration 交叉验证的 `did_core_id`。
- `signature_label` 是 receiver 选中并成功验证的 RFC 9421 signature label；`verification_method` 是 canonical DID URL；`verification_key_digest` 是 registered DID-method adapter 对实际 verification public key 的 canonical key bytes 所计算的 `sha256:` digest；`signature_algorithm` 是已登记的 canonical algorithm name。记录不复制随机或可变长的 `Signature` bytes。
- `registration_epoch` 对本次 applet→Station HTTP 认证取原 `(Realm, Applet, Service)` pair 当前合法 effective registration epoch；有限 Revoke 的历史 grant source epoch 可与它不同，二者 MUST 分别验证，不能用当前 epoch 改写旧来源。对普通业务投递，它仍是本次方向所使用的 effective Applet registration epoch；它必须承诺该方向适用的 `webhook_signature_policy.key_ref` / algorithm policy。业务 registration 不适用、已撤销或无法得到唯一 effective epoch 时不得形成记录。仅 §7.3.2 的历史创建结果确认使用原 accepted creation signer fact 所绑定的原 registration epoch；该历史绑定不授予当前业务权，当前 HTTP 来源 key、治理路由及接收资格仍逐次验证。
- `idempotency_key` 是 header `Idempotency-Key` 的 exact value；`content_digest` 是通过 §2.5.1 profile 校验后的 canonical `Content-Digest` structured-field value，绑定 exact canonical body bytes。
- `covered_components` 按 receiver 实际验证的 `Signature-Input` 顺序保存 canonical lowercase component identifier，必须包含本节 required set；`created` / `expires` 是同一 signature parameters 中的整数 UNIX seconds。

记录使用 RFC 8785/JCS；不得增加 implementation-private 成员参与协议比较。每次投递 MUST 先独立验证完整 RFC 9421 transcript、当前来源 key 与时效窗口。业务投递另验证当前 registration / active install；§7.3.2 的纯历史创建结果确认按该节验证原 registration 绑定与当前私有接收资格，不要求当前安装有效。`created` / `expires` 保存在本次认证记录中供 freshness 验证与 audit，**仅这两个成员**不参与稳定幂等绑定；发送方以新的有效签名时间重试同一 body，不得因此成为另一项外部副作用。其 digest 固定为：

```text
stable_delivery_authentication_binding =
  delivery_authentication_record with only created and expires removed

delivery_authentication_record_digest =
  "sha256:" + lowerhex(SHA256(
    UTF8("ak.applet.delivery_authentication_record.v1\n") ||
    RFC8785_JCS(stable_delivery_authentication_binding)))
```

receiver MUST 从本地派生记录重算 digest，不得信任 caller 或 cache 输入的预算值。domain label 不是 `delivery_authentication_record` 的成员，实现 **MUST NOT** 把它以 `domain`、`profile` 或任何其他键插入记录后改算 `SHA256(JCS(record))`；该标签只以上式的 UTF-8 前缀形态参与摘要。记录的字段集封闭为本节列出的成员，**MUST NOT** 追加 `Signature` bytes、原始 `Signature-Input` 字符串、webhook 认证配置或请求摘要等本节未列出的成员。幂等 / replay equality 是上述稳定投影重算后的 digest 相等，MUST NOT 再比较完整记录中的 `created` / `expires`。完整记录与两个时间成员仍必须保存；接收方可以另存逐次 audit，但不得刷新原 outcome、重做副作用或用旧窗口代替本次 freshness 验证；实现私有 audit metadata 可以与记录并列保存，但不得改变该 equality。实现不得只用裸 `Idempotency-Key` 或 body 内 `source_id` 决定重复投递，也不得在 service DID key rotate、registration epoch 改变或业务 active install 撤销后把旧记录当成新授权。

`source_id` 只认证来源服务，不认证每条 durable Event 的业务 actor。arkret edge 把 Applet transaction 落为 Arkret Event 时，仍 MUST 对每条 Event 独立验证 `actor_id`、`applet_id`、适用的 `authorization_ref`、`external_ref` / provenance、`producer_proof` 与该 Event 的正式 admission。普通业务核真实 manager／capability grant（普通 Account 另核其真实委托）；Ghost 代发另核 §9.1 的实际网关与代表关系。Ghost、Bot 或受委托原生主体的授权绑定与 source service 不一致时 MUST fail closed（`capability_denied` / `applet_registration_unauthorized`，按失败层级选择）。

**失败码（normative）**：

接收方按[服务签名 §8.2–§8.3](../sync/service-http-binding.md)返回 HTTP 401。消费者精确核对 RFC 9457 的基础 `type`、必填 `reason_code` 与 `recovery_class`，禁止解析 `detail`。

- 缺 Signature 或 Signature-Input、仅发 bearer 时使用 `unauthenticated + http_signature_required`，`reauthenticate_or_recover`，禁止自动重提。
- 验签、必需头、覆盖集、原始字节摘要、规范 JSON 或 `source_id` 与受签头及 transcript 交叉绑定错误使用 `signature_invalid + http_signature_invalid`，`fail_terminal_no_retry`，禁止自动重提。
- 时效窗口错误使用 `auth_expired + signature_window_invalid`，`refresh_auth_and_retry`，仅可刷新外层签名自动重提一次。保持原幂等键、稳定投递认证绑定与摘要，禁止在认证失败时披露安装状态。
- 有限 Service 治理分支按上述 accepted source tuple 定位，不适用以下 Event.scope_ref 选择业务安装的捷径；原 pair 当前认证／key 失效仍按对应来源或签名失败拒绝，不因旧业务 parent/install 失效拒绝合法收权。普通业务 inbound 方向 exact `(applet_id,Source-Service-ID,scope_ref)` 从未存在可验证 accepted install，或 `Source-Service-ID` 与该 install registration service 不一致：`applet_registration_unauthorized`（403）。已验证 exact install 因 revoke fence / capability revoke 失效时返回 `applet_revoked`；不得搜索其它 scope 的 install 来替代，也不得把 revoked install 误报为从未授权。认证失败仍优先返回对应签名失败 code，不泄露安装状态。
- 幂等 identity 已存在但 canonical body digest 或稳定 `delivery_authentication_record_digest` 不一致：认证成功后 MUST 返回 `duplicate_conflict`；认证未通过时 MUST 优先返回上述对应的认证失败 code，避免泄露历史 transaction 状态。

transaction push 的逐次签名是传输层来源认证，**不替代** §8 每条写入的 envelope signature（`producer_proof`）与具名 admission：普通业务仍核真实 capability grant。arkret 接纳每条 durable Event 时，仍按 §8／§11 核 actor／Applet／原件及其实际 admission。

#### 7.3.2 已确认 managed Actor 的 authoring 初始化

runtime 通过 [Realm actor exact 材料](./realm-actors.md#8-exact-控制材料与历史验签)核实原创建或控制更新。
authoring_context 只携当前治理方签名的 material；逐项验证完整 actor、原 Event／Commit、
request digest、audience、nonce、当前治理链和所持 key。不得把 Service 收到 HTTP 成功当作 Device 已授权。
**历史创建结果确认边界（normative）**：仅当 authoring_context 的 material 是原 Bot 创建 Event 的精确结果时，接收、验证、耐久保存与重试确认 MUST NOT 要求当前业务安装或原业务 grant 仍有效。该分支不得混入 Event／Signal 业务批次，也不得自动创建 Device 授权、membership、child grant，取得 Welcome／KeyPackage／群内容或启动业务。仍须验证当前治理链及本次 HTTP 签名、material 的 audience／nonce／freshness、原 Event／Commit／私有 signer fact、Applet／Service／完整 Actor 与本地原候选及所持 key 的一致性，并遵守 Realm actors §8 的当前私有材料读取资格。卸载不抹掉原创建事实；管理关系转交不因这条例外被撤销，也不向无读取资格的旧管理者或同名新 Service 披露材料。

本分支认证记录的 registration_epoch 绑定原 accepted creation signer fact，不以 current_binding 替换历史来源。纯 HTTP 签名时间刷新仍使用原稳定幂等绑定；material 刷新或治理换任改变 source／body 时使用新投递幂等键，并按原创建 Event／Commit 精确去重，不重复生成身份、密钥或副作用。原接受事务 MUST 原子保存可恢复 completion；治理交接保留该待办与原结果。新治理方刷新自己签发的短期材料，不改签原 Event／Commit／fact。

后续任何业务动作 MUST 在其实际 scope 检查当前安装、权限、主体／Device 状态和原有成员／MLS 条件；`current_binding=active` 本身不是 action grant。停用／卸载后仍有的独立恢复权按原恢复合同执行，不附加业务安装条件。
控制更新、卸载后的维护、原结果恢复及 manager 转交分别按 Realm actors §5–8 执行。
治理换任沿原 RealmId 取得当前治理方，不再查询另一个 Bot／Ghost Account Station 或 PCR。

Realm／portal alias 解析、外部协议元数据及 location 查询由治理站选定唯一已安装 Applet 调用，禁止广播和取首个匹配。Ghost 身份映射由治理站提供，Applet 不签发映射。未声明的可选适配能力返回 unsupported_feature。

### 7.4 Query Actor

该操作只属于 `ak.operation_bundle.applet_service.applet_current.v1`，不属于 `ak.operation_bundle.station.applet.v1` 或 Coland Station 部署原型。治理 Station 是调用方，不能把所有已安装 Applet 的主体汇总为本站 Applet 目录提供此操作；响应由已接受的当前 manager Applet Service 提供。

```text
POST /_arkret/edge/applets/actors/resolve
```

受管分支仅供该 Realm 当前治理 Station 向已接受的 manager Service 核对已知完整主体；不从 DID namespace 猜测 Service 或发现未知 Bot／Ghost。接收 Applet MUST 验 HTTP 来源签名、当前 Realm 治理链与自己的 accepted manager 绑定；不向无权 Station、旧 manager 或任意请求人公开主体目录／external tuple。普通 Account 继续使用原账号目录与委托合同，不进入本受管查询。缺失或不可见目标均返回相同 not_found。

返回：

```json fragment
{
  "exists": true,
  "actor_id": {
    "kind": "realm",
    "realm_actor_id": {
      "realm_id": "ak:realm:Adoyg50aOV537gzxNy87EOdUlHiIujznqwZcMLSGFmzg",
      "bot_id": "ak:bot:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5"
    }
  },
  "display_name": "Slack Bridge"
}
```
请求正文携带 `actor_id`，必须是完整闭合的 `ActorId.realm`。请求体不符合 Schema 时返回 `422 schema_violation`。若完整 ActorId 不存在或不可见，返回 `404 not_found`。同 principal
但 Realm 不同即为不同主体。轻量 Ghost 的精确外部用户映射查询见 §7 和 §9。

### 7.5 Query Realm

```text
GET /_arkret/edge/applets/realms/{realm_id_or_alias}
```

用于查询 portal Realm 是否存在或可创建。

返回：

```json fragment
{
  "exists": true,
  "realm_id": "ak:realm:Adoyg50aOV537gzxNy87EOdUlHiIujznqwZcMLSGFmzg",
  "title": "#release on Slack",
  "external_ref": {
    "protocol": "slack",
    "external_instance_id": "T123",
    "external_id": "C456"
  }
}
```
主体与 Realm 查询的成功响应必须按 `exists` 分支闭合。为 true 时必须分别给出 `actor_id` 或 `realm_id`，可附显示名或标题和可确定的 `external_ref`。为 false 时只允许 `{"exists":false}`。未授权或不可见不构成确证缺失。

`GET /_arkret/edge/applets/third-party-locations/resolve` 必须提供 `protocol` 与 `external_id`，可提供 `external_instance_id`。仅在已授权配置中逐字匹配。省略实例且同名频道横跨多个实例时必须返回 `400 param_invalid`。命中时返回上例形状，必须包含该位置完整的 `external_ref`，其中 `external_id` 与已签频道的 `external_location_id` 逐字相等。查询精确绑定一个频道的 Portal alias 时也返回该位置。按 Realm 查询时，仅恰好一个外部位置才返回该字段。已知 Realm 关联零个或多个外部位置时仍返回 `exists: true` 及 Realm 身份，必须省略 `external_ref`，不得任选一行。

### 7.6 Protocol Metadata

```text
GET /_arkret/edge/applets/protocols/{protocol}
```

返回：

```json fragment
{
  "protocol": "slack",
  "display_name": "Slack",
  "icon_blob_ref": "ak:blob:AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
  "field_definitions": {
    "team": {
      "description": "Workspace",
      "value_kind": "string",
      "field_required": true
    },
    "channel": {
      "description": "Channel",
      "value_kind": "string"
    }
  },
  "instances": [
    {
      "external_instance_id": "T123",
      "display_name": "Acme Slack"
    }
  ]
}
```
### 7.7 Third-Party Lookup

Ghost GET 由 Station 提供、Bridge 消费。使用 service_to_service，覆盖完整查询和目的站，空 GET 禁带 Content-Digest。传输认证失败按签名合同拒绝。

```text
GET /_arkret/edge/applets/ghosts/resolve?applet_id=ak%3Aapplet%3A01904100-0000-7000-8000-000000000001&realm_id=ak%3Arealm%3AAcDBmaLJmexYp8de9kbZez_sjHqo3WTTKGdS8F_Tamb6&protocol=slack&external_instance_id=T123&external_id=U123
```

```text
GET /_arkret/edge/applets/third-party-locations/resolve?protocol=slack&external_id=C456
```

用于把外部用户或 location 映射到 Arkret actor / portal Realm。

用户查询 MUST 逐项绑定 §7 operation 目录的完整 Realm／Applet／external tuple。已认证来源缺少精确披露资格、旧 manager 或不可见目标 MUST 使用相同 `not_found` 外观；不得用 `exists=false` 代替权限失败。只有合格精确查询确认无映射时才返回 `exists=false`。原生材料缺失仍返回 unavailable，不伪造缺失结论或空成功。

## 8. Applet 写入 Arkret

Service原签Applet写入 MUST 通过 `ak.edge.applet.transaction.command.submit.v1` 的 Applet→Station `events[]` 提交 producer-only `EventAdmissionSubmission`，见 §7.3.1 / §11.1。Applet service 不持有 SessionGrant，不得把 `/_arkret/self/events` 的 Bearer session 路径作为替代入口。§4b service install、§7 Bot 创建、§9.1 Ghost 逐条审批 与设备授权等正式登记的 aggregate / operation 仍使用各自封闭载体。

每个普通业务 Applet-originated 写入 Event MUST 包含下列 signed Event Envelope 字段（这些字段均进入 `producer_proof.event_digest`；不得只放在 `unsigned` 中）：

- `actor_id`
- `applet_id`
- `external_ref`，若来自外部网络
- `authorization_ref`
- `producer_proof`

上述普通业务分支的 `authorization_ref` MUST 引用本次 admission 合同规定的真实 accepted active `ak.capability.grant`，并与 exact installation、service authority、`applet_id`、registration epoch 和 producer-signed `scope_ref` 交叉验证。其用途由 event-kind registry 的 admission 合同及实际 producer 决定：

- capability-gated Event 必须验证该 grant 覆盖具体 action / resource；不能以安装成功替代 action 权限。实际 Bot 或桥接网关的 Realm Device 签署时，该 ref MUST 是 Service 签发给该完整 realm ActorId 的 terminal child，按 [managed-governance §4](../authz/managed-governance.md) 追溯真实 Service parent／所有贡献祖先，并在本次接纳 cut 重验 exact installation 和各自原约束／原持有人 quota。它不是第二个 installation ref，也不授权 Service 借 child 代签 Realm 主体 Event。
- `subject_only` Event（如 `ak.invite.accept` 与本人 `ak.member.state` join）不把该 ref 当作 action 授权。该 ref 只绑定 exact installation；本人签名、exact invite、join rule、membership FSM、目标 Realm policy 与 E2EE admission 仍独立验证。不得为不可授权 action 签发虚构 grant，也不得要求 managed actor 持有 `ak.realm.admin` 才能本人加入。Bot 或桥接网关的本人签名按其已登记 managed-principal authority 解析；service 签名不得凭 install ref 冒充任意 native actor。

按事件签署主体进一步区分：

- **Delegated-ghost / masquerading 事件**（`actor_id` 为 ghost / bot / delegated native actor）：`authorization_ref` 必须满足上述 admission 分支；capability-gated 写入须覆盖 Event action / resource（见 §9.1 与 §11）。`ak.identity.accountability_grant` 只证明责任归属，MUST NOT 被解释为 action authorization。
- **普通业务 Service-actor 自署事件**（`actor_id` 为 `ActorId.service`，`service_id` 等于 registration 的 Applet service，如 portal strand 创建、`ak.applet.bridge_error` 审计等运维 / 审计事件，非委托 ghost）：此类事件不存在委托关系，`executed_by` MUST 省略，`authorization_ref` MUST 指向该 Applet 的 active capability grant，而非 registration Event 或某个 ghost 的 accountability grant。install grant subject是与producer逐字段相同的ActorId.service；verifier另验exact installation/scope/hosting Station，不构造Service Accountpair或把account/service类型等价。签名只证明来源，不能替代 action / resource 授权。

分支；它保留真实 Service actor、applet_id 与 producer_proof，禁止 authorization_ref／executed_by，按 current
manager／registration／known scope／recipient 原件／refs／CAS／pending=null 验证。任一 retired／Realm terminal
仍拒绝；owner 或 governance paused、identity recovery disabled、业务 active install／grant 不存在本身不阻断维护。
它不准许 portal 创建、bridge error、其它 Service Event 或 Device PUT 借此通过。

§4b 的普通业务合规安装必须为该 Applet 铸造一个或多个与 `(applet_id, service_id, effective_scope, registration_epoch)` 绑定的 active grant。安装若未产生覆盖待写 action/resource 的真实 grant，就尚未形成该普通业务的可写入状态，Applet MUST NOT 发送对应业务 Event。需要创建 portal Strand 的 grant 必须覆盖 `ak.strand.create`；需要写入 bridge 审计错误的 grant 必须覆盖 `ak.applet.bridge_error`。不得使用 sentinel ref、静态占位 grant、service 签名或隐式部署特权代替。grant 被 revoke 后，新的 portal Strand 创建与新的 `ak.applet.bridge_error` 都 MUST fail closed；撤销事实由撤销动作及部署侧安全审计记录，不要求已失去授权的 Applet 再写 Realm 审计 Event。

`ak.applet.bridge_error` 是 `capabilities.md` §3.2 与 owner compiled `grant_authority_rule.include_actions[]` 登记的 exact grant issuer exception：root/co-owner 可在安装事务中为此 action 签发上述专用 grant，但这不授予 owner 直接 author 该 Event，也不扩展到其它 Applet profile action。安装及入站接纳仍 MUST 验证完整Service ActorId subject与producer逐字段相等、精确 installation/registration epoch/resource、producer 签名与当前 revoke fence。

以下片段展示所属 Realm 的 Ghost 标识与 signed provenance 字段，不是可提交的完整 Event；
实际 Device、授权与 producer proof 仍按现行合同独立验证：

```json fragment
{
  "scope_ref": {
    "kind": "realm",
    "realm_id": "ak:realm:Adoyg50aOV537gzxNy87EOdUlHiIujznqwZcMLSGFmzg"
  },
  "actor_id": {
    "kind": "ghost",
    "realm_ghost_id": {
      "realm_id": "ak:realm:Adoyg50aOV537gzxNy87EOdUlHiIujznqwZcMLSGFmzg",
      "ghost_id": "ak:ghost:AUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB"
    }
  },
  "executed_by": {
    "kind": "realm",
    "realm_actor_id": {
      "realm_id": "ak:realm:Adoyg50aOV537gzxNy87EOdUlHiIujznqwZcMLSGFmzg",
      "bot_id": "ak:bot:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5"
    }
  },
  "kind": "ak.message.create",
  "applet_id": "ak:applet:21532600-0000-7000-8000-000000000000",
  "authorization_ref": "ak:grant:AU1_A5a8MMz_OdxEleQlWPFn-ljdJteaJv3ZZ9APkcrZ",
  "external_ref": {
    "protocol": "slack",
    "external_instance_id": "T123",
    "external_location_id": "C456",
    "external_event_id": "1714040000.000100"
  },
  "created_at": "2026-04-26T00:00:01.000Z",
  "payload": {
    "strand_id": "ak:strand:AUPkhcWNNoG21KvR89voO-SRUnh1ZFG80N_5xygyYq0O",
    "track_name": "discussion",
    "content": {
      "kind": "ak.content.text",
      "body": "hello from Slack"
    }
  }
}
```
`external_ref` 是 bridge / 外部网络 provenance 与幂等审计材料。若用于回环防护、外部消息去重、moderation audit 或用户可见出处，Producer MUST 使用 Event Envelope 顶层 signed `external_ref`；Event 根对象禁止 `unsigned`；本地提示只可保存在原件之外。

## 9. Ghost Actor

Ghost Actor MUST 与原生人类 Actor 在协议层可区分。

展示、提及、暂停、退役和具名审计均使用完整的 `ActorId.ghost`。例如 §8 代发消息的被代表者如下。

```json fragment
{
  "kind": "ghost",
  "realm_ghost_id": {
    "realm_id": "ak:realm:Adoyg50aOV537gzxNy87EOdUlHiIujznqwZcMLSGFmzg",
    "ghost_id": "ak:ghost:AUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB"
  }
}
```

资料取创建原件与已接纳的 `ak.realm.ghost.profile.update`，状态取创建时初始化的 `realm_ghost_status` 及已接纳的 `ak.realm.ghost.status.set`。退役不可逆。不得用网关 Profile、Realm principal 或命名空间命中替代 Ghost 归属，也不得把 Ghost 静默合并到 native DID。

创建和当前状态的 `external_ref` 只用 `external_user_id`，第三方用户查询参数与命中响应的 `external_ref` 只用 `external_id`。两者在同一 `protocol`、`external_instance_id` 下逐字对应，禁止别名、双写、类型转换、裁剪或大小写折叠。此处实例和用户标识以及授权命名空间中的实例均须为长度 1 至 256 的字符串，禁止 `ak:` 前缀。该约束不延伸到 location 查询。

### 9.1 Ghost Actor Provisioning（normative）

当前 Bridge Service 在目标 Realm 的 `realm_control` 原签 `ak.realm.ghost.create`，禁止携带 `executed_by`。治理站按 [Realm 主体 §3.1](./realm-actors.md#31-轻量-ghost-创建接纳normative) 核对安装、登记代次、Service、精确 Grant、命名空间、审批及配额，同事务建立唯一映射与初始状态。创建权不授予业务代发、资料更新或状态管理。

**精确映射与披露。** 当前安装的 Bridge Service 经 RFC 9421 对治理站发起 §7 的单元组 GET，覆盖实际目的站、路径及全部 query。治理站 MUST 验签、当前 Service、Applet、登记世代、安装、Realm、配额及限流。只有直接授予该 Service 且在有效作用域的 `applet_authority.ghost_lookup_namespaces` 明确包含精确 protocol 和 external_instance_id 时才允许解析。创建、安装、代发或审计均不隐含披露权。以 external_id 逐字匹配 external_user_id，从同一已核 realm_control 切面读取唯一映射及状态。命中返回完整 Ghost Actor、同元组和 active、paused 或 retired；确证缺失只返回 exists=false。无权或旧桥 not_found，材料暂缺 unavailable。禁止通配、翻页、审计原件和旧安装资料。客户端提交和换桥无需旧桥回执，暂停或退役仍命中但不得代发。解析不授权写入，交付前重核。

披露必须由单条独立满足全部条件的 ak.realm.ghost.resolve Grant 授权，见 [能力 §5.2](../authz/capabilities.md)。Bridge 可仅申请读取。逐条核当前登记、安装、Service、精确 Realm、时间、撤权、策略、配额及完整二元组，不得跨条拼接。交付前重核，撤销一条不影响其余独立覆盖。已认证但无披露权返回 404 not_found，证据暂缺返回 503 temporarily_unavailable，仅已授权且确证缺失才返回 200 和 {"exists":false}。

**外部频道。** 每条允许的 Ghost 业务代发都须在顶层原签 external_ref 携带 protocol、external_instance_id 和 external_location_id，后者为唯一外部频道标识。实例和频道为 1 至 256 字符，不得以 ak: 起头，逐字比较，禁止实例字段别名，external_event_id 仅按 §16 表述原生来源。Edge 位置查询按 §7.5 使用 `external_id` 表示同一频道。Service parent 与实际网关 terminal child 的 applet_authority 均须在 allowed_channel_bindings 含同一完整 (protocol, external_instance_id, external_location_id, strand_id) 项，child 只能取 parent 子集。禁止拆开匹配、跨 Grant 拼接、以 Portal 映射、创建权限或持钥替代。创建时核目标讨论，修订、撤回及 Reaction 由目标原件解析真实讨论并核同一来源频道，缺证拒绝。首次接纳及联邦接收按 applet_installation_authority 核授权实例和代表关系，撤销即时阻断新动作，历史按接纳依据验证。客户端核外层原签、网关叶及可披露的历史依据，不索取管理私件。频道声明本身不能证明外部系统真实发生过事件。

网关代发时外层 `actor_id` 指向 Ghost，`executed_by` 指向实际网关，绑定 `applet_id` 和 `authorization_ref`。接纳时须验证当前安装与网关的精确绑定、目标 Realm、实际作用域、协议、实例、外部频道授权、Ghost 活跃状态与网关端点。任意 Bot、Service 签名或同名 Applet 均不能替代网关资格。缺少授权或来源依据即拒绝。

持续授权由 Bridge 消费 Station 提供的 Applet→Station transaction 分支，反向管理投递由 Applet 提供。逐条审批通过管理申请固定完整已签 Event，由有权批准者的客户端向 Station 的 self Event submit 提交该原件与批准证据，不得以普通 transaction 替代。Bridge 不持有用户 SessionGrant，共址时仍分别声明角色。未知结果重试原提交。Bot 的 preview、独立控制方法签名和候选格式见 [Realm 主体 §6](./realm-actors.md#6-创建与控制更新签名)。

## 10. Portal Realm

Portal Realm 可以包含多个外部频道，每个频道分别映射到一个 Portal Strand。已签 Event 与频道授权均使用 `protocol`、`external_instance_id`、`external_location_id` 标识外部位置。Edge 查询与响应沿用同一协议和实例，以 `external_id` 逐字表示该频道的 `external_location_id`，两种载体不得互换字段名。

每条位置映射 SHOULD 记录以下内容。

- 外部协议 `protocol`
- 外部实例 `external_instance_id`
- 外部频道 `external_location_id`
- bridge Applet `applet_id`
- 创建者 / 控制者
- 可见性
- 成员映射策略
- Portal Strand `strand_id`（§10.1）

Portal Realm MUST 仍然执行常规的 Realm policy 与 capability 规则。

### 10.1 Portal Strand（normative）

`ak.message.create` 的 payload 是封闭 schema，required `strand_id` + `track_name`（[`event-payload.schema.json`](../../artifacts/schemas/event-payload.schema.json) `message_create_payload`）。因此 bridge 把外部消息写入 portal Realm 前，MUST 先解析出一个**目标 strand**——外部 location 的映射单位是 `(realm_id, strand_id)`，不是裸 `realm_id`。

- 首次向某个外部频道桥接消息前，Portal Realm MUST 已有用于该频道的 **Portal Strand**；线性聊天型外部 location（IM channel / group chat）默认一个 location 对应一个 portal strand。
- **获取/创建路径**：bridge 首次为某外部 location 建立映射时，MUST 按以下顺序确定 portal strand：
  1. 查自身持久化的 location ↔ `(realm_id, strand_id)` 映射；
  2. 映射缺失时，在该 portal Realm 内通过常规 projection / view 读取查找既有 portal strand（以 `external_ref` 中的 protocol / external_instance_id / external_location_id 匹配）；
  3. 仍不存在时，由 bridge 以自身可署名身份提交 `ak.strand.create`（Event Envelope 顶层已签 `external_ref` 仅含且必含 `protocol`、`external_instance_id`、`external_location_id`，三个值与 §9.1 授权频道逐字匹配），并把结果 strand_id 写入映射。
- **创建幂等**：并发或重试导致同一外部 location 产生多个 `ak.strand.create` 时，bridge MUST 以 effective 顺序最早的 strand 为 portal strand，多余 strand SHOULD archive；判定依据是 signed `external_ref` 的 location 等值，不得靠标题字符串猜测。
- **track**：v1 桥接与原生消息只写入目标 Strand 的 `discussion`。创建必须提供 `track_name="discussion"`，修订和撤回沿用原消息轨道，载荷仅在 Schema 允许时可显式指定，其他值一律 `422 schema_violation`。外部话题、标题、模板、profile、primary 与 Realm 布局不授予写入权。消息和附着表态的冻结与历史读取按 [Strand §4.3](../models/strand-and-message.md#43-discussion-track) 执行。未来扩展必须先同步轨道登记表、Strand 和 Message Schema 及授权矩阵。
- ghost 署名的桥接 `ak.message.create` MUST 把正文放进 payload `content`（或 E2EE 下 `encrypted_content`）的 `content_block` 形态，媒体引用走 `blob_refs[]`；不得把 content 级字段（`mimetype` / `filename` / `blob` 等）直接平铺为 payload 顶层字段——按 schema 强校验的节点会以 `schema_violation` 拒绝。

## 11. Masquerading 与 Delegated Agent

只有当用户或组织显式授予委托权限时，Applet MAY 代表 native 用户行事。

由此产生的 Event MUST 同时呈现：

- accountable actor：native actor
- executing applet / 委托密钥

示例 UI 语义：

```text
Alice via Calendar Applet
```

协议字段 **MUST** 包含：

```json fragment
{
  "actor_id": {
    "kind": "account",
    "account_id": {
      "principal_id": "ak:did_core:webvh:z2dmjZ8r7L4nP2vXkBqM9wTyHfJgRdN3sV6cKuYi5oXtAeB1Z",
      "station_id": "ak:did_core:webvh:z7SrvceTnL4rP2vXkBqM9wTyHfJgRdN3sV6cKuYi5oXtAeB1Z"
    }
  },
  "executed_by": {
    "kind": "service",
    "service_id": "ak:did_core:webvh:z9CalAppTnL4rP2vXkBqM9wTyHfJgRdN3sV6cKuYi5oXtAeB1Z"
  },
  "authorization_ref": "ak:grant:AU1_A5a8MMz_OdxEleQlWPFn-ljdJteaJv3ZZ9APkcrZ",
  "applet_id": "ak:applet:8a0baad5-6000-7000-8000-000000000000"
}
```
这些字段位于 Event Envelope 顶层并进入 canonical event bytes；实现 MUST NOT 把 `applet_id` 或 `authorization_ref` 降级为 `payload` 内业务字段或 `unsigned` hint。

**Reducer normative**:

- 当 Event 的 envelope signature 由 applet / delegated agent key 签发但 `actor_id` 指向 native principal DID 时（即 actor_id ≠ signing key 所属 DID），reducer MUST 校验：
  1. `executed_by` 必填，指向实际签发该 Event 的 applet / agent DID;`executed_by` 与 envelope signing key 的 DID 一致；
  2. `authorization_ref` 必填，指向已 accepted 的 `ak.capability.grant`，该 grant 把 actor_id 主体的某个 action 委托给 executed_by;
  3. `applet_id` 必填(在 Applet 模式下), 指向已注册的 applet;
  4. `executed_by` MUST 是该 Applet 当前 registration 的真实 Service ActorId，或其已接受且当前 manager 绑定成立的完整 realm ActorId。代表普通 Account 行动时，grant 必须同时精确绑定被代表 Account、实际 executor、action、scope 和 Applet；Realm Device 还要核本人授权与全部持续门。namespace、Profile、显示角色或 accountability 不证明管理归属，未知／未创建主体不得代表任何账号。
  5. grant MUST 通过 [`constraint-schema.md` §7.3](../authz/constraint-schema.md) 的 `authority_control` + `constraint_subkind=applet_authority` 规范形绑定 `applet_id`、`executed_by` 与 `registration_epoch`，并由 grant `resources[]` 精确覆盖 producer-signed `scope_ref` 所指的 `effective_scope`。`registration_epoch` 是唯一安全 epoch 绑定键；reducer/verifier 必须展开 referenced registration 的 epoch evidence 并确认 DID Document digest、accepted signing key set 与捕获值一致。Applet key rotate、endpoint 变化或 registration 更新后，旧 grant 不得授权新 key。 有限原 issuer Revoke 按§7.3.1另核当前 pair 的真实 producer key／fact；旧 grant 仅定位原被收权目标，不是授权当前新 key 的依据。实现 MUST NOT 发明 `constraint_kind=applet_delegation_binding`、live-only authorization shadow 或其他 schema 外别名替代 durable grant。
- 对上述 delegated write，缺少 `executed_by`、`authorization_ref` 或 `applet_id` 中任一字段时，reducer MUST `schema_violation` 拒绝。该 delegated 规则适用于所有 `ak.profile.applet_*` profile；service 自署 Event 按 §8 省略 `executed_by`，不得因没有委托而拒绝。客户端 / SDK 不得退回到 SHOULD 形态。

Applet MUST NOT use masquerading to hide automation. 客户端 MUST 明确展示 `via applet`：UI 在渲染 mention、notification、audit log、reviewer UI 等任何"who did this"上下文时，MUST 同时显示 native actor 与 `executed_by` 双重署名，不得仅显示 native actor 而隐藏 applet 身份。本节受托代发仅适用于携带顶层 `executed_by`、`applet_id` 与 `authorization_ref` 的持久 `Event`：`SignalEnvelope` 外层不携带委托执行双身份或 `via applet` 归因载体，任何 Applet Service 均 **MUST NOT** 经 `POST /_arkret/edge/applets/transactions` 提交或转交普通 `Account`／自有 `Agent` 的 `SignalEnvelope`（接收站在第 I 层一律以 HTTP `422 schema_violation` 零副作用拒绝）。

`requested_scopes` 只服务 consent / audit UI：registration 接受时，reviewer 可据此决定是否签发 capability grant；一旦 grant 写入，后续 reducer 只看 grant `actions[]` / selector / constraint，不再从 `requested_scopes` 推断权限。实现 MUST 在 audit log 中把最终 grant 与 registration `requested_scopes` 的差异显示给 reviewer，避免 Applet 请求 A、实际被授予 B 时无人可见。

### 11.1 普通 inbound Event 的首次准入与历史安装证据

受管 Bot 与代发 Ghost 的首次接纳须按 §4b 确定唯一公开安装实例，按 [Realm actors §8](realm-actors.md) 将当时的受管事实封入历史证明。联邦副本按 [联邦 §4.1](../sync/federation.md) 独立核验公开链，不得要求本地安装记录、用当前 manager 替代历史控制坐标，或因同 epoch 重装恢复旧 child。

管理员授权 exact install，Applet 构造、签署并可靠重试普通 Event，任意合资格接收站独立验证安装授权、Applet producer 与 scope 并保存原始 Event；安装绑定不产生普通 Event 的排他准入站。

`ak.edge.applet.transaction.command.submit.v1` 按方向验证：Applet→Station 的 `events[]` MUST 是 producer-only caller submissions，由接收 Station 接纳后产生真实 Commit；Station→Applet 仅交付 §7.3.2 的管理材料。群内容由实际 Bot 或桥接网关的 Device 经原生接口接收。只有 Signal 被接纳时成功回执的 `committed_event_refs` 是空数组；`partial` 时数组恰好包含已接纳的 durable Event，不能包含被拒项目。HTTP RFC 9421 来源验签逐次执行，不能替代每条 Event 的真实 producer 与正式 admission。普通业务仍核 grant、epoch 与安装。Signal 保留独立规则。

在独立的 Applet 授权材料读取中，registration 与 grant_events 的原提交配对执行**由原 Event 决定的设备证据 presence**：实际
producer（有 `executed_by` 时取它，否则取 `actor_id`）为 Account 且原 proof method fragment 是
`ak:device:` 时，MUST 携 `producer_device_evidence`；其它 producer MUST NOT 携。它直接复用
[`account-device-signer-evidence.schema.json`](../../artifacts/schemas/account-device-signer-evidence.schema.json)
的 closed 两成员 sibling：原 origin Station 在原 Event 接纳前冻结并耐久保存的
`endpoint_liveness_attestation` 与完整 `service_resolution`，不携原生 PCR log 或私有解密材料。
缺失、多余、裁剪或错绑定均 `schema_violation`，原 Event／Commit bytes 与 ID 不改。

receiver MUST 以原 covering `commit.committed_at` 作为接受 cut；完整 Service native history 的
exact历史 assertionMethod、origin Station 与 attestation 原签名 MUST 按原源签名
`attested_at` 验证，遵循 [`device-key-directory.md` §1.2](../crypto-media/device-key-directory.md#12-设备验签公钥目录normative)，
不得把接受 cut 或 receiver 当前时钟替换为源签名时刻。随后核对完整 AccountId／DeviceId、原授权
Event／generation、device raw signing key及 authorization_window 对 Event created_at 与 committed_at
的覆盖，再用该真实 key 验原 producer Ed25519 签名与内容ID。设备 evidence 的 attested_at 必须不晚于原接受
cut，其 proof window 在该 cut 有效；不能用 receiver current clock 或后来 current Device status
改判原接受事实。原 attestation完整保存，所以后来撤销、rotation 或 cache deadline经过不使已接受
历史失效。当前 install／registration／可见权限 gate 仍独立执行；证据不授予任意 PCR 读取、SessionGrant
或新 Event 写权。HTTP／StreamCommit 签名、DID Document的普通method与裸publickey均不能代替原设备
签名证据。站点在原接受事务内或同一原子 completion UoW保存该完整root及原件，不能发送后补写。

Applet Event 必须用原始 producer 签名的 `applet_id`、`authorization_ref` 与相应来源规则解析标准 `applet_installation_authority` dependency：普通业务用 exact `scope_ref`；有限 terminal Grant／原 issuer Revoke 按 §7.3.1 从 accepted parent／child ancestry 冻结的来源 tuple 取 effect scope，治理原件仍用 Realm stream。有限原 issuer Revoke 的历史 dependency 与本次 producer signer 是两个坐标：首次新 Revoke 的 producer proof／signer fact 使用当前原 Service pair key／epoch，旧 child／parent 原 source／epoch 只作目标来源；已 accepted 原 Event 重放仍用其原历史 proof／fact。其它业务不得借此用旧 grant 授权新 key。各分支均须按各自上述职责精确匹配 registration、grant、scope 和历史授权实例；registration epoch 从 referenced grant 的 `authority_control.applet_authority` constraint 读取，再核对 accepted registration epoch evidence。这里没有额外的 `authority_event_ids` wire 字段。任何 receiver 都独立验证；不能以某站补签代替，也不能任取同 service 的另一安装。

## 12. E2EE

Applet 参与 E2EE Realm 时有三种模式：

1. Bot 作为正式成员加入 MLS group。
2. Bridge 安装的唯一受管网关作为正式成员加入目标加密作用域的 MLS group，代表多个轻量 Ghost。
3. Applet 不解密，只转发外部密文或桥接 metadata。

规则：

- Applet 没有加入 MLS group 时 MUST NOT 获得明文。
- Bridge 到不支持 E2EE 的外部网络时，客户端 MUST 明确提示加密边界在 bridge 处终止。
- Applet 托管网关 MLS state 时，必须将其视为高敏感密钥材料。

**E2EE 加入授权（normative）**：Bot Actor 或受管桥接网关加入 E2EE Realm 的 MLS group（上文模式 1、2）MUST 经过独立的 **E2EE 加入授权**，该授权与普通的 capability grant（如 `ak.strand.create` / `ak.message.create` 等写入权限）**分立**：持有写入 capability 不自动授予把受管成员加入 MLS group 的权利。

- 该 E2EE 加入授权 MUST 由 Realm owner、Realm admin 或 Realm policy 明确授权的 administrator actor 通过已 accepted 的 registration `claimed_profiles[]`（含 `ak.profile.applet_e2ee_join.v1`）、exact install grants 与当前 Realm policy 明确同意，并经 Station authorization capability 校验。该同意不允许管理员代写第三方 `leave→join`：Bot 或桥接网关必须本人签署 Realm 的 `ak.member.state`，或在已有正式入口接受 exact 定向邀请，按 [common-fields.md §4.5](../models/common-fields.md#45-membership-fsmnormative) 的 FSM 准入，Event 必须携 applet provenance。未登记新的 E2EE consent Event / payload 字段，不得自行添加。Welcome 不能替代 membership 或上述同意。
- 缺少该独立 E2EE 加入授权时，Arkret 客户端 MUST NOT 把受管成员加入 MLS group，并 MUST 以 `applet_e2ee_join_unauthorized` 拒绝该加入。
- 成员加入后，客户端在 MLS group 的成员 roster（成员列表 UI 与 audit 视图）中 MUST 显式标注该成员为 **applet-managed**（区别于 native 人类成员），不得让受管成员在 roster 中表现为普通 native 成员。该标注与 §9 的 Ghost Actor 协议层可区分要求一致。

**E2EE endpoint 是 delegated device，不是新分支（normative）**：模式 1、2 中实际持有 MLS leaf 的是 Bot 或桥接网关的**受限 delegated device**，走 [`../crypto-media/mls-keypackage-claim.md` §1.2.1](../crypto-media/mls-keypackage-claim.md#121-双重授权与签名-transcript) 既有的**普通 device 分支**。Bot 与桥接网关 MUST NOT 借用 Agent 分支（§3.4.1），v1 也 **不**为它们新增第三个 recipient endpoint 分支。

- 端点须列入当前 active_endpoint_keys。创建和更新均须验证独立持钥证明，按 [Realm 主体 §5](./realm-actors.md#5-devicehttp-与业务身份) 验证。
- 没有这样一条已接受的 authorize 时，客户端 MUST NOT 为该 Bot 或桥接网关发布 KeyPackage、MUST NOT 把它加入 MLS group，也 MUST NOT 接受它签署的 MLS durable receipt。此处 fail closed 的是**设备**条件，与上文独立 E2EE 加入授权（`applet_e2ee_join_unauthorized`）是两道彼此独立的门，任一不成立都拒绝。
- 该 delegated device 在每项实际业务 scope 跟随该 scope 当前安装与 parent 的 revoke fence：scope A 被 fence 后，A 的新 KeyPackage／Welcome／durable receipt MUST 以 `applet_revoked` 拒绝，不影响 scope B 已独立合法授权的请求，不得等待另一条 `ak.device.revoke`。

- 上述加入证明、设备持钥、MLS Add、Welcome、消费、受限队列仅针对实际持钥主体。不得要求 Ghost 签署加入或列为独立持钥成员。接收端按 [Realm 主体 §1.1](./realm-actors.md#11-ghost-actor-与共享安装级单-mls-叶子) 从获胜名册重建网关生产者，核对原签、AAD 及代表关系。
- 暂停或退役单个 Ghost 立即阻断对其的新代发，保留其他合法 Ghost 和历史归因。安装撤销或网关失权立即阻断对应路径，按实际持钥范围移除网关叶并换钥，不得逐 Ghost 生成 Remove。

## 13. 安全要求

Applet 实现 MUST：

- 验证所有入站 HTTP message signature
- 验证所有 Event signature
- 持久化 transaction id，保证幂等
- 对外部事件做去重
- 限制 Realm／handle namespace 路由范围
- 遵守 capability grant
- 记录可审计 bridge mapping
- 对 secret / token 使用安全存储
- 支持管理员 revoke

任何“安装前策略拒绝”的测试不得让尚未 accepted 的 Bot 或网关直接签普通 Event，也不得要求其提前提供未来
`Principal` root。测试必须让已经存在且具有真实 `Service` evidence 的 Applet service 作为 actual producer，
或直接测试 closed install/ghost admission；安装后的 Bot 或网关策略负例则必须先以真实 `Principal` root通过
producer authentication，再只破坏目标 policy 条件。每个 Event始终只有一份 actual producer proof；Station
admission 与 RFC 9421 transport signature 都不能作为第二份 Event proof。

Applet 实现 MUST NOT：

- 接收全网 sync stream，除非明确授权
- 把 namespace 当作写权限
- 静默 impersonate native user
- 绕过 Realm encryption policy
- 泄露未授权 Realm 内容到外部网络

## 14. 失败与重试

Transaction push 失败时：

- 5xx / timeout：发送方 SHOULD 重试相同 `Idempotency-Key`
- 4xx：发送方 SHOULD 停止重试，除非错误是 `rate_limited`
- `rate_limited`：HTTP 发送方 MUST 执行[通用重试裁决](../sync/api-conventions.md#9-rate-limit)，只有完全缺头时才可采用正式 Problem 提示，非法头禁止自动重试。非 HTTP 使用 `retry_after_ms`
- `duplicate_conflict`：发送方 MUST 停止并告警

Applet 处理外部网络写入失败时 SHOULD 生成 bridge error event，而不是静默丢弃。

## 15. Conformance

Applet v1 conformance 按 profile 继承拆分。实现声明某 profile 时 MUST 测试该 profile 的 required endpoints / event kinds；未声明的 profile/add-on surface MUST 返回 `unsupported_feature` 或 policy-denied，不得静默放行。

`ak.profile.applet_service.v1` 的 base bot-only 基线 MUST 测试：

- registration 签名
- Realm／handle namespace 匹配及受管 actor 的 accepted create／current manager 验证
- transaction 幂等性
- transaction push 的逐次 `delivery_authentication_record`（§7.3.1）
- `Source-Service-ID`、`Destination-Service-ID`、`Idempotency-Key`、body digest 与 `delivery_authentication_record` 之间的幂等 / replay 绑定
- capability enforcement
- bot actor attribution
- 当实现暴露 self/admin Applet install 时，install preview / commit / revoke aggregate operation 的幂等性
- `ak.edge.applet.transaction.command.submit.v1` 只能作为 operation，绝不能作为 durable Event kind

`ak.profile.applet_bridge.v1` 继承 `ak.profile.applet_service.v1`，并且 MUST 额外测试：

- actor 解析
- Realm 解析
- protocol metadata
- Ghost Actor accountability
- portal Realm metadata
- duplicate external event 处理
- bridge error event 可见性

`ak.profile.applet_delegated.v1` 继承 `ak.profile.applet_service.v1`，并且 MUST 额外测试 delegated grant binding、`executed_by` / `authorization_ref` / `applet_id`、双签名 UI 归因以及 `registration_epoch` evidence 校验。

`ak.profile.applet_e2ee_join.v1` 继承 `ak.profile.applet_service.v1`，并且 MUST 额外测试独立 E2EE join authorization、MLS roster applet-managed 标记以及 `applet_e2ee_join_unauthorized`。

`ak.profile.applet_widget.v1` 继承 `ak.profile.applet_service.v1`，并且 MUST 额外测试 widget origin isolation、CSP、宿主代理授权、consent 以及 host session / device-key 不披露。

`ak.profile.applet_commands.v1` 继承 `ak.profile.applet_service.v1`，并且 MUST 额外测试有界静态 `command_catalog`（`≤ 32 KiB` JCS、`command_key` 严格升序与 `registration_epoch` 绑定）、`applet_public_bot_surface` 非枚举同切面精确披露与 `runtime`/`widget` 双围栏裁剪、无参 `bot_message` 确定性文法／`command_consumption_floor`／防循环门禁，以及 `ak.schema.applet_widget_command_launch.v1` 的消息修订锁定（防 TOCTOU）与同意前零明文入沙箱。

## 16. v1 互操作要求

- `applet_registration` 的字段集由 [`applet-package.schema.json`](../../artifacts/schemas/applet-package.schema.json) 与 [`event-payload.schema.json#/$defs/applet_registration_payload`](../../artifacts/schemas/event-payload.schema.json) 固定（closed，`additionalProperties:false`），至少包含 service DID、`base_url`、namespace、protocol、`requested_scopes` 与 `webhook_signature_policy` signing policy。它**不携带** capability refs 与 expiry：实际授权由独立的 `ak.capability.grant` 承载并有自己的 `temporal` 约束，registration 的时效由 `registration_epoch` 与 controller 的 revoke 表达。
- Namespace pattern grammar（命名空间模式语法）MUST 明确 Realm／portal、handle 与外部 protocol id 的路由匹配边界；不包含 Actor DID namespace；namespace 命中不授予写权限。
- Transaction push 操作 MUST 包含 exact `applet_id`、`source_id`、其封闭分支的非空 Event/Signal 批次或 `authoring_context`、`Idempotency-Key`、HTTP message signature 与 received_at audit metadata；**两个投递方向（node→Applet 与 app/bridge→arkret edge inbound）都 MUST 携带逐次投递 RFC 9421 来源签名并由接收方逐次验签，覆盖 header 集、失败码与认证记录见 §7.3.1**；纯 bearer 的 transaction push MUST 被拒绝。外部 source network、存在时的稳定原生 external event id、mapped actor、target Realm 与 operation refs 必须落在具体 Arkret Event 的 `external_ref` / provenance / capability refs 中，不得通过 transaction 专用 durable Event 表达。
- Protocol metadata schema（协议元数据 schema）MUST 声明外部系统、identity mapping、permission mapping、E2EE boundary、rate limit 和 supported media types。
- Bridge error event 使用 `ak.applet.bridge_error`，必须绑定 failed transaction、外部错误类别、是否可重试和可见范围；不得泄露未授权外部正文。
- 原签 external_ref 仅表明来源。创建时 external_event_id MUST 是平台稳定原生消息编号；变更仅可填写该次动作跨重连、跨订阅稳定的原生编号，或 metadata 已登记的同 (protocol, external_instance_id, external_location_id) 内原生对象 ID 与平台单调修订号的无歧义长度前缀组合。没有独立编号时 MUST 省略，禁止用目标创建 ID、连接序号、到达时间、UUID 或正文摘要冒充。Station MUST NOT 按 external_ref 或其 event_id 去重，只按 EventId 和 HTTP Idempotency-Key 执行既有幂等规则。
- 桥接 MUST 用持久化本地账本绑定 (gateway_actor_id, ghost_actor_id, scope_ref, external_ref, local_delivery_coordinate, arkret_event_kind, target_object_ref, sub_action_discriminator)，包括每次批量回调内的独立目标与表态 key。首次签名与保存完整原签字节、MLS 发送状态原子完成，提交前耐久冻结，重试逐字节重放。瞬态序号必须隔离到所属订阅。跨订阅无稳定编号时先比较已物化终态或平台单调修订水位，已收敛或更新则零写入，无新旧依据则暂停并审计。
- 单槽表态先读当前 message_reactions，目标状态已相同则零写入，否则按网关、Ghost、scope、target_ref 和投递坐标原子冻结旧 key 及 expected_reaction_event_id，再依次提交带 CAS 的 remove 和 add。两条原件共享完全相同的 external_ref，分别按 kind、目标与 key 冻结独立 Event。重试跳过已确认步骤，已签步骤只重放原字节，全部成功后才确认投递。
- Applet UI widget sandbox MUST 与 Realm capability、origin isolation、CSP、token scoping 和 user consent 绑定；widget 不得直接获得 Arkret session token 或未授权 Event history access。该 sandbox 的字段与约束在 [§17 Applet UI Widget](#17-applet-ui-widget) 定义。

## 17. Applet UI Widget

**全生命周期限制。** 宿主 MUST 对导航、嵌套资源、重定向、脚本请求、WebSocket 建连及重连逐跳限制目标，按 [API 约定 §11.2](../sync/api-conventions.md) 在每次连接前核实际目标，初次 DNS 结果不授予后续许可。禁止逃出沙箱的顶层导航和未授权外联。平台不能强制执行时禁用相应联网能力，隔离不可保证时不加载。每条宿主消息核当前实例、来源与仍有效的授权交集，禁止向不透明来源广播秘密。撤权时关闭相应连接并丢弃未执行请求。拒绝须在向受禁目标发包或产生业务效果前完成。

部分 Applet 在 Arkret 客户端内嵌入 UI widget（如 Slack-style 交互卡片、配置面板）。Widget 在 host 客户端的信任边界内渲染，因此 MUST 被沙箱隔离。本节定义 §16 引用的 widget sandbox 的最小 normative 形态。

是否提供 widget 由 Applet 决定（可选）；但**若 Applet 提供 widget，则其 widget 声明（registration、package manifest 或 describe 响应内）MUST 通过 `ak.schema.applet_widget_declaration.v1` 校验**（[`applet-widget-declaration.schema.json`](../../artifacts/schemas/applet-widget-declaration.schema.json)）并包含下列全部 required 字段。顶层的可选性仅限"是否提供 widget"这一选择，不得用于省略已提供 widget 声明中的任一 required 字段：

| 字段 | 类型 | 必填 | 说明与约束 |
| --- | --- | --- | --- |
| `schema` | string | required | 固定 ak.schema.applet_widget_declaration.v1。 |
| `widget_origin` | `string`（origin） | required | Widget 内容来源 origin（scheme + host + port）。host 客户端 MUST 在隔离 origin（iframe sandbox 或等价机制）内加载 widget，MUST NOT 在 host 客户端自身 origin 下执行 widget 代码。**出站目标校验（normative）**：`widget_origin` 的 scheme MUST 为 `https`（本地开发例外须 deployment policy 显式声明），且 host 客户端在加载前 MUST 对其 host 执行 [`../sync/api-conventions.md` §11.2](../sync/api-conventions.md) 的出站网络目标策略——命中 loopback / private / link-local / cloud-metadata（如 `169.254.169.254`）等禁止地址类别时 MUST NOT 加载该 widget。否则恶意 applet 可把 `widget_origin` 指向内网 / metadata 端点，借用户浏览器发起 client-side SSRF（内网存活探测、计时侧信道）。 |
| `csp` | `string` | required | 适用于 widget 文档的 Content-Security-Policy。host 客户端 MUST 强制该 CSP，并 MUST NOT 放宽到允许 widget 访问 host 客户端的 DOM、storage 或 session。 |
| `token_scope` | `object` | required | 宿主本地代理上限，约束动作、资源选择器、Realm 和最长期限。 |
| `consent_required` | `boolean` | required | 是否需要在加载前向用户展示 consent / capability 摘要。 |

约束（normative）：

- **Origin 隔离**：widget MUST 在与 host 客户端隔离的 origin 中运行；host 客户端 MUST NOT 把自身 origin 的 cookie、localStorage、IndexedDB 或 in-memory session 暴露给 widget。
- Widget 仅可通过隔离的宿主消息通道请求动作。不得交付用户会话、设备钥或独立 Widget HTTP 凭据。服务端不签发 Widget Token。
- **History 读取不可越权**：widget MUST NOT 通过任何接口读取超出其 capability scope 的 Event history；host 客户端 MUST 以 widget 的 scoped capability 为准做 history 访问授权，未授权范围 MUST 拒绝。
- 宿主每次代发读写前均 MUST 核对来源、`token_scope` 与当前用户同意的交集。超范围、超时、撤回、停用或卸载均在本地拒绝，不发网络请求。通过检查后宿主使用常规会话，服务端继续校验正常权限。
- **Consent**：`consent_required=true` 时，host 客户端 MUST 在加载 widget 前向用户展示其 origin 与请求 scope，未获 consent MUST NOT 加载。

普通成员对已获准读取的 Applet 代发 Event，MUST 使用原 StreamCommit 绑定的最小 Service 历史验签投影，合同见 sync/authority-commit-log.md。该只读投影只服务 exact Event 验签，不授予 runtime completion、私有创建／问责记录或整段历史读取权；current 安装状态变化不替代原 accepted fact。


## 18. 受限 Device 认证、业务授权与内容供给

完整合同见 [Realm actors §5](./realm-actors.md#5-devicehttp-与业务身份)。
Device HTTP 使用 Arkret-Managed-Device 的完整 realm actor 元数据，直达所属 Realm 当前治理方；
无 SessionGrant。Service 的管理签名不能代替业务端点签名。
每个实际 scope／action 逐项同时满足原 Device 授权、current manager、安装、terminal child、
membership、Policy 与审批。
Blob、MLS material、历史验签与 to-device 队列采用同一完整身份和 current 门；scope 不能互相拼接。
Device 的具体 operation/action 配对以 applet-managed-authority-registry.json 为准。
Applet 自行保存端点和 MLS 私态。端点、管理 Service 和治理站均不能以 Bot 身份访问 Account 备份操作。

## 19. 管理配置与治理接纳

轻量 Ghost 的创建与审批见 §9.1。配置受管 Bot 时，管理员在 Realm 的治理 Station 发起明确配置意图；治理方验证其权限，调用 Applet runtime 准备候选。
runtime 保管私钥，只返回签名 candidate／Event；治理方核候选、当前许可及适用审批后通过标准 Event submit 接受。
配置请求的 originating_actor 是操作者身份，不是主体所属 Station。新主体属于该 Realm。
accepted 配置结果必须带真实创建 Commit；candidate、pending、unknown 不能宣称创建成功。
详细职责、幂等和精确结果恢复见 [管理配置](./applet-management-source.md)。


<!-- BEGIN ak-http-signature-covered-set ak.http_signature.scenario.applet_managed_device.v1 -->
- `@method`、`@target-uri`、`@authority`
- `arkret-managed-device`、`destination-service-id`
- `content-digest`（有 body 时）、`idempotency-key`（操作使用时）
<!-- END ak-http-signature-covered-set -->

`ak.vector.capability.applet_bridge_ghost_creation_authority.v1` 验证轻量 Ghost 创建权限。Service 业务 parent 和 terminal child 仍须各自通过真实能力链校验。

Applet 故障恢复与端点替换按 [Realm 主体 §10](./realm-actors.md#10-换钥与故障隔离) 执行。

## 20. Applet 命令目录、受管 Bot 公开表面与双路径交互（normative）

认证向量 `ak.vector.applet.command_discovery.v1`（[`applet-command-discovery-fixture.json`](../../artifacts/fixtures/applet-command-discovery-fixture.json)）覆盖本节。Applet 命令能力仅适用于**普通协作 `Realm` 及其所属 `Strand`（`discussion` 轨道）**，**MUST NOT** 在 `DirectConversation`、个人 `Sidecar`、`Principal Control Realm` 或 `realm_control` 流中暴露或执行；轻量 `Ghost`（`ActorId.ghost`）与个人 `Agent`（`ActorId.account`）不承载本目录。

### 20.1 静态有界目录与 `registration_epoch` 绑定

- 当且仅当 `claimed_profiles` 包含 `ak.profile.applet_commands.v1` 时，`AppletPackage`、派生 `ak.applet.registration.payload.manifest`、`planned_registration_projection.manifest` 与 `AppletRegistrationEpochTranscript.security_policy` **MUST** 携带非空闭合 `command_catalog`（[`applet-package.schema.json#/$defs/command_catalog`](../../artifacts/schemas/applet-package.schema.json)）；未声明该 profile 时 **MUST** 省略 `command_catalog`。禁止安装后从外部 URL 动态拉取可变命令定义。
- `command_catalog` 的 RFC 8785 JCS 编码总长 **MUST** `<= 32768` 字节，含 `1..32` 条按 `command_key` UTF-8 字节严格升序且无重复的 `command_definition`。每条命令的 `contexts` 为 `["composer", "message", "strand"]` 的非空严格升序子集；可选 `parameters`（`1..16` 项，空时省略）内 `parameter_key` 唯一，`enum` 的 `options`（`1..32` 项）按 `option_key` UTF-8 字节严格升序唯一。任何命令语义变化均改变 `registration_epoch`，强制重新经过 §4b `InstallPlan` 预览与管理员原签确认。
- 若任一命令的 `binding.kind == "widget"`，包与注册 **MUST** 同时声明 `ak.profile.applet_widget.v1` 并携带合法 `widget` 声明。目录与公开表面仅描述交互入口，不授予历史读取、MLS 旁路、调用者越权代写或外部导出许可。

### 20.2 受管 Bot 公开表面精确读

普通成员客户端从协作群快照已知公开 `applet_registration`（含 `manifest.command_catalog`）及当前 `member_state == "join"` 的受管 Bot `ActorId.realm`，并按 [Realm 主体 §8.3](./realm-actors.md#83-受管-bot-公开表面按次披露normative) 与 [当前结果 §2.3](../sync/current-state.md#23-本次加入来源normative) 调用 `ak.{self,peer}.current_state.read.exact.v1`（`selector={kind:"applet_public_bot_surface",actor_id}`）取得治理站同切面核验的最小公开表面（含 `profile: {display_name, avatar_blob_ref?}`、注册绑定、`widget_commands_allowed` 与 `allowed_command_keys`）。多个 Bot 提供同名 `command_key` 或 `title` 时客户端 **MUST** 展示完整提供者身份消歧；宿主内置客户端命令优先且不得被覆盖；提交前若本地最新 `(actor_id, applet_id, service_id, registration_event_id, registration_epoch)` 已变化，客户端 **MUST** 本地拒绝并提示刷新，不得改投同名新 Bot。

### 20.3 `bot_message` 确定性文法、消费水位与 E2EE 门禁

1. **客户端构造**：`binding.kind == "bot_message"` 仅允许无用户输入参数（仅当 `contexts == ["message"]` 时可声明单个 `context_message_ref` 并映射为 `ak.message.create.payload.reply_to_id`）。客户端生成标准 `ak.message.create`：`content.kind == "ak.content.text"`（禁止 `long_text` 与 `composite`），`audience_mentions` 缺省，`content.mentions` 恰含 1 项且 `subject_actor_id` 逐字节等于目标受管 Bot 的完整 `ActorId.realm`，`content.body` 为单行 `<@non_whitespace_label> /<command_key>`。已激活 MLS 的协作群中，若目标 Bot 未满足 §12 `ak.profile.applet_e2ee_join.v1` 或不在当前有效 MLS 成员名册内，客户端 **MUST** 禁用其 `bot_message` 命令。
2. **受限 Device 消费与防重放／防循环**：Bot 的受限 Device 消费者在启用完成时 **MUST** 将所属协作群 `Realm` 流当前 `effective_stream_head.stream_position` 耐久保存为 `command_consumption_floor`（重装或新安装实例重新取新水位）。仅当原件同时满足 `kind == "ak.message.create"`、无 `external_ref`、`actor_id` 为人类 `Account`（拒绝任何 Bot 或 Ghost 发送者以防循环触发）、`covering_commit.stream_position > command_consumption_floor`、`mentions` 唯一命中自身、`audience_mentions` 为空，且 `body` 去首段 `^@\S+[ \t]+` 后精确匹配当前 `allowed_command_keys` 中 `bot_message` 命令的 `/<command_key>` 时才可分发，并以 `(bot_actor_id, source_event_id, command_key)` 原子耐久去重。

### 20.4 `widget` 两阶段披露与闭合启动握手

1. **上下文修订锁定（防 TOCTOU）**：从 `"message"` 上下文触发时，宿主立即冻结 `frozen_message_context = {strand_id, message_id, carrier_event_id, revision_commit_id}`（从 `"strand"`/`"composer"` 触发可冻结 `frozen_strand_context = {strand_id, expected_commit_id}`）。确认放行前若目标消息发生 `ak.message.revise`（最新 `carrier_event_id` 漂移）、被 `object_redaction` 撤回或失去读取资格，宿主 **MUST** 立即本地终止，零加载、零外发。
2. **两阶段确认与隔离通道传参**：当 `binding.external_disclosure_required == true`、携带 `frozen_message_context` 或 `widget.consent_required == true` 时，宿主 **MUST** 先在原生受控界面展示目标 Bot、`widget.widget_origin`、锁定修订预览与 `token_scope`；未获确认或立起 `runtime`/`widget` 围栏时零网络加载、零明文入沙箱。确认后宿主仅加载裸 `widget.widget_origin`（**MUST NOT** 将正文、引用或参数拼入 iframe URL 的 path、query 或 fragment），经精确绑定 `targetOrigin = widget.widget_origin`（禁止 `"*"`）的隔离宿主通道投递符合 `ak.schema.applet_widget_command_launch.v1`（[`applet-widget-command-launch.schema.json`](../../artifacts/schemas/applet-widget-command-launch.schema.json)）的闭合启动上下文。
