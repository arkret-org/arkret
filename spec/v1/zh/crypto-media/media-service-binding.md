---
title: Media Service Binding
status: candidate
normative: true
stability: v1
updated: 2026-10-18
sidebar:
  label: Media Service Binding
---

## 0. 规范语言

本文中的规范关键字（**MUST** / **SHOULD** / **MAY** 等）按 [conformance/normative-language.md](../conformance/normative-language.md) 解释；仅大写形式具规范约束力。

## 1. 目标与范围

本文件定义 Arkret 多人会议的 **transport-agnostic 媒体服务 backend 绑定**：媒体服务发现（`ak.realm.settings.update` 的 multi-focus 描述符）、token / participant binding 兑换、focus 选举与 session 持久化、SFU 权限与 participant identity 交叉校验，以及媒体 E2EE 帧密钥注入与治理绑定。LiveKit / mediasoup / Janus / arkret_native / MoQ-relay 都作为可替换 backend 通过 `foci[].focus_kind` 区分，具体 wire 见 [`bindings/<focus_kind>.md`](./bindings/) 附录。

边界：

- ephemeral 信令（offer/answer/candidate、ICE/TURN 发现与刷新、一对一通话、推送）见 [`webrtc-signaling.md`](./webrtc-signaling.md)。
- durable 会议状态（`ak.call.state` payload、状态机、participant 与录制生命周期）见 [`call-state.md`](./call-state.md)。

## 2. Realtime Media Services

`ak.realm.settings.update` 把媒体服务声明为 **multi-focus 列表 + transport-agnostic backend 描述符**。协议层永不规定 SFU 内部协议；LiveKit / mediasoup / Janus / arkret_native / MoQ-relay 都作为可替换 backend 通过 `foci[].focus_kind` 区分，具体 wire 见 [`bindings/<focus_kind>.md`](./bindings/) 附录。

```json fragment
{
  "kind": "ak.realm.settings.update",
  "payload": {
    "value": {
      "service_id": "ak:did_core:webvh:z7ECJ5c1A1o5Xr1AdPqPCBD7L",
      "modes": [
        "turn",
        "sfu"
      ],
      "ice_configuration_url": "https://media.example.com/_arkret/self/calls/ice-configurations/resolve",
      "foci": [
        {
          "focus_handle": "fra-1",
          "focus_kind": "livekit",
          "region": "eu-fra",
          "token_endpoint": "https://media.example.com/_arkret/self/calls/media-tokens/issue",
          "connect_url": "wss://livekit-fra.example.com",
          "capabilities": ["audio", "video", "screen", "e2ee_sframe"],
          "health_url": "https://media.example.com/health/fra-1"
        },
        {
          "focus_handle": "us-east-1",
          "focus_kind": "livekit",
          "region": "us-east",
          "token_endpoint": "https://media.example.com/_arkret/self/calls/media-tokens/issue",
          "connect_url": "wss://livekit-use.example.com",
          "capabilities": ["audio", "video", "screen", "e2ee_sframe"],
          "cascade_group": "livekit-cloud-mesh-a"
        }
      ],
      "default_call_mode": "sfu",
      "allowed_call_modes": [
        "p2p",
        "sfu"
      ],
      "recording_supported": false
    }
  }
}
```
字段语义（normative）：

- `foci[].focus_handle`：focus 在该 Realm media service 内的稳定 ID；进入签名 canonical bytes 与 `session_focus` 选举（见 [`call-state.md` §4.1](./call-state.md)）。
- `foci[].focus_kind`：backend binding 标识。字段名用 `kind` 轴而不是 `type`：这是 Arkret 自有的封闭 registry，而 `type` 轴按 [`tools/data/naming/classification-field-registry.json`](../../../../tools/data/naming/classification-field-registry.json) 只留给逐字沿用外部标准的字段。v1 注册值：`livekit`、`mediasoup`、`janus`、`arkret_native`、`moq_relay`（实验保留位，v1 周期内不提供 normative binding）。`moq_relay` 在激活前必须由独立 binding 精确钉定 `draft-ietf-moq-transport` revision、Arkret participant/session/track 到 MOQT namespace/track/object 的映射、relay authorization、SFrame / secure-object 绑定、resume 与错误语义；草案 revision 变化按新 binding profile release 处理，不得原地漂移。客户端遇到未知或 unsupported `focus_kind` MUST fail closed（错误码 `unknown_focus_type`），不得尝试把 token 交给任意 SDK。
- `foci[].token_endpoint`：token 兑换端点；所有 backend 共用同一抽象（见 §3），差异只在 `backend_token` 形态。
- `foci[].connect_url`：backend 连接入口；具体协议由 backend binding 附录定义。
- `foci[].capabilities[]`：该 focus 支持的能力子集，用于客户端能力协商。
- `foci[].health_url`（optional）：客户端预检 endpoint，返回 `200` + `{"status":"ok","load":<0..1>}`。**只用于尚未 commit `session_focus` 前**排序本地 `foci_preferred`；一旦 `call_focus` 已存在 `session_focus`，connect 失败 MUST 暴露为 focus 不可用，不得静默切到另一 focus（`session_focus_no_split_brain`）。
- `foci[].cascade_group`（optional）：声明属于同一 backend cluster 的 focus 集合；客户端可据此向用户披露"跨区域会议由 backend 内部级联"。协议层不规范 SFU-to-SFU cascading 协议；每个 backend 自行实现 mesh，正式 Arkret wire 只公开 `foci[].cascade_group` 与用户可见披露语义。

`ak.realm.settings.update` 的媒体描述符位于 `payload.value`；`payload.value.foci[]` MUST 非空。只提供单个 `sfu_endpoint`、把媒体描述符扁平放在 `payload` 下，或缺少 `payload.value.foci[]` MUST fail closed，返回 `schema_violation` 或 `failed_precondition`，原因码 `media_service_foci_required`；服务端不得在实时路径中自动补写、normalize 或推断 focus。

**字段集合是封闭的（normative）**：`payload.value` 与 `foci[]` 的完整字段集以 [`event-payload.schema.json`](../../artifacts/schemas/event-payload.schema.json) 的 `$defs/realm_media_service_payload` 为权威机读真源，二者都 `additionalProperties: false`；`foci[].focus_handle`、`focus_kind`、`token_endpoint` 与 `connect_url` 是 required。**token issuer 的部署配置 MUST NOT 出现在本 current state 中**——签名 key id、token audience、TTL 与 backend API 凭据都是 `foci[].token_endpoint` 所指服务自己的配置，把它们写进本 current state 会有两个后果：轮换一次 issuer key 就需要一条持有 `ak.realm.settings.update` / `ak.policy.manage` capability 的 Realm policy Event，且 issuer 内部配置对全体 Realm 成员外露。客户端与 token issuer MUST 都按同一 schema 消费该 current state；任何一侧私自读写未登记字段，都会让另一侧对同一条已签名 current state 解析出不同结果，而这种错配不会被任何东西报错。

修改该 state event 需要 `ak.realm.settings.update` 或 `ak.policy.manage` capability。

### 2.1 完整性绑定（normative）

**Station 兼任 issuer（current-v1，normative）**：持有真实 `station` Service DID 的 Station MAY 承担媒体 credential issuer 职责。此时 accepted `payload.value.service_id` MUST 指向该 Station；own-Station binding 的 `route.service_kind` MUST 保留 method-native DID Document 实际声明的 `station`，不得改写为 `media_service`。验证方 MUST 独立验证当前 DID 的唯一该角色 ArkretService entry、完整 method authority／防回退与 canonical HTTPS endpoint，并核该 route 对应的已验证 Station Describe 声明 `ak.profile.media_service_binding.v1`、所选 focus 的 backend sub-profile，以及包含 `ak.self.call.media_token.exchange.issue.v1` HTTP binding 的已登记 Station operation bundle。仅有 Station 身份、Describe profile 或可访问 token URL 均不构成媒体授权；还 MUST 命中目标 Realm 当前 accepted assignment，且所有 SFU token endpoint origin 与该 route 一致。签署 key MUST 是与该 route 同一已验证当前 DID Document 的 assertion-capable Ed25519 key，所有签名 verification_method MUST 命中返回的 signing_keys。Station 的此职责不授予媒体明文可见权，也不要求视频流量经过 Station 进程；实际 backend 仍由 focus 描述符选择。独立 `media_service` role 不因本条取得 `service_did_endpoint` 资格；其独立身份供给须按自身角色合同承载，不能由 Station 身份伪装。

`ak.realm.settings.update` 的 `service_id` 与 `foci[].token_endpoint` 是媒体 SFU token 签发权与 issuer DID 锚定的**信任根**(见 §3 / §7 与 [`call-state.md` §4.1](./call-state.md))。为保证"谁担保该 `service_id` / endpoint 列表未被篡改",本节固定:

- `ak.realm.settings.update` state Event（含 `service_id`、`ice_configuration_url` 与全部 `foci[].token_endpoint`）MUST 通过普通 Event proof、authority-commit admission 与 accepted StreamCommit state 物化；客户端不得接受未进入当前 accepted policy projection 的本地/OOB endpoint。
- 可选的 `ice_configuration_url` 只描述该服务自己的 ICE endpoint；其 origin 必须属于此 descriptor 的服务。设备始终按 WebRTC §4.1 向本账号的归属 Station 获取 ICE。
- 普通已登录客户端在把这些字段锚定为 credential issuer DID 前，MUST 通过 [`../sync/server-trusted-results.md` §5.9](../sync/server-trusted-results.md) 的 `ak.self.media_service_binding.read.resolve.v1` 取得自己 Station 在其 exact accepted basis 下给出的已验证 `route` 与 `signing_keys`，并把 `route.service_id` 与本地已安装的该 current state 当前值逐字比较，再核对每个 `foci[].token_endpoint` 的 origin 落在 `route.base_url` 之内；不相等、缺失、stale 或结果窗口已过期时 fail closed（`media_service_binding_uncovered`）。客户端 MUST NOT 自行解析该 service DID 的 method history、witness 记录或 describe，也 MUST NOT 把任意候选 origin 的自报当作 route。服务器、联邦接收方与独立审计者按各自角色继续执行 DID 权威验证。普通 endpoint 变更不改变 MLS key 持有人，因此不得仅为它强制 rekey。
- `media_service_decryption_allowed` 或 `plaintext_visible_services` 的 accepted effect 改变媒体明文接收者，但不改变 MLS leaf 集合，因此不推进 `key_access_revision`（[`encryption-and-audit.md` §2.4.1](./encryption-and-audit.md) 只由 membership 推进）。解密媒体的 SFU／MCU 只经 §8.1 取得绑定 call、focus 与 participant 的 frame key，是否向它发布只按当前 accepted policy projection 与 §8.2 三层校验判定。

## 3. Token Exchange (normative)

通话邀请的三层 Consent、exact 关系、current cut 与 mandatory `join_context` 分支见 [`webrtc-signaling.md` §3b](./webrtc-signaling.md)。token issuer **MUST** 独立执行其适用分支；较早产品投递成功不得替代首次接触 token cut。

归属站与签发方各自按 `scope_ref` 和 `call_id` 核实已接受的 [CallCreate 及同一父流](./call-state.md#4-会议状态事件)。私有流仅可使用 H 本站的端到端加密焦点，禁止向项目 G 或外部媒体服务请求密钥、解密或混流。

媒体兑换经原账号及原端点的认证会话提交。归属站是当前 issuer 时本地签发，否则按已核授权及焦点路由，将完整请求、nonce 与 `endpoint_signer={verification_method,public_key_base64url}` 经 `ak.peer.call.media_token.exchange.issue.v1` 转交。本站从当前端点原授权解析实际公钥，签名覆盖请求、操作、双方 Station、时窗和 nonce。接收方核授权方法与端点一致，禁止由请求方自行声明公钥。

站间兑换仅在 `join_context.kind=invitation` 时必须携带内联 `consent_admission_cut`（见 [media-operations.schema.json](../../artifacts/schemas/media-operations.schema.json)）。其它分支 MUST 省略。该字段恰含 `evaluated_at` 和 `expires_at`，随站间请求由 RFC 9421 签名及本次至少 128 bit 的随机 nonce 绑定。H MUST 每次兑换重新求值，不得从缓存或幂等重取结果签发。M 按[协议时间总表](../conformance/scalability-constraints.md)的 `ak.time_tolerance.consent_admission_cut.v1` 验证超前量和严格正寿命，截止不得晚于邀请截止，实际消费时必须严格早于截止。此内联材料没有 M 的请求计时起点，仅限本次兑换使用，不缓存、不证明实际传输时长，亦不能代替下述最终释放前的现行判定。

此站间兑换适用于当前 Human 账号设备。归属站发送前 MUST 在本地 accepted Human PCR genesis 上核完整 Account、当前治理站和 generation 0，连同当前设备授权对原请求作站间签名。按 authority-commit-log §8.1，Human PCR 的治理站固定为该账号归属站。对邀请分支，SFU 签发方在最终释放前 MUST 用新 nonce 向该归属站请求现行 media_token Consent 裁决，核逐字段绑定的请求摘要、有效期、generation 0，以及归属站在裁决时点的 assertion key 签名。归属站自行验证私有 genesis 与当前 Consent；签发方使用本站独立验证的归属站 DID 方法权威，不要求复制远端私有 PCR。组织或 Agent 的 PCR 不得走这一 Human 设备分支。


请求：

```http
POST {token_endpoint}
Authorization: DPoP <session_grant>
DPoP: <proof JWT>
Content-Type: application/json
```

请求 body（与 `CallMediaTokenExchangeRequestBody` 共用同一机读合同）：

```json schema=schemas/service-operation-dtos.schema.json#/$defs/CallMediaTokenExchangeRequestBody
{
  "scope_ref": {"kind":"realm","realm_id":"ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5"},
  "call_id": "ak:call:ARzVic5s2NUShp82C8GPo-shbkm7isUWyvILLThc3aNL",
  "actor_id": {
    "kind": "account",
    "account_id": {
      "principal_id": "ak:did_core:webvh:z6mkfixture",
      "station_id": "ak:did_core:webvh:z6mkfixturestationexample"
    }
  },
  "endpoint": {"kind":"device","device_id":"ak:device:0198c2f4-0000-7000-8000-000000000001"},
  "focus_handle": "fra-1",
  "delegated_grant_ids": [
    "ak:grant:AUFBzmnhUmJ_VzOH2YJX1xVzwAsxVk_-5MZ_5wu41zCA"
  ],
  "desired_media": { "audio_enabled": true, "video_enabled": true, "screen_share_enabled": false },
  "join_context": { "kind": "voluntary", "created_at": "2026-05-27T12:30:00.000Z", "expires_at": "2026-05-27T12:31:00.000Z", "nonce": "AAAAAAAAAAAAAAAAAAAAAA", "proof": { "verification_method": "did:webvh:z6mkfixture:alice.example#device-1", "signature": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" } }
}
```

响应（binding scheme 由本 operation 固定为 `ak.media.participant_binding.v1`，不重复携带）：

```json schema=schemas/service-operation-dtos.schema.json#/$defs/CallMediaTokenExchangeResponseBody
{
  "focus_handle": "fra-1",
  "backend_kind": "livekit",
  "connect_url": "wss://livekit-fra.example.com",
  "backend_token": "<opaque to Arkret protocol — backend-specific>",
  "participant_id": "ak:rtc_participant:0198c2f4-0000-7000-8000-000000000000",
  "participant_binding": {
    "expires_at": "2026-05-27T12:34:56.000Z",
    "issuer_kid": "did:webvh:z6mkfixture:media.example#key-1",
    "signature": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
  },
  "expires_at": "2026-05-27T12:34:56.000Z",
  "scope_ref": {"kind":"realm","realm_id":"ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5"},
  "call_id": "ak:call:ARzVic5s2NUShp82C8GPo-shbkm7isUWyvILLThc3aNL",
  "actor_id": {
    "kind": "account",
    "account_id": {
      "principal_id": "ak:did_core:webvh:z6mkfixture",
      "station_id": "ak:did_core:webvh:z6mkfixturestationexample"
    }
  },
  "endpoint": {"kind":"device","device_id":"ak:device:0198c2f4-0000-7000-8000-000000000001"},
  "media": {
    "audio_enabled": true,
    "video_enabled": true,
    "screen_share_enabled": false
  }
}
```

核心约束（normative）：

- **Backend token branch**：`backend_kind` 与 `backend_token` 形状 MUST 逐项匹配。`arkret_native` branch 是 closed `{verification_method,payload,signature}` object，其中 `payload` 也是 closed typed object；其余 v1 branch 是非空 string。实现不得使用 `Value`、object-as-JSON-string、先尝试 string 再尝试 object，或任何未登记 fallback。
- **TTL 短期化**：`backend_token` 和 `participant_binding` 的签发方 MUST 按 `ak.time_tolerance.media_token.v1` 约束实际正寿命。验证端按 `ak.time_tolerance.media_token_remaining.v1` 限定 `expires_at` 减本机当前时间的正剩余量；若载体同时绑定可信签发时刻，还须核验起点超前量与实际签发寿命。不得将接收方的偏差额度用于延长签发寿命或到期宽限；推荐上限 SHOULD ≤ 300s。过期前客户端 MUST 重新兑换；backend token 一旦泄漏在 TTL 内通常不可吊销（除非 backend 提供 revocation list），短 TTL 是工程兜底。
- **Token issuer DID 锚定**：`ak.realm.settings.update` 是 `commit-ordered projection` 单值 current state；`participant_binding.issuer_kid` 的 controller bare DID MUST 逐字等于当前 epoch 唯一 settled `realm_settings.media_service.service_id`，具体 key MUST 命中 §2.1 同一 service 结果 `signing_keys` 中的某个 `verification_method`。current state 缺失、必要证明未就绪、安全确认故障或结果 service 不等时均不可用，不存在多 service 列表或“之一”分支；验签不要求逐 token 在线解析 DID。出现新 service / key epoch、binding invalidation 或该结果窗口过期时重新取得 §2.1 的结果，普通客户端不因此获得 DID 权威验证职责。客户端 MUST 拒绝来自未授权 DID 的 token，错误码 `token_issuer_unauthorised`。该规则把 token 签发权与 Realm policy 锁定，防止任意 service 凭空铸造 join token。
  - **命名与类型（normative）**：`issuer_kid` 是 issuer **key identifier**，不是 issuer service identifier，因此该字段名不得改成 `issuer_id`。其值 MUST 是带 verification-method fragment 的 DID URL（例如 `did:web:media.example#key-1`）；去掉 `#fragment` 后得到的 service DID 才与当前 epoch 的 `service_id` 做锚定。`service_id` 标识服务主体，`issuer_kid` 标识该主体用于本次签名的具体密钥，二者不可互换。
  - **轮换语义（normative）**：`participant_binding` 只承诺本节定义的九字段，**不**绑定签发时的 media_service epoch。issuer 锚定按**写入 `ak.call.state` 时的当前 epoch** `service_id` 判定（[`call-state.md` §4.1](./call-state.md)），因此一次 media_service 轮换（旧 `service_id` 被移出当前 epoch）即时作废由被移出 service 签发、尚在 TTL 内的在途 binding：reducer MUST 以 `token_issuer_unauthorised` 拒绝其落账，客户端 MUST 重新向当前 epoch service 兑换。此活性窗口受原签发寿命限制，不引入跨 epoch binding 复用；实现 MUST NOT 为旧 epoch binding 增设 grace 接受。
- **`participant_id` 形态**：作为 SFU-local 短期随机 handle，scope 限 `(call_id, focus_handle, sfu_did)`；MUST NOT 携带可关联到长期 actor 身份的可识别信息（与 [`webrtc-signaling.md` §4.1](./webrtc-signaling.md) pairwise pseudonym 规则对齐），也不得由可公开重算的主体元组确定性派生。完整 ActorId／完整 EndpointId 与 media 范围的绑定职责由下方 `participant_binding` 的签名承诺承担。
- **`participant_id` 传播边界**：因为它本身不携带 actor 链接信息，客户端 **MUST** 把它写入 `ak.call.state.roster_delta.op="join"` 的 participant value（用于 §7 cross-check）——这条安全集合 value 是 Realm-encrypted control state，不构成 actor-身份外泄。但 `participant_id` MUST NOT 进入下列三类 surface：(a) 任何 plaintext audit log / 服务方 access log（包括 backend SFU 自身的日志）；(b) 任何 unencrypted ephemeral / push / telemetry 通道；(c) backend 一侧对外的 metrics、tracing 标签或 cross-tenant 数据导出。Backend 内部允许保留它作为 SFU-local routing handle，但不应跨 call leg / 跨 tenant 复用。
- **唯一载体与重建**：`participant_binding` 恰为 `{expires_at,issuer_kid,signature}`。outcome 的 actor_id/endpoint MUST 与认证请求的完整 ActorId／完整 EndpointId 逐字一致，required `media` 为实际签发的完整 `{audio_enabled,video_enabled,screen_share_enabled}` bool 对象。客户端将这些字段原样写入 roster；scope_ref/call_id 从 enclosing Call 取得，focus_handle 使用该 entry 冻结的值。签名覆盖九字段，不允许匿名别名、私有主体回执或其摘要作为另一身份来源。p2p/mesh 不携带这组 SFU binding 字段。
- **`participant_binding` 是 token issuer 对 `(scope_ref, call_id, focus_handle, actor_id, endpoint, participant_id, expires_at, media, issuer_kid)` 的签名承诺**。客户端 MUST 先验证该 binding，再把它写入 / 对照 `call_roster` 已确认活跃集合（见 [`call-state.md` §4](./call-state.md)）。backend 只看到 `participant_id` 与 `backend_token`，不应获得长期 actor 身份。
- **落账时序**：客户端在获得 token exchange response 后，MUST 先提交包含本端 `participant_id` 与 `participant_binding` 的单项 `ak.call.state.roster_delta` join，并等待该 event 被服务端接受，之后才可把该 identity 视为 durable roster 成员并向用户暴露/订阅对应 SFU media stream。`ak.call.signal` 中的 `invite` / `answer` 只表示实时协商意图，MUST NOT 作为 participant authorization 或 cross-check 真源。
  - **签名输入（normative，跨实现互通契约）**：`participant_binding.signature` MUST 是 issuer 私钥（对应 `issuer_kid`）对下列字节串的 Ed25519 签名：

    ```text
    signing_input =
      "ak.media.participant_binding.v1" || 0x0A ||
      canonical_json({ actor_id, call_id, endpoint, expires_at,
                       focus_handle, participant_id, scope_ref, media, issuer_kid })
    ```

    固定 ASCII 域分隔 label 后接单字节 `0x0A`，再接上述九字段的 RFC8785 JCS。`issuer_kid` 与完整 ActorId 均为签名承诺字段。media 为已签发的完整 `{audio_enabled,video_enabled,screen_share_enabled}` bool 对象；SFU／MCU roster entry MUST 显式携带相同三字段，不得省略、为 null 或扩大范围。接收方从完整身份 roster entry、compact binding 与 enclosing Call 重建全部九字段，任何字段替换均拒绝。

- 按已登记会话分支核验发送方证明及当前资格，高安全部署使用 Arkret-Session 与 client_session_pop。
- Actor 在 `scope_ref` 拥有 `ak.call.join` capability；`desired_media` 不超过授权（`ak.call.screen_share` 等子 capability 检查）。
- Realm policy 允许该 `focus_handle`（即 focus 出现在当前 `realm_settings.media_service.foci[]` 中）。
- 如果 `call_focus` 已存在 `session_focus`，请求的 `focus_handle` 必须与其完全一致；不一致 MUST 返回 `focus_mismatch`。
- call state 允许新 participant；且按分层 predicate 校验该 `(actor_id, endpoint)`：actor 在 `scope_ref` 的 Realm membership 为 `join`、account status 不为 `suspended` / `deactivated` / `erasure_pending`、`endpoint` 的 device grant 未 revoked。
- `ak.realm.settings.update` 与 token request 使用同一 current accepted policy projection；stale endpoint 返回 `media_service_binding_uncovered`。
- 如果 backend 将解密媒体（`media_service_decryption_allowed=true`），在最终释放令牌的同一稳定权威切面 MUST 完整执行 §8.2 的授权、警示、父域撤权屏障与通话专属 MLS 组检查（两者分轴独立，任何一方已覆盖都不能证明另一方已覆盖）：
  - **父域检查（`scope_ref`）**：已启用聊天 MLS 的父域 MUST 已覆盖当前 `key_access_revision`（不处于换钥屏障），落后返回 `mls_governance_binding_stale`；仅当权威确认父域从未启用聊天 MLS 且允许明文时方可跳过父域 MLS 检查；缺行、未同步或前态未决按适用的不可用合同拒绝，不得视作明文或首次。
  - **通话组检查（`{kind:"call", parent_scope, call_id}`）与首腿引导**：主动意图的独立证明要求遵循 [WebRTC 信令](./webrtc-signaling.md) 的 `voluntary` 规则，在 M 核准时按最新名册复核，豁免不改变 nonce、端点认证或建组限制。仅当目标为已接纳的 `ringing` 通话、名册从未入册、通话专属 MLS 组从未创世、完整认证 `ActorId` 等于通话创建者且认证端点与创建发起端一致、且 `join_context.kind="voluntary"` 的主动意图经核验有效（按前述规则应携带独立 `proof` 时必须验签，应省略时必须依可信认证与主动意图上下文核验）时，构成**首腿引导**，此时且仅在此时豁免签发绑定的通话组存在性（邀请、刷新、同账号另一端或名册清空重入均不适用；引导响应本身不授予发布、订阅、取帧密钥、解密或采集权限）。其余一切非引导请求均要求该 Call 的通话专属 MLS 组已存在且已覆盖当前 `call_key_access_revision`，组未创世或覆盖落后统一返回 `mls_governance_binding_stale`；新腿入册后经 Add、Welcome 与当前周期完成入组，通话组已创世且已覆盖当前修订时不得把新腿自身入组完成作为首次领取入册绑定的前提。

### 3.1 签名 domain label 分离（normative）

媒体路径上的每一类 **Ed25519 签名** MUST 以一个**独立的 ASCII domain 分隔 label** 前缀其 `signing_input`，再接单字节 `0x0A` 分隔与该签名覆盖的 canonical bytes。该 label 是签名的安全域分离参数：它把"同一 issuer key 在不同用途上产生的签名"彼此隔离，使任一签名 MUST NOT 被验证方在另一用途下重新解释（cross-protocol / cross-purpose signature confusion）。任何 media service（arkret_native / LiveKit / 第三方）MUST 按本表构造签名，任何客户端 / reducer MUST 按对应 label 重建 `signing_input` 再验签；验证方 MUST 在重建时使用其**期望用途**对应的 label，签名方使用了不匹配 label 即视为验签失败。

v1 Ed25519 媒体签名点与其 label 常量（逐字节 ASCII）：

| 签名点 | domain label 常量 | signing_input 覆盖 | 定义处 |
| --- | --- | --- | --- |
| `participant_binding.signature` | `ak.media.participant_binding.v1` | `label \|\| 0x0A \|\| canonical_json({actor_id, call_id, endpoint, expires_at, focus_handle, participant_id, scope_ref, media, issuer_kid})`（九字段，见 §3） | §3（已字节锁，本节仅引用，不改） |
| `backend_token.signature`（`backend_kind="arkret_native"`） | `ak.media.backend_token.v1` | `label \|\| 0x0A \|\| canonical_json(backend_token.payload)` | [`bindings/arkret-native.md` §2](./bindings/arkret-native.md) |
| `sfu_signature.signature`（签名输入投影 `ak.schema.media_sfu_answer_binding.v1`，`backend_kind="arkret_native"`） | `ak.media.sfu_answer.v1` | `label \|\| 0x0A \|\| canonical_json({call_id, focus_handle, participant_id, scope_ref, sdp})` | [`bindings/arkret-native.md` §3](./bindings/arkret-native.md) |

约束细则：

- **归属站即时 ICE 配置不设响应签名（normative）**：`POST /_arkret/self/calls/ice-configurations/resolve` 是归属站即时网络接入配置，不携带 detached `signature`、不登记 `ak.media.ice_config.v1` 域标签，亦不提供同包裸公钥（见 [`webrtc-signaling.md` §4.1](./webrtc-signaling.md)）。
- **不在本 label 体系内的媒体凭证**（据实说明各自的域，MUST NOT 强加 Ed25519 label）：
  - `backend_token`（LiveKit 部署）是 **LiveKit JWT**，自带 `alg` / `iss` 等 JOSE header 与 issuer 标识，其签名域由 JWT 标准与 LiveKit API Key/Secret 决定（见 [`bindings/livekit.md` §2](./bindings/livekit.md)），不进入本节 Ed25519 label 体系。
  - TURN REST 凭证不是 Ed25519 签名而是 **HMAC**：`credential = HMAC-SHA256(turn_shared_secret, username)`，其中 `username = "<expiry-unix>:<per-call-pairwise-pseudonym>"`（见 [`webrtc-signaling.md` §4.1](./webrtc-signaling.md)）；pseudonym 本身亦由 HMAC 派生。HMAC 的域由其 `turn_shared_secret` 与 username 输入构造决定，不属于 Ed25519 签名 domain label 范畴。
- 本节**只规定 Ed25519 签名类**（`participant_binding` / arkret_native backend token 与 SFU answer）的 domain label 分离；MUST NOT 借此更改任何媒体密钥本身、MUST NOT 更改客户端对 issuer / service DID 公钥的锚定路径（§2.1 / §3 / §6 的公钥锚定保持不变）。新增 label 仅约束签名输入前缀，不引入新密钥派生。

### 3.2 完整 ActorId 与已建立 leg 的续期（normative）

Call roster 使用完整 ActorId 和完整 EndpointId。`account` 身份的 principal_id 与 station_id 都是身份组成部分，同 principal 在不同 Station 的账号 MUST NOT 合并。token request、outcome、accepted roster join/leave 和 refresh MUST 逐字使用同一身份。v1 不生成 call-scoped DID、device alias、roster_identity、subject_binding 或 subject_binding_digest，也不维护真实身份与 roster 化名之间的私有映射。

issuer 签署 participant_binding 的九字段，将完整主体、端点、父域、Call、focus、participant_id、media、expires_at 与 issuer_kid 直接绑定。客户端 MUST 验 issuer 锚定、签名、请求坐标与实际 media，随后提交对应 roster join；只有 accepted join 可建立该 durable leg。SFU/backend 继续只使用随机 participant_id 与 backend token，不把完整 ActorId／真实设备复制到 backend token、TURN username、push 或 telemetry。

`join_context.kind=refresh` 恰含 kind 与 participant_id。issuer MUST 在稳定 accepted cut 下读取当前活跃 roster，逐字匹配认证完整 ActorId、完整 EndpointId、scope_ref、call_id、focus_handle 与 participant_id，并核对 public participant_binding 和原 join source。请求媒体 MUST 为当前 accepted entry 的已签发 media 子集；未知 participant、其它 Station／设备／Call／focus、已 leave／适用 kick／ban、终态 Call 或当前 membership／device／capability 不满足均拒绝。participant_id 不是 bearer 授权，不能单独证明 established。Consent 撤销不自动终止既有 leg，也不能借 refresh 绕过首次邀请或扩大媒体权限。

public binding 的 expires_at 限制首次落账，不能将未 accepted 的过期 binding 当成已有成员。已在有效期内 accepted 的原 binding 可作为历史来源继续验证；历史 key MUST 锚定该 join Commit 的 committed_at，不得用当前其它 key 重解释原签名。续期由当前获准 issuer 对同一活跃 participant_id、完整主体与请求允许的媒体范围签发新 binding；issuer 每次 refresh 必须重验当前成员、设备、活跃通话、既有腿与 call_key_access_revision。等范围或短期 token 仅取持久上限子集时直接使用新 token，客户端 MUST NOT 写入 roster 或等待提交回流。扩张、永久缩权、换端或重入必须提交 roster 更新，接纳后新范围方可持久生效。cold recovery 从完整获准 roster 恢复本设备 participant_id，仍须通过本次认证和全部当前门禁，不读取私有身份回执，不自动退化成 voluntary／invitation。

roster 的完整有效 current 形状及冷恢复供材见 [call-state §4.3](./call-state.md#43-完整有效-current-与接受来源normative)。
有效 SFU／MCU entry 内的 `participant_signing_key` 恰携原 issuer Ed25519 公钥，由原治理 Snapshot
绑定到该原 join、verification_method 与接受时点；消费 Account Station 仍独立验证原方法权威。普通客户端用此 key
重建并独立验原九字段签名，不从 retained verification_method 发起首次 DID discovery，不以当前 route 的轮换 key
替代历史 key。该窄来源不授当前 issuer 资格；新 token／续期仍核当前 assignment、route 与权限。

## 4. SFU Service

SFU 在 v1 通过 [§2](#2-realtime-media-services) 的 `foci[]` 声明，每个 focus 通过 `focus_kind` 选择具体 backend binding：

- `focus_kind="livekit"`：见 [`bindings/livekit.md`](./bindings/livekit.md)。
- `focus_kind="arkret_native"`：见 [`bindings/arkret-native.md`](./bindings/arkret-native.md)（reference / conformance binding，不作为生产媒体后端）。
- `focus_kind="mediasoup"` / `focus_kind="janus"` / `focus_kind="moq_relay"`：保留位，v1 周期内不提供 normative binding；客户端遇到 unsupported `focus_kind` MUST fail closed，错误码 `unknown_focus_type`。

不论 backend 类型，client→backend 媒体协商前 MUST 先完成 [§3 Token Exchange](#3-token-exchange-normative)；具体 `backend_token` 形态、connect handshake、SDP 协商由 backend binding 附录定义。下面的 §5 / §6 / §7 是跨 backend 通用约束。

## 5. Focus Selection 与 Session 持久化（normative）

会议第一次 join 时由客户端排序 `foci_preferred[]` 写入 `ak.call.state.roster_delta.participant.foci_preferred`；之后用 **deterministic, no-vote** 规则收敛为单一 `session_focus`：

1. 若 `call_focus` 已存在 `session_focus`，它就是唯一 authoritative focus；客户端和 token issuer MUST 使用它。
2. 首次选举只取活跃名册，按 `(joined_at,JCS(actor_id),JCS(endpoint))` 升序，后两项按无符号 UTF-8 字节比较。最早成员的 `foci_preferred[0]` 写入 `session_focus`，不投票。
3. 后加入者 MUST 使用同一 `session_focus`，无论自己的偏好；如果该 focus 在自己的 preferred 列表中不存在，客户端 MAY 拒绝加入（fail closed），错误码 `focus_unavailable_for_client`。
4. Token issuer MUST 拒绝任何 `focus_handle != session_focus` 的 token exchange，错误码 `focus_mismatch`；该规则优先于 health check、region preference 和 load balancing。
5. 当 oldest member 离开，focus **不自动迁移**（避免媒体路径中断）；session 持续到所有人离开后才重置。v1 不提供 in-session focus migration。

### 5.1 P2P→SFU 升级复用本节选举（normative）

P2P 起步的通话在并发参与者 > 2 时 MUST 收敛到 SFU（normative 触发、信令与 `call_topology_kind` 写入规则见 [`call-state.md` §6](./call-state.md)）。升级 MUST 直接复用本节的 deterministic, no-vote `session_focus` 选举：由 oldest_membership 的 `foci_preferred[0]` 选出 `session_focus`，各设备经 `ak.call.signal{signal_kind=focus_join}`（见 [`webrtc-signaling.md` §5](./webrtc-signaling.md)）迁移媒体，原 P2P leg 在迁移完成后优雅拆除。升级不引入任何新的投票 / leader 选举路径，也不为升级新增 focus migration 例外——一旦 `session_focus` committed 即遵守第 1–5 条的 write-once 与 no-split-brain 规则。

## 6. SFU 权限

SFU MUST verify:

- Realm media service policy allows this `(focus_handle, service_id)` 组合（即 focus 出现在当前 `realm_settings.media_service.foci[]`）。
- actor has `ak.call.join`（capability registry canonical 命名，参见 [`../authz/capabilities.md`](../authz/capabilities.md) §5）。
- actor/device is not revoked。
- call state accepts new participants。
- media request does not exceed grants, e.g. screen share requires `ak.call.screen_share`。

客户端 MUST 校验：

- token issuer service DID 出现在当前 `realm_settings.media_service.service_id` / `foci[].token_endpoint` 锚定的 service DID 列表；
- token exchange 响应的 `participant_binding.signature` 通过；
- backend 通知 "X 加入会议" 时携带的 `participant_id` 与 call roster 已确认活跃集合 中的 participant value 一致（见 §7 cross-check）。

### 6.1 执行依据（normative）

所有 SFU／MCU 后端绑定 MUST 以适用的已接纳 Realm 配置、通话、`session_focus`、参与者绑定与当前授权为执行依据。控制端 MUST 使用可信后端来源核对当前入会与实际连接，精确停轨还须核对该连接上正在发布的指定轨及其媒体种类。参与者或客户端提供的轨句柄、显示资料、连接令牌和后端通知单独不足以证明上述关系。后端绑定 MUST 定义怎样取得可信的房间、连接及发布关系，怎样识别同一入会或发布的恢复，以及怎样确认该关系属于当前 focus。入会和发布的本地标识可由绑定实现，现有 Arkret 标识、签名域及响应形态保持原合同。

能够执行精确停轨是可选能力。focus 自报的 `capabilities[]` 或 `focus_kind` 只提供协商信息。接受 `stop_track` 前，当前通话权威 MUST 确认实际选中的 focus 能执行 §6.2。focus 缺少可验证的能力时按 `unsupported_feature` 拒绝，且不得写入接纳效果。入会与撤权的执行要求适用于所有提供相应媒体交付的后端。

### 6.2 后端控制执行（normative）

- **精确停轨**。按 [CallState §4.1](./call-state.md#41-字段语义normative) 接纳后，执行方 MUST 使用已接纳意图，复核当前执行权、选定 focus 和精确目标。`track_id` 在绑定规定的通话、focus、当前入会及发布范围内解析，MUST NOT 指向同一设备后来创建的轨。执行 MUST 幂等地阻止该旧发布后续转发，并阻止它经解除静音、重订阅、重新协商或恢复连接再次转发。其他轨的发布和订阅权限保持各自的授权。只有真实转发路径已停止该轨且旧发布不能恢复时才可确认已执行。已接纳意图、发送成功、客户端提示或可逆静音均不足以确认。重试、重启或合法治理交接 MUST 保留原目标和未完成效果，已接纳的有效控制不因原操作者后续失权而自动撤回。
- **撤权断流与重连**。获得适用的已生效权威撤权事实后，执行方 MUST 封住受影响入会的后续收发，结束相应已建连接，并拒绝该旧入会的续期、重连和连接恢复，即使旧凭据尚未过期。后端放行与权威变更 MUST 有可确定的先后顺序。无法确认当前资格时，MUST 暂停受影响的媒体放行。仅拒发新 token、缩短有效期、断开当前连接或等待客户端退订均不足以完成撤权。迟到的撤权任务 MUST 只作用于原撤权范围，不能影响后来获准的入会。权威事实的取得仍沿用[既有联邦撤权传播边界](../sync/federation.md)和相应授权来源。
- **加密恢复**。适用 §8.1 的 MLS 排除时，仍获准的端 MUST 在验证排除目标的获胜新 MLS 周期后，从该周期派生并安装 sender-bound frame key，再恢复受影响的新增加密媒体。缺少有权换钥端或新周期证据时，受影响的新增媒体 MUST 保持暂停。更换 frame key 槽号不能替代 MLS 排除。后端断流和客户端换钥各自验证，任一效果不证明另一效果已经完成。

通用执行验收见 `ak.vector.media_binding.exact_track_stop.v1`、`ak.vector.media_binding.revocation_disconnect_rejoin.v1` 与 `ak.vector.media_binding.revocation_epoch_rotation.v1`。

## 7. Participant Identity 交叉校验（normative）

backend "X 加入会议" 通知到达客户端时，客户端 MUST：

1. 从 backend 通知中提取 `participant_id`。
2. 在当前 `call_roster` 已确认活跃集合 中查找同一 `participant_id`。
3. 验证该 participant entry 内的 `participant_binding` 签名（[§3](#3-token-exchange-normative)），确认它覆盖与 §3 签发侧完全相同的权威元组 `(scope_ref, call_id, focus_handle, actor_id, endpoint, participant_id, expires_at, media, issuer_kid)`（此处使用该 roster entry 冻结的 `focus_handle`，不得以后来变更的 session_focus 替代；签名输入字段集合与名称以 §3 为准，不得省略 `expires_at`）。
4. 不匹配或签名无效 → 拒绝为该 participant 建立媒体流（不收音、不订阅 video），错误码 `participant_id_unrecognised`。

这道闸门防止 backend 单方面 "塞入" 未经 Realm 授权的参与者——backend 运营方误配置、被入侵或恶意 inject 都无法绕过 Arkret-side `call_roster` 真源。

## 8. E2EE with SFU

SFU 模式 SHOULD 使用 WebRTC Insertable Streams / SFrame 或等价机制实现端到端媒体加密。SFU 可转发 RTP 包和处理转发层 metadata，但不应获得明文媒体。

若 SFU 或 MCU 会解密媒体，客户端 MUST 显示明确安全边界，并且 Realm policy MUST 允许 `media_service_decryption_allowed=true`。

### 8.1 E2EE Key Injection 通用契约（normative）

无论 backend 自身是否支持 E2EE，所有 binding 附录的 E2EE 章节 MUST 规定一个最小契约，使得 **客户端侧 binding adapter / media SDK** 能从 Arkret 协议层接收 frame key，而不从 backend 自带密钥分发机制取。最小契约：

```text
inject_frame_key(key_bytes: 32-byte secret,
                 epoch_id: u64,
                 sender_binding: canonical_json(selected_context),
                 rotation_trigger: enum{member_join, member_leave, manual, scheduled})
```

约束：

- `key_bytes` 仅从本 Call 专属 MLS 获胜周期以 [已登记](../../artifacts/registry/exporter-label-registry.json) 的 `ak.rtc.frame_key.v1` 导出 32 字节。完整上下文以 RFC 8785 JCS 编码并由封闭 `oneOf` Schema [`media-service-binding-operations.schema.json#/$defs/rtc_frame_key_context`](../../artifacts/schemas/media-service-binding-operations.schema.json) 唯一钉定；接口签名中的 `epoch_id` 保持逻辑类型 `u64`，但在 JSON/JCS 导出上下文中 MUST 编码为 `uint64_decimal` 规范十进制字符串（禁止 JSON number、前导零、越界值或任何类型化前缀）。p2p 或 mesh 且无 `session_focus` 时，直连默认使用经通话信令认证 DTLS 指纹的 DTLS-SRTP，启用 SFrame 时取封闭六项分支 `{frame_key_kind:"direct",scope_ref,call_id,epoch_id,actor_id,endpoint}`（完整 `ActorId` 与 `EndpointId`）。sfu、mcu 或已提交 `session_focus` 时取封闭七项分支 `{frame_key_kind:"focus",scope_ref,call_id,focus_handle,epoch_id,participant_id,endpoint}`，并从冻结名册及 `participant_binding` 核对发送者。注册表所列五项公共字段不构成可导出的完整对象；缺失任何分支必填字段、附加额外字段或跨分支混填均 MUST 拒绝派生（`e2ee_key_source_unauthorised`）。焦点强制 SFrame，仅普通协作群按 §8.2 三层策略允许解密。Sidecar 的 `media_service_decryption_allowed` 固定 `false`。
- `epoch_id` 只取当前 Call 专属 MLS 组的获胜周期，不得借用父域聊天周期或其它通话周期。同一周期禁止更换 `direct`／`focus` 上下文分支；直连升级到焦点必须先确认焦点、完成令牌兑换与名册更新，再推进通话组周期并从推进后的新周期导出。
- `rotation_trigger` 不得被 adapter 当作不透明枚举透传:`rotation_trigger=member_leave`（成员离开 / 被踢 / 被 ban）**MUST** 对应一次 MLS commit（Remove）并推进 `epoch_id`，使新 `key_bytes` 从离开成员不掌握的新 group secret 派生；adapter **MUST NOT** 在 `member_leave` 时仅更换 SFrame KID / keyIndex 而复用旧 epoch 的 group secret，否则离开成员仍能解密后续帧（E2EE 媒体前向保密失效）。`member_join` 同样 MUST 绑定推进后的 `epoch_id`。`manual` / `scheduled` 触发亦 MUST 携带推进后的 `epoch_id`；任何 `rotation_trigger` 下若 `epoch_id` 未相对前一帧密钥推进，客户端 MUST fail closed（`e2ee_key_source_unauthorised`）。
- backend SDK / adapter 内部如何把该 sender-bound key 映射到 SFrame / 私有帧加密格式由附录指定，但 **MUST NOT** 接受任何非该接口的 key 源（如 backend 自带 KMS、自生成 random key）。SFrame KID / key slot MUST 区分同一 epoch 内的不同 sender；若 adapter 无法为 active sender 集合提供无冲突映射，客户端 MUST 拒绝启用该 binding。除非 Realm policy 明确允许 `media_service_decryption_allowed=true` 且完成 §8.2 三层校验，`key_bytes` MUST NOT 被发送给远端 SFU / MCU。
- Conformance negative vector `ak.vector.media_binding.e2ee_key_source.v1`：backend 用自家密钥 → 客户端 MUST 拒绝并报 `e2ee_key_source_unauthorised`。

录制 artifact 的文件编码与 frame-key injection 分离：录制只使用 [call-state.md §5.3](./call-state.md#53-录制-blob-的单一-stream-编码normative) 的原 Start key_ref／RTC key 与独立 STREAM AAD。backend 不得把 frame key、KMS 自生 key 或附件 key schedule 当录制 key；指派媒体服务仅按 [call-state.md §5.3.1.1](./call-state.md#5311-指派媒体服务的单段密钥交付normative) 接收原段 DEK；本节不新增 key 注入 HTTP 接口。

Conformance vectors for the full media binding framework：

- `ak.vector.media_binding.focus_selection_oldest_membership.v1` — §5 oldest_membership 选举正确性。
- `ak.vector.media_binding.session_focus_no_split_brain.v1` — `session_focus` 写入后 connect 失败 MUST 暴露为不可用，不静默切 focus。
- `ak.vector.media_binding.token_exchange_minimal.v1` — §3 token exchange 最小字段集与 `ak.time_tolerance.media_token.v1` 签发、接收边界。
- `ak.vector.media_binding.token_issuer_unauthorised.v1` — issuer DID 不在 service_id 锚定列表时拒绝。
- `ak.vector.media_binding.participant_binding_required.v1` — 缺失或签名无效的 `participant_binding` 必须拒绝。
- `ak.vector.media_binding.unknown_type_fail_closed.v1` — §2 未知 `foci[].focus_kind` MUST fail closed。
- `ak.vector.media_binding.participant_id_unrecognised.v1` — §7 backend 通知的 participant 不在 `call_roster` 已确认活跃集合 时拒绝该流。
- `ak.vector.media_binding.recording_artifact_via_arkret_blob.v1` — [`call-state.md` §5](./call-state.md) backend-generated recording 必须经 Arkret blob pipeline。
- `ak.vector.media_binding.recording_exporter_label.v1` — backend-generated recording 必须使用 `"ak.rtc.recording_key.v1"` 与绑定 recording transcript 的 Context，不得复用 SFrame key label。

### 8.2 治理绑定（normative）

**独立分轴与三时点模型**：`ak.realm.settings.update` 的 `settings.media_service` 声明 SFU，`settings.plaintext_visible_services` 声明明文可见服务，`settings.policy_components.media_service_decryption_allowed=true` 显式开启媒体解密 — 三者与适用的父域／通话组 MLS 屏障 MUST 同时成立才能让 media service 解密。**父域（`scope_ref`）负责成员与撤权屏障，通话专属 MLS 组（`{kind:"call", parent_scope, call_id}`）负责通话密钥；任何一方的覆盖版本都不能证明另一方已覆盖。签发参与者绑定、名册接纳和实际放行媒体／采集启动是三个不同的时点**，成员移除、换钥或授权变化与本次操作串行，不得沿用早先预检结果。纯转发（不引入服务解密权限）不执行服务解密专属门禁，通话自身的 SFrame、成员资格、终态与密钥隔离规则仍执行。

`media_service_decryption_allowed=true` **不**是一个可单独由 SFU 服务自报或客户端配置的开关。对需要服务解密的请求，在最终释放令牌、实际允许媒体和接纳采集启动各自的稳定权威切面，MUST 同时复核当前授权、服务身份、有效期、策略、`media_plaintext` 与下列 MLS 状态，否则客户端 MUST 拒绝加入会议、SFU MUST 拒绝放行媒体：

1. **进入 `ak.realm.settings.update`**：`media_service_decryption_allowed=true` MUST 由一条 `ak.realm.settings.update` 显式写入，受 capability `ak.policy.manage` 控制；当前 accepted bundle 未包含该开关时 MUST 视为未开启。
2. **进入 `plaintext_visible_services`**：解密媒体的 SFU / MCU service DID MUST 在 Realm policy 的 `plaintext_visible_services[]`（或等价 media plaintext service policy）中显式列出，且该条目的机器可判定 `data_classes[]` MUST 包含 `media_plaintext`。自由文本 `purposes` 只作解释，MUST NOT 单独授权明文。仅出现在 `media_services[]`、仅在 `purposes` 中声称媒体处理用途，或未获 `media_plaintext` data class 的服务 MUST 被视为禁止解密媒体的 SFU；其试图协商解密角色时 MUST 返回 `media_plaintext_service_not_authorised`。
3. **父域与通话专属 MLS 组独立覆盖**：前两条规则的策略授权只取自当前 accepted policy projection，不进入 `key_access_revision`。在各自权威切面 MUST 分别核验：
   - **父域撤权屏障**：已启用聊天 MLS 的父域 MUST 已覆盖其当前 `key_access_revision`；只有权威确认父域从未启用聊天 MLS 且允许明文时才可跳过父域 MLS 检查；缺行、未同步或无法确认前态按适用的不可用合同拒绝，不得视作明文或首次；父域覆盖落后返回 `mls_governance_binding_stale`。
   - **通话专属组覆盖、首腿引导与实际媒体放行**：在令牌签发切面，仅 §3 定义的创建者原发起端 `ringing` 首次主动建会（首腿引导）可豁免通话组尚未创世；任何非引导令牌请求（含第二腿、邀请、刷新、同主体另一端点、名册清空重入）均要求本 Call 的 `{kind:"call", parent_scope, call_id}` 组已创世且覆盖当前 `call_key_access_revision`，组未创世或覆盖落后返回 `mls_governance_binding_stale`（刷新另须命中活跃的精确绑定且不得扩权）。**首腿引导响应本身不授予发布、订阅、取帧密钥、解密或采集权限**：媒体后端在实际放行媒体或取帧密钥前 MUST 验证对应活跃腿、有效租约以及已创世且已覆盖当前修订的本通话 MLS 组，通话组未完成创世或处于换钥屏障时 MUST 零媒体放行；frame key 只从本通话当前获准周期导出。服务录制或转写 Start 无引导例外（见 [`call-state.md` §5](./call-state.md#5-录制与转写)）：权威确认通话组不存在时以 `failed_precondition` 零写入拒绝，任一适用 MLS 轴落后以 `mls_governance_binding_stale` 零写入拒绝，不得借用父群或同父域另一通电话的周期。
4. **Downgrade 攻击拒绝**：从 `media_service_decryption_allowed=false` 切换到 `true`（或反向）MUST 走 `ak.realm.settings.update` 正常路径并伴随客户端 UI 显著二次确认；UI 未展示警示或用户未完成二次确认时 MUST 在发放 join token / media key 前拒绝（`media_plaintext_warning_required`）。不允许 SFU 直接以 OOB 控制信号宣告自己已"获得解密权"。该切换不推进 `key_access_revision`：SFU 不是 MLS leaf，只取得按 §8.1 绑定 call／focus／participant 的 frame key；切换 accepted 前客户端沿用旧 policy 视图并禁止按 OOB 字段提前授权。
**Conformance negative vector** `ak.vector.webrtc.media_plaintext_downgrade.v1` 必须覆盖：(a) 当前 accepted policy 未授权 `media_service_decryption_allowed` ⇒ 拒绝加入；(b) SFU 未列入 `plaintext_visible_services` 而协商解密 ⇒ 拒绝媒体；(c) UI 未显示警示 ⇒ 拒绝加入；(d) 父域聊天 MLS 与通话专属 MLS 独立覆盖、首腿引导资格（错端／邀请／刷新／空名册重入／第二腿抢跑均拒绝）、引导后建组前零媒体交付，以及服务采集缺组 `failed_precondition` 与跨轴落后 `mls_governance_binding_stale` 零写入拒绝。

实际效果：SFU / MCU 不能在 MLS transcript 之外单独变更为可解密媒体的一方。任何看起来“切换成功”但未被当前 accepted policy 授权的状态都是 attack，必须 fail closed。

本节首次接触准入向量为 `ak.vector.consent.call_invitation_admission.v1`，执行义务见 webrtc-signaling §3b。

### ICE 配置响应与请求绑定

安装任何 ICE 服务器或 TURN 凭证前，调用方 MUST 逐项核对响应中的 `actor_id`、`endpoint`、`scope_ref`、`call_id` 与发起该请求时冻结的四元组。任一缺失或不等均终局丢弃整份响应，不得将凭证降级复用到同一设备或作用域的其他通话。TURN 用户名不得代替通话绑定。
