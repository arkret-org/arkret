---
title: Call State and Recording
status: candidate
normative: true
stability: v1
updated: 2026-11-15
sidebar:
  label: Call State
---

## 0. 规范语言

本文中的规范关键字（**MUST** / **SHOULD** / **MAY** 等）按 [conformance/normative-language.md](../conformance/normative-language.md) 解释；仅大写形式具规范约束力。

## 1. 目标与范围

本文件定义通话 / 会议的 **durable 真源**：`ak.call.create` 创世、通话模型与状态机、`ak.call.state` payload 字段语义与 reducer 校验规则、participant 绑定的落地校验，以及录制 / 转写的生命周期。实时媒体本身不进入 Realm Event history；高频信令走 ephemeral 通道，但它们只能引用已 accepted 的 Call。

边界：

- ephemeral 信令（offer/answer/candidate、ICE/TURN、一对一通话、推送、`ak.call.*` 权限模型）见 [`webrtc-signaling.md`](./webrtc-signaling.md)。
- 媒体服务发现、token / participant binding 兑换、focus 选举、媒体 E2EE 帧密钥注入见 [`media-service-binding.md`](./media-service-binding.md)。

## 2. 通话模型

| 模式 | 适用 | 说明 |
| --- | --- | --- |
| `p2p` | 1 对 1 或极小规模 | 双方直接 WebRTC 连接，必要时经 TURN server。 |
| `mesh` | 3-4 人小会 | 每个客户端与其他客户端建连接，复杂度高，不建议默认。 |
| `sfu` | 多方会议默认 | Selective Forwarding Unit 转发 RTP，不解密 E2EE 内容。 |
| `mcu` | PSTN / 录制 / 低端设备 | Multipoint Control Unit 混流，通常会接触明文或解密后媒体，MUST 强提示和审计。 |

默认多人会议 SHOULD 使用 SFU。

## 3. 通话生命周期

`state`（通话生命周期，完整枚举、合法转换与终态见 §4.2）：

- `ringing`
- `connecting`
- `active`
- `ended`
- `missed`
- `failed`
- `cancelled`

> 录制**不是**通话生命周期的一部分，走独立 `recording_transition` delta，与 `state_transition` 正交，见 §4.2 / §5。

## 4. 会议状态事件

**合法作用域（normative）**。`CallScopeRef` 为 `{kind:"realm",realm_id}` ，限普通协作群、Direct 或已激活 MLS 的 Sidecar Realm。治理站在接纳时由原流核实父域，排除 PCR、创世占位及控制流。`ak.call.create`、`ak.call.state`、`ak.call.recording.start` 的 `scope_ref` 必须与权威流一致。后继事件、捕获、邀请与凭证以已接受的创世为准。私有流未激活返回 `mls_activation_required`，主人单叶创世后仍须至少一个目标完成当前世代名单确认、Add、Welcome 与 consume。目标未进入 effective 时邀请以 `failed_precondition` 拒绝，不产生副作用。

在合并视图中，呼叫私人 Agent 只用该 Sidecar，项目群呼叫只用所选项目。两者禁止隐式回退、桥接或泄露私人活动。Sidecar 由 H 在治理世代 0 独占处理，按入账时间负责 60 秒响铃、120 秒连接及 120 秒空会超时，以本站原生服务签名推进。来源项目 G 不参与该通话。Calendar 软引用不变。

**Sidecar 参会授权（normative）**。H 在同一权威切面校验当前 `admission_generation`、`effective` 状态、[项目资格的实际剩余有效期](../sync/federation.md)及运行密钥与会话动作。主人任一有效设备均可管理权限、强制停录。实际生产录音或转写仍须由获准入册的精确端点签署。

- 接听新通话或中途加入他人创建的会议均须主人针对本次 Call 和目标世代签署的定向邀请。接听无需预先授予主动呼叫权。直连加入须携 `answer_invitation`，经焦点加入须核对原定向邀请与受权绑定。禁止以 `voluntary`、旧邀请或其他设备的名册记录入场。
- 主动呼叫限当前世代 `call_initiate_allowed=true` 的 Agent，默认关闭。请求媒体须为 `allowed_call_media` 的子集。只可为自己创建的新通话提交发起腿，向主人发送邀请。该授权不允许加入其他会议。
- 发布视频或屏幕共享必须在本次邀请或主动呼叫的允许媒体内，另核发布动作。仅撤销某项发布或捕获权限时停止相应轨道或分段，并保留仍获准的媒体。参会、信令发送或持钥资格失效时立即收回租约并进入换钥屏障。

**通话组生命周期（normative）**。以 `{kind:"call",parent_scope,call_id}` 独立定位临时 MLS 组。通话握手复用 parent_scope 的权威流与订阅，在同一事务中复核名册、通话状态、`call_key_access_revision` 和获胜组状态。按完整加密作用域隔离聊天和每通电话，分别维护组状态。订阅父流不授予参会、信令、租约或产物权限。

1. 发起端提交 ringing 创世和本腿 join，接受后建立只含本腿的 epoch 0。对 SFU／MCU 通话，仅创建者的精确创建发起端在 `ringing`、名册从未入册且通话组从未创世时可凭有效 `join_context.kind="voluntary"` 取得首腿引导 `participant_binding`（[`media-service-binding.md` §3／§8.2](./media-service-binding.md)）；治理站按 Call 串行重验绑定、端点与首腿资格，只有唯一获胜的首条已接纳 join 可建立仅含本腿的通话组 epoch 0，未获胜、失效或终态的绑定不得继续生效，精确重放按原幂等合同返回，已有过名册写入的通话（含名册清空后）不得再解释为从未入册，且在通话组创世完成前零媒体放行。定向邀请只用父域 MLS 保护，响铃不分发媒体秘密。受邀端可在入组前用父域拒接。
2. 治理站按 `(call_id, actor_id)` 串行验证邀请摘要、有效窗口和准入世代，只有首个有效端点入册，其余返回 `call_already_answered`。首次接听同一条 join 把 ringing 变为 connecting。已有 connecting 或 active 通话中途加人仅提交 join，不携状态转换。
3. 仅当前活跃的精确名册端点可领取 `call_participation`、进入 Add 和接收 Welcome。获胜端安装后才允许在通话组内传递首次 offer 与后续会中信令。拒接者、其他设备以及未参会聊天成员不得获取媒体秘密。
4. 修订从 0 开始。已持钥者离会、被踢、整钥撤销或替换、失去 join 或 signal.send、停用、项目失权或超出新鲜度窗口时，治理站立即推进修订、撤租并停止受控转发。仅缩减媒体种类或捕获权限不推进持钥修订。获知失权的端点立即停止旧周期的媒体、会中信令与新捕获，切断旧段。治理站在 Remove 覆盖修订前拒绝普通 Add 和新开段。一对一失去对端直接结束，多人通话须安装获胜 Remove、轮换密钥并获有效租约后才恢复。
5. 所有留存活跃端点均可提交，按 `(joined_at, JCS(actor_id), JCS(endpoint))` 升序优先，同时间以无符号 UTF-8 字节比较。优先端超时由下一端接管。父流串行选出单一获胜提交，落败者安装后重算差集。通话终态禁止加入、开段和续租，移出活跃快照并擦除临时 MLS 私态。仅保留核验捕获所需的历史证明和已受保护的段密钥，通话私态不进入恢复库存。

失权后合法留存参会端按[纯排除目标读取](./encryption-and-audit.md#221-mls-group-admin-推导)获取本通话获胜树上的完整差集。须持有当前活跃叶且仍在有效名册内，不要求先恢复租约。终态停止交付。

每个 Call 首先由一条 accepted `ak.call.create` 创建：

```json fragment
{
  "kind": "ak.call.create",
  "scope_ref": {"kind":"realm","realm_id":"ak:realm:..."},
  "payload": {
    "initial_state": "ringing"
  }
}
```
create payload MUST 省略 `call_id`；`call_id = retype(event_id, "call")`，因而使用与 Event 相同的 33-octet / 44-character content-bound token。只有在这条 Event accepted 后，才能签发媒体 token、发送 offer/answer/candidate/focus_join 信令，或提交 `ak.call.state`。接收方对未解析到 accepted create 的任何引用 MUST fail closed，不得为裸 `call_id` 自动建立占位 Call。

后续状态以 durable event 记录：

```json fragment
{
  "kind": "ak.call.state",
  "scope_ref": {"kind":"realm","realm_id":"ak:realm:..."},
  "payload": {
    "call_id": "ak:call:ARzVic5s2NUShp82C8GPo-shbkm7isUWyvILLThc3aNL",
    "state_transition": {
      "from": "connecting",
      "to": "active"
    },
    "focus": {
      "call_topology_kind": "sfu",
      "session_focus": "fra-1"
    },
    "roster_delta": {
      "operation": "join",
      "participant": {
        "actor_id": {
          "kind": "account",
          "account_id": {
            "principal_id": "ak:did_core:web:participant.example",
            "station_id": "ak:did_core:web:station.example"
          }
        },
        "endpoint": {"kind":"device","device_id":"ak:device:01964137-0000-7000-8000-000000000000"},
        "joined_at": "2026-04-26T00:00:00Z",
        "foci_preferred": [
          "fra-1",
          "us-east-1"
        ],
        "participant_id": "ak:rtc_participant:0198c2f4-0000-7000-8000-000000000000",
        "participant_binding": {
          "expires_at": "2026-04-26T00:05:00Z",
          "issuer_kid": "did:webvh:zCxjAemtszNh7bTFGWFS4m8gv:media.example#key-1",
          "signature": "base64url..."
        },
        "media": {
          "audio_enabled": true,
          "video_enabled": true,
          "screen_share_enabled": false
        },
        "focus_handle": "fra-1"
      }
    }
  }
}
```
### 4.1 字段语义（normative）

**current state 归属（normative）**：每项 write 先按 canonical registry 的 `condition` 求值。只含 ready/failed 产物更新的 Event 为普通数据；只要含安全 write，整个 Event 原子等待唯一安全确认。

| 承载字段 | current state family | domain reducer | 值形状 |
| --- | --- | --- | --- |
| `state_transition` | `call_state` | `commit-ordered projection` | 领域状态 |
| `focus` | `call_focus` | `commit-ordered projection` | register |
| `recording_transition.to=stopped` | `call_recording_state` | `commit-ordered projection` | 捕获许可状态 |
| `recording_transition.capture_metadata` | `call_recording_artifact` | stream-ordered reducer | `{status,details}` |
| `transcript_transition.to=stopped` | `call_transcript_state` | `commit-ordered projection` | 捕获许可状态 |
| `transcript_transition.capture_metadata` | `call_transcript_artifact` | stream-ordered reducer | `{status,details}` |
| `moderation_delta` | `call_moderation` | `commit-ordered projection` | set |
| `roster_delta` | `call_roster` | `commit-ordered projection` | set |

所有状态与结果按所属 stream 的 StreamCommit 顺序确认。会覆盖现有结果的 Event 必须携带该领域 current state 的 `expected_commit_id`；竞争写至多一笔成功。result 不授予采集、密钥或读取权限。

**未变更的轴 MUST NOT 产生 projected write（normative）**：`payload.call_id` 之外的每个准入 delta 字段都是可选的，单条 `ak.call.state` MUST 只携带本次实际变更的轴，并且至少携带一个准入 delta（schema `anyOf`）。上表准入轴的每条 `state_writes[]` 都是**条件性**目标；字段存在则对应 write 必需，字段缺席则对应 write MUST NOT 产生。`recording_transition.capture_metadata` / `transcript_transition.capture_metadata` 各自额外产生 result current state write。完整 op 由 registry `state_projection` 派生，producer 不得自选 `from` / `to` / `tag` / `value`。

**捕获态按段切分**：录制 / 转写 current state 的 subject 是 `(call_id, recording_id)` composite，因此同一通话的多段捕获天然落在不同 current state，互不冲突。段键选用 `payload.recording_id` 而不是 start Event 的 `event_id`：`envelope.event_id` 只在 create-once 对象的 `id:<种类>` 派生形态下可用（[`../conformance/encoding.md` §9.5.1](../conformance/encoding.md)），而录制段不是这样的对象——一次通话里有多段捕获，start Event 不是任何一段的身份来源；而 `recording_id` 已经是 `ak.call.recording.start` 的 required 字段、已按 §5 要求在同一通话内逐段唯一、且已是录制 / 转写 key exporter Context 的 member，因此是两侧都能派生的同一个键。`ak.call.recording.start` 按 `payload.capture_kind` 写入 `call_recording_state` 或 `call_transcript_state`，subject 为 `[payload.call_id, payload.recording_id]`；后续 `ak.call.state` 用 `recording_transition.recording_id` / `transcript_transition.recording_id` 指向同一段，其值 MUST 与该段 start event 的 `recording_id` 逐字节相同。`capture_kind` 是 required 字段，MUST NOT 由 missing-field default 推断——它决定目标 current state family。

**捕获 transition 与 result 分离（normative）**：开始后安全状态为 capturing；停止命令只把安全状态推进到 stopped。ready/failed 结果必须从 stopped 发布（wire 上 `recording_transition.from` 闭合为 `["recording", "stopped"]`，`transcript_transition.from` 闭合为 `["transcribing", "stopped"]`）。治理 Station MUST 从同段 stopped current 的 revision 定位其唯一原生 StreamCommit 与 `event_id`，独立验证原 stop Event 的 scope、call、段、capture kind、精确 from/to 和唯一确认结果；ready 录制不得另传 stop 镜像，录制或转写 failed 携带的 stop metadata MUST 与该原件相同。产物 transition MUST 携带 scalar `expected_commit_id`，精确比较产物轴当前 revision；停止分支 MUST NOT 携带该字段。result 保存 `{status,details}`，status 为 pending/ready/failed，details 保留所属分支 metadata，写入 guard 不存入 value；唯一接受位置是外层 revision。治理 Station 按 stream 顺序执行并拒绝 stale revision，且结果不能重开捕获。start 的 pending result 与许可创建在同一原子提交内生效。`call_capture_pending_details` 的唯一定义是复制已接受 Start 的 `capture_metadata`，再由接收方按 `capture_kind` 附加完整原 EventID 至 `recording_start_event_id` 或 `transcript_start_event_id`；该字段不得签回 Start。停止不改写 pending 结果。`call_recording_artifact` 与 `call_transcript_artifact` 上的 `pending -> ready` 与 `pending -> failed` 均为一次性终态跃迁，`ready` 与 `failed` 均是不可变吸收终态：协议不存在通过 `ak.call.state` 改写已 `ready` 产物（`ready -> ready`）或将已 `ready` 产物覆盖为 `failed`（`ready -> failed`）的路径。首次 `pending -> ready` 发布 MUST 相对已接受 `Start.capture_metadata.retention` 保持保留期单调不减（不得缩短或删除已声明的 `retention_expires_at`，不得清除 `audit_locked: true` 或 `consent_confirmed: true`），若寄宿 Station 上对应底层 Blob 已处于本地 `legal_hold` 则 MUST 置 `artifact.retention.audit_locked=true`，且首次 `ready` 发布 MUST NOT 携带 `status="completed"` 的 `deletion_audit`。同一已接纳签名 `Event`（相同 `EventId` 与原始字节）的精确传输重试幂等返回既有接纳结果且不新增 `StreamCommit`；任何针对已处于 `ready` 或 `failed` 段的新签名 `Event`（不同 `EventId`）均 MUST 零写入拒绝（当 `from` 取非法值时返回 `422 schema_violation`，当 `from="stopped"` 命中已终态产物行时返回 `409 recording_state_transition_invalid`，无相应权限时返回 `403 capability_denied`），且不能复活已结束的段。

- `focus`：是 `call_focus` 的**完整目标值**，`call_topology_kind` required、`session_focus` optional。首个 committed `session_focus` 后，任何后继 `focus` 写入都 MUST 原样携带它；省略或改写均以 `session_focus_already_committed` 拒绝。`call_topology_kind` 只允许按 §6 单向升级。
- 主叫验证创建提交后并行发送父域 Invite 与准备首腿。治理站通过 `call_founder_join_and_mls_genesis` 一次接纳有序两项。第一项为创建者本人同设备首腿的 ak.call.state，仅含 call_id、roster_delta join 和 focus，按拓扑验票。第二项为同一通话的 ak.mls.genesis，内联 mls_group_state_material，基于暂存名册与 focus 校验。必须同域同流，名册及组均未建立，按 authority-commit-log §5.1 同成同败，直接验证返回的连续提交。
- 主动离开自己的腿可在 leave 内签署 `end_if_empty: true`，不得夹带其它轴或由治理站代签。治理站锁定并核验名册 expected_commit_id 后扣除此腿，若名册清空则同一提交写 call_state 为 ended 并执行终态清理，否则只写离会。无此标志的空会仍执行既定超时。失配必须重新核实离场意图和原腿。
- `roster_delta`：participant 的稳定领域身份是 `(call_id, actor_id, endpoint)`。`operation=join` 创建或更新该 participant；`operation=leave` 携带同一 `actor_id/endpoint` 与 roster `expected_commit_id`。未知 participant、跨 call、身份不匹配或 stale revision MUST 拒绝。每 Event 只允许一个 roster delta；effective roster 上限为 1,000。
- `roster_delta.participant` 的 `actor_id` MUST 为完整 ActorId，`account` 分支同时保留 exact `principal_id` 与 `station_id`；`endpoint` MUST 为已认证 EndpointId。join、leave、token outcome 和媒体续期 MUST 使用同一身份，不使用匿名 DID 或设备别名。`joined_at` 若写入 durable event MUST 向下取整到 5 分钟 bucket。
- participant_binding 直接签署完整 ActorId、完整 EndpointId 与本次媒体范围。refresh 从 accepted 活跃 roster 核对认证主体，不使用私有主体映射、subject_binding 回执或其摘要；具体生命周期见 media-service-binding §3.2。
- `roster_delta.participant.foci_preferred`：客户端本地 focus 偏好列表；后加入者不得改变已 committed `session_focus`。
- `roster_delta.participant.participant_id`：来自 token exchange 响应的 SFU-local handle，scope 限 `(call_id, focus_handle, sfu_did)`。
- `roster_delta.participant.participant_binding`：token issuer 对 `(scope_ref, call_id, focus_handle, actor_id, endpoint, participant_id, expires_at, media, issuer_kid)` 的签名承诺。reducer **MUST** 验证：
  1. `issuer_kid` 解析到的 service DID 出现在当前 epoch `realm_settings.media_service.service_id`；
  2. 从 enclosing Event/Call 取得 `scope_ref` / `call_id`，从该 participant entry 取得 `focus_handle` / 完整 `actor_id` / 真实 `endpoint` / `participant_id` / 完整 `media`，并与 binding 的 `expires_at`、`issuer_kid` 重建唯一签名九字段；写入时 entry 的 `focus_handle` 必须等于已接受的 selected focus，后续 focus 变化不得重解释旧 entry；
  3. 凭该 binding 新入册或替换一条腿时，Event `created_at` 与覆盖该写入的 `committed_at` 均 MUST 严格早于 `expires_at`。到期不追溯逐出已入册者，不阻止退出或管理减权；
  4. `signature` 通过签名验证。
  任一失败 → `failed_precondition` `reason="participant_binding_invalid"`。
- **P2P / mesh roster 分支**：当当前 `focus.call_topology_kind ∈ {p2p, mesh}` 且尚无
  `session_focus` 时，roster join MUST 省略 `participant_id` 与
  `participant_binding`；接听证明就是接听端点签署的本次 `ak.call.state` join Event 的原有 producer proof。签名覆盖完整 payload、Call、scope 和参与端点。语音和视频沿用同一账号和端点。
  接听方的 `participant.answer_invitation` 必填并且只含 `invitation_digest` 与 `expires_at`。digest 为 `sha256:` 加 SHA-256(RFC 8785 JCS(完整 per-holder invitation_envelope，含 inviter proof)) 的小写十六进制，时间逐字取原关系的规范时间。入会 Event 不携带 Signal 密文、SDP 或 Consent。参加者必须等于 Event 的直接签署账号和设备；接听的三个 media 布尔值必填且是邀请范围的非空子集。
  初始发起 leg 由已接受的 CallCreate 的同一直接签署账号及端点签 join，省略 answer_invitation；此例外只建立发起者自己的 leg。SFU/MCU join 禁携 answer_invitation。已接受的历史行按原 Commit 读取。首次接纳、跨站及防重放执行 [WebRTC 信令 §7](./webrtc-signaling.md#7-多设备冲突处理)。
  当 `focus.call_topology_kind ∈ {sfu, mcu}` 或已 committed `session_focus` 时，上述两个字段反而都 MUST
  出现并按本节四项校验。模式分支由包含 roster delta 的同一 accepted call-state basis
  决定，producer 不得自行声明第三个判据。
- 参与者通过 `mute_state{by=self}` 控制自身采集。具备[已验证精确停轨能力](./media-service-binding.md#62-后端控制执行normative)的 SFU／MCU focus 上，持有当前 `ak.call.moderate` 的主持人可提交 `moderation_delta.operation=stop_track`，精确绑定已入会的完整 `actor_id`、真实 `endpoint`、当前已发布 `track_id` 与 `media=audio／screen_share`。接纳与耐久控制意图 MUST 在同一事务保存。已接受的 Event／Commit 表示控制获准，执行结果以实际转发路径确认。当前表每个 actor/device/media 只保留最新停止原件；新采集 MUST 由本人显式操作并使用新的 track 身份。mesh 不声称可强制端点停麦，v1 不提供通用远程开麦或 `lock_audio`。
- `moderation_delta.operation=remove_participant`：以 `(call_id, actor_id, endpoint?)` 作为稳定领域目标；`kick` MUST 含 `endpoint`，`ban` MUST 省略它。`moderation_delta.operation=restore_participant` 必须携带 moderation `expected_commit_id`，且只能恢复 actor 一致的 active ban，不能恢复 kick。

高频 speaking、自主 mute/video 状态 SHOULD 走 encrypted Signal Extension。使用 SFU／MCU 时，主持控制及成员、设备、scope 或主持授权失效所产生的适用媒体效果，MUST 按[后端执行与撤权合同](./media-service-binding.md#62-后端控制执行normative)处理。无此类后端时，端点 MUST 停止自身可控制的受影响媒体收发和连接，并按既有 E2EE 规则执行适用的换钥。快照仅裁剪可证明不再影响恢复或披露的终态派生项，保留原审计 Event／Commit。

### 4.2 `state` 状态机（normative）

`call_state_payload.state_transition` 是通话生命周期 delta，显式携带 `from` / `to`。它写入 `call_state`，且**只承载这一条轴**。合法转换、终态与并发语义如下：

| `state` | 语义 | 合法后继 | 终态? |
| --- | --- | --- | --- |
| `ringing` | 呼叫已发起，待应答 | `connecting`、`active`、`missed`、`cancelled`、`failed` | 否 |
| `connecting` | 应答后媒体协商中 | `active`、`failed`、`ended` | 否 |
| `active` | 通话进行中 | `ended`、`failed` | 否 |
| `ended` | 正常结束 | —（终态） | **是** |
| `missed` | 未应答 | —（终态） | **是** |
| `failed` | 出错失败 | —（终态） | **是** |
| `cancelled` | 连接前取消 | —（终态） | **是** |

- **初始 state 集合**：`ak.call.create.payload.initial_state` 的闭合集合是 `{ ringing, connecting }`，并以 `from=null` 初始化 `call_state`。其它初值或未登记字段违反 schema，不接纳或写入任何 Call current。`ak.call.state.state_transition.from` 不允许 `null`，必须匹配已接受的当前头。
- **终态集合**：`{ ended, missed, failed, cancelled }`。reducer MUST 拒绝从任一终态转出（单调推进），违反用 `failed_precondition` `reason="call_state_terminal"`。
- **非法转换通用规则**：源 state 为非终态时，任何不在上表"合法后继"列内的 `state` 转换 MUST `failed_precondition`，`reason_code="call_state_transition_invalid"`（见 [`artifacts/registry/error-code-registry.json`](../../artifacts/registry/error-code-registry.json)）；源为终态时用 `call_state_terminal`，二者不混用。
- **同状态重放**：同一 basis 上重复提交相同 `from -> to` 转换是幂等 no-op；reducer MUST 不产生新的分叉 head，也不得把同值重放当成非法转换。
- **并发命令**：相同安全前态的竞争命令按唯一确认顺序至多一个成功。其余返回持久前置失败，不形成权限多头。
- **终态吸收**：一旦某 accepted head 进入终态，任何后续转出都按 `call_state_terminal` 拒绝；终态不能被并发 winner 规则覆盖，因为本状态机没有 winner 规则。

**排期不属于 Call 生命周期（normative）**：计划、实例标识、改期和取消只属于[Calendar Strand](../models/calendar-event.md#10-schedule-notification)。客户端只据有权读取的日历在本地安排；明文和加密日历使用同一路径。只有实际发起呼叫或进入媒体协商时才签发 CallCreate，不得预生成待机会话、共享排期标识或服务器 Call 计时。日历的 `call_id` 软引用或既有 Relation 可在 Call 实际创建后关联；该引用不改变任一对象的授权、历史下限、留存或披露，也不构成 Call 的创世或超时依据。

治理 Station、媒体服务及副本站 MUST NOT 为 Call 准入、恢复、复制或定时读取日历时间或实例键，也不得请求解密、引入明文副本或按日历来源另设 Call 原件披露条件。Calendar 自身的可见性和通知合同不变。

**超时推进（normative）**：自动超时仅当前治理 Station 以真实 Service 签名提交；无论同站兼任还是外站指派，媒体服务、转运站及副本站角色都不能首次接纳或提交超时。普通 Collaboration 按既有规则交接；Direct Conversation 的治理 Station 固定为 genesis Station，任期恒为 0，禁止跨站交接。ring_timeout_ms 默认且最大 60,000，connecting_timeout_ms 默认且最大 120,000，二者从首次进入该状态的原 accepted StreamCommit.committed_at 起算，不使用作者的 created_at。到点分别提交 ringing → missed 或 connecting → failed（failure_reason_code 固定 media_negotiation_timeout）。原签 state_transition.timeout_basis 恰绑定 expected_commit_id 和治理 governance_generation；在接受事务逐字比较当前该 Call 状态轴与当前任期并重算截止点。普通成员转换不能携带该 basis，旧任期签名、提前提交、失去授权或 stale revision 均不得写入。计时器不直接改 reducer，exact 重送只恢复原获胜结果。

**失权离会**。经权威核实成员失权、端点撤销、账号停用或擦除时，现任治理站以自身原生服务签名提交 `ak.call.state`，payload 只含 call_id 和 roster_delta。操作固定 leave，精确绑定原 actor_id、endpoint 和名册修订 expected_commit_id。治理站以该名册修订定位原 join，在同一事务锁定名册并重验失权依据、端点世代及未重入，任一变化须拒绝旧提交。私有依据与世代关联保留在治理站。禁止夹带其他变更或媒体授权。该操作不等待已失权主体自行签出。仅在确实将非空名册清空的已接纳 Commit 起算连续 120 秒，重新加入则取消。断网、媒体超时或进程退出均不构成失权，可释放媒体资源，不能据此从名册清退或擅自结束逻辑通话。

**空 roster 终态（normative）**：对 P2P、mesh 及有 focus 的通话，自动 active → ended 的唯一依据是已接纳、曾非空的 call_roster 经授权记录变为空，并自该空 roster 原 Commit.committed_at 连续满 call_empty_timeout_ms（默认且最大 120,000）。timeout_basis 另必携该空 roster 原 expected_roster_commit_id；其它超时禁止携带该字段。新接纳 leg 取消旧窗口；同一个空切面重复读取不重启计时。事务内复核任期、当前状态、当前 roster revision 与空窗；媒体房间观测、后端 404、静默断线、令牌过期、加密 Signal 和站点转运凭证都不证明持久 roster 为空。共享 roster 继续只记录受权 join／leave，不创建保活 Event；未取得持久离场时不得据此自动结束。已注册的参与者显式终止流程不变。媒体后端自身断流与资源清理不改变 Call 状态，不把 token TTL 当成房间已经回收或连续为空的证明。

**静默失联与回收边界（normative）**：call_roster 记录已接纳的参加资格与沿革，不是在线状态。对 P2P、mesh、SFU 和 MCU 均适用：没有收到离场原件时，超时、断网、崩溃、进程回收、后端空房或摄取失败都不等于离场。v1 不定义腿租约、保活准入、静默失联的持久自动除名或对应私有交接记录。本站和外站皆不得以拟造的 leave、伪造空 roster、扫描外站私态或解密 MLS Signal 来补偿未知状态。不得把未验证的在线状态由 roster 推断成事实或用作进一步的权限判据。

- **本地恢复不等于共享落账**：端点及媒体后端 MAY 在自己的既有权限内按本地期限停止 RTP、释放连接和回收空闲资源；不得等待持久离场才释放本地资源。该清理没有 StreamCommit、不会改写 roster 或 CallState，也不产生 peer 可采信的离场证明。已接纳的活跃 roster 行可能继续存在；产品层 MUST 区分“已参加”与“当前媒体连通未知”，不得显示为确认在线。部署不得许诺在静默失联后有界写入共享终态。
- **明确的离开与结束**：正常退出应提交真实获准的 roster_delta(operation=leave)。失联恢复后，同一设备可以经现行认证和授权重新确认状态后提交自己的离场；延迟的离场意图只针对原入会，不得自动套用新 roster revision 或移除重入后的腿；重试须遵守原意图和原 expected_commit_id，重签必须重新确认目标。其他获准主体仍只按已登记的显式结束、主持或撤权合同处理；未知连通性不授予新写权限。对旧连接的恢复须重新满足现行 Call、成员、设备和适用的媒体凭据校验；不得以缓存 roster 或本地资源尚在为由绕过。已终态 Call 不可恢复，重拨使用新 CallId。
- **治理站只消费已接纳事实**：只有 §4.2 的权威 roster 真正从非空变空才启动空窗；原 Commit、任期与 CAS 仍沿既有路径。合法交接只迁移这些已登记的权威事实，没有瞬时心跳或租约库存可迁；Direct Conversation 仍不得跨站治理交接。任何未来的有界服务端腿租约必须另外定义授权期限与端点停止规则，不得把租约到期写成已观察到网络离线。

**计时恢复与治理交接（normative）**：重启或符合 [治理交接资格](../sync/authority-commit-log.md#82-迁移与交接边界总表normative) 的切换后，从同一原接纳状态和 roster 变更恢复原锚与取消事实；无法恢复即暂停。新治理 Station 只以当前任期、原截止点和现态重签，无权复制旧任期在途事件当作新提交。Direct Conversation 禁止跨站交接。终态仍为吸收态。验收见 ak.vector.call_state.deadline_recovery.v1。

**录制维度（与通话 state 正交，normative）**：`ak.call.recording.start` 创建一段 capturing 安全状态；唯一后继是 stopped，stopped 不可转回 capturing。新段使用新的 recording_id 并重新经过许可检查。`recording_transition` / `transcript_transition` 的 wire `from/to` 按 schema 的精确分支解释，ready/failed 的 `from=stopped` 是产物 provenance 前置，不是写安全状态。

- 同一段不可重开，停止的 `from=recording` / `from=transcribing` 是充分的一次性前置条件；停止不携带冗余 revision，竞争停止至多一个成功，失败不改变许可。
- ready/failed 必须引用已确认 stop，先停止捕获才发布产物。缺 stop 或属于其它段的 stop 均不生效。
- 录制和转写的首次发布由 §5 的原生产者原签。治理站仅能按 §5 的失权或超时事实签署失败。每段独立按所属流提交顺序与产物轴的 `expected_commit_id` 串行判定。
- roster/moderation 更新在同一 authority commit 事务中原子执行；不能脱离该序列释放 token 或移除访问屏障。

### 4.3 完整有效 current 与接受来源（normative）

`call_roster` 与 `call_moderation` 的 value MUST 为完整 `{entries,last_source}`，closed shape 由
[`current-state.schema.json`](../../artifacts/schemas/current-state.schema.json) 的同名 value 定义。
它们仍属于 `commit-ordered projection`；canonical registry 使用 `set` 与下列封闭 derivation，
按 Event 的接纳顺序应用 delta。

**确定性投影**：治理 Station MUST 在接受原 Event/StreamCommit 的同一事务内，从锁定的完整前态
及本次 accepted delta 计算完整后态；副本 MUST 按原 stream 顺序重建同一结果，不得重新接纳或重签来源。

- `call_roster_effective_entries`：以 `(完整 ActorId,完整 EndpointId)` 为键，join 用本次原 join entry
  替换同键旧 join，leave 仅删除同键 entry；未知目标、错身份及 stale `expected_commit_id` 按 §4.1 拒绝。
  `entries` 只含尚未 leave 的最新 join，不保留被替换 join 或 leave 历史；有效 roster 上限仍为 1,000。
  moderation 不暗中改写 roster：是否允许媒体仍联合读取两个轴及其它当前门禁。
- `call_moderation_effective_entries`：ban 以完整 ActorId 为键保留最新 remove；kick 以
  `(完整 ActorId,完整 EndpointId)` 为独立键保留最新 remove。restore 只删除同 actor 的 active ban，
  MUST NOT 删除 kick。ban 与该 actor 的设备 kick 可以并存。重复同目标 remove 只替换本分支旧来源；
  不同 Station 的同 principal 不合并，kick 不获隐含期限，也不因 leave、restore 或后来 join 被删除。
- `call_axis_last_source`：恰为本轴本次 accepted delta 的 `{tag_id,source_commit,value}`，
  其中 `value` 逐字保留完整原 delta，`tag_id` 为 canonical `<event_id>:<write_index>`，write_index
  是 canonical registry 的原 `state_writes` 下标，不能按本 Event 实际出现的轴重新编号。
  `source_commit` 是 materializer 附加的实际原接受 StreamCommit，producer 不得提供或覆盖来源。

每个有效 entry 同样保留 `{tag_id,source_commit,value}` 的完整原 join/remove delta，不裁 participant、
media、public binding、moderator 或其它原字段。roster entry 有 `participant_binding` 时还 MUST 带
`participant_signing_key{public_key_base64url}`，否则 MUST 省略此成员。它是原 issuer 在该 join
`source_commit.committed_at` 适用的 Ed25519 公钥，不是当前其它 key、producer key 或新身份。
治理接纳 MUST 从独立验证的原 issuer 方法权威取得并耐久保留该精确材料；副本／消费 Account Station
MUST 独立核原时点 issuer authority、verification_method/controller 与该 key 的配对，不能只因 snapshot 内有公钥就判其权威。
该窄公开 key 随已有可见 join 披露，不披露方法历史、Device 目录、PCR 原件或私有回执。缺材料时
MUST 按既有 operation 不可用合同失败，不能用当前 key 补齐或返回缺 key 的伪完整结果。

**来源、排序与修订**：两条 `entries` 都按 canonical tag_id 字节升序排列，目标键唯一；MUST 拒绝
重复 dot、重复目标、同一轴 entry 的重复 position 或不同同 dot carrier。`last_source` 与某 entry
引用同一来源时，三字段 MUST 完全相等，此引用复用不算重复 entry。consumer MUST 核所有来源的
Realm、Call 所属 stream、`source_commit.event_id` 与 dot 的 EventId、write index 对应轴，以及
source position 不晚于该轴 revision／enclosing head；同一来源 Commit 可在不同轴用各自 dot 被引用。
来源中稀疏 position 不构成连续历史，不得补出隐含全局 position 或拿它推进 stream head。
原 delta 与 Event 的对应由真实 materializer／已验证 replica 原件保证；Commit 单独没有承诺 delta bytes，
故仅凭 dot 和 Commit 不得声称完成 producer 验证或独立遗漏证明。

row `revision` MUST 精确等于 `last_source.source_commit` 的 `{commit_id,stream_position}`，
`source_stream_ref` MUST 与它的 stream_ref 相等；last_source 必须实际写过本轴。leave/restore 即使令
entries 变空，也 MUST 保留该最后来源并推进整轴 revision，不回退到最后幸存 join/ban。
`expected_commit_id` 始终比较整个对应轴，不能比较某 entry 的旧 revision。两轴 revision 可以不同；
若一个 Event 同时更新两轴，原子可见并共享该 Commit，但 dot 下标各自不同。

**完整性与读取**：普通读取复用完整内联、原治理签名的 Snapshot，经已持久绑定完整 AccountId 的自己
Station 消费（[server-trusted-results §2.1](../sync/server-trusted-results.md)）；不新增 Call exact-current
operation、裸 `complete`/`verified`、独立摘要、可复用 allow 票或 portable proof。value 的封闭形状与
enclosing 原签名绑定该 selector 的完整有效集合，不允许 partial／截断 entries。Snapshot 的当前任期、
请求、Realm、scope、heads/floors、已知高水位、同 revision 异字节及原子安装规则全部适用。

- `entries:[]` 配完整 last_source 是“轴已写入且现在为空”。从未写过该轴不制造 row、revision 或
  last_source；只有完整且覆盖目标可见 Call 的获准 Snapshot 能确认“未初始化”，该事实不授媒体权限。
- 普通响应缺 row、局部 cache 无 row、授权 scope 不明、缺来源／key、混合 cut 或 partial 不能解释为空。
  MUST 保持未解决并拒绝依赖该状态的操作；不得拼接缓存或截断当前值以绕过 Snapshot 容量门。
- current head MUST 属 fresh current governance generation，不低于已知高水位；有效 entry 和
  last_source 可以来自链内旧任期，但其原签名／原时点 key 仍须成立。旧任期 Snapshot 只可按 exact
  历史 by-ref 使用，不能安装覆盖较新 current。有效同 revision 异 value/source/key MUST 整批拒绝。
- materializer 与持有完整原投影的 replica MUST 拒绝漏成员、错成员和与前态不符的结果；普通客户端
  拒绝签名字节篡改和已知矛盾，但不能仅凭名单证明治理方没有重新签出遗漏。不得宣称比既有
  单 authority 信任模型更强的 Byzantine omission proof。

Call、focus、roster、moderation、membership、device、capability、Consent 与适用 MLS 状态 MUST
在本次授权所需同一稳定 accepted cut 读取。不同 stream 使用各自 head/revision 与明确的跨流依赖，
不制造 Call 全局计数。issuer 最终交付前仍须重验当前权限、终态及稳定 cut；先前 current 不成为租约。
对同一完整 actor/device，kick source position 晚于当前 join source 时 MUST 拒绝该旧 leg
refresh；只可在同一实际 stream 比较，无法确认来源则失败关闭。之后合法重新 join 的较新来源不被
旧 kick 永久禁止；active ban 仍拒绝加入与续期。首次接触及 Consent 三层检查保持独立。

#### 4.3.1 消费材料与历史边界

| 消费能力 | 必须取得并验证的材料 |
| --- | --- |
| 显示／冷恢复当前名单 | 完整 Snapshot 的获准 roster／moderation rows、entries 与 last_source；保留完整 ActorId／完整 EndpointId，不依赖过程 fold cache |
| SFU 身份交叉校验与续期 | 原有效 join、其 Commit 时点、原 public participant_binding 与该 entry 的 participant_signing_key；客户端独立重建九字段并验 Ed25519，issuer 同时核当前认证主体、participant_id、focus、media 与全部当前门禁 |
| P2P／mesh | 接听设备签署的原始 join Event 是接听证明，按 §4.1 与 WebRTC 信令 §7 验证；current join 不捏造 SFU participant/key，不把 delta 当 producer envelope |
| leave／restore 与 kick 旧 leg 拒绝 | 对应整轴 revision、有效目标及其原来源；restore 不移除 kick，空后态仍保留 last_source |
| Event producer／MLS／附件独立验证 | 仍用既有获准完整 committed_event_view，或本次冻结自签 Event＋对应 self accepted outcome，及 exact historical signer 材料；current 内 delta 不是完整 Event，嵌套 Commit 不自行授予 signer query 或历史读取 |
| 授权审计／完整重建 | 原 accepted Event/StreamCommit 历史、producer proof 与原历史授权材料；按原 stream scan／exact Snapshot basis、披露权限和 history floor 读取，不从 current 猜出已移除历史 |

所有原 accepted 历史按原保留与审计合同保存；本节只移除普通 current 的失效断言，不授权删除历史、
扩大 floor 或回填伪来源。若某操作必须独立验证 producer 原件，而其原件／历史 key 超出当前披露范围或
暂不可得，该操作 MUST 返回既有不可用结果，不能用 current 摘要替代，也不能要求其它成员代取。
冷恢复可从完整 current 恢复活跃 participant_id，但仍须本次认证及实际独立签名验证；不恢复私有 receipt。
有效 ban／不同设备 kick 数量不受 roster 的 1,000 人上限约束；本节只消除重复历史成本，
不改动 [Snapshot](../conformance/realm-state-snapshot-schema.md) 的清单分页、每响应 8 MiB 和三槽计费规则。

可执行规范样例与拒绝向量：`ak.vector.call_state.compact_current.v1`。它们验证 schema、确定性投影、
来源坐标与真实签名字节，不冒充生产接纳、原生方法历史验证或产品／联合性能验收。

## 5. 录制与转写

录制与转写默认关闭。每段使用一个新的 `recording_id`，在同一通话内跨两种用途唯一。治理站接纳 Start 时必须在同一权威切面核实以下条件。

1. 通话为 `active`，用户已明确确认，`visible_notice` 和 `consent_confirmed` 均为 true。
2. `capture_producer` 与产物 `produced_by` 使用同一闭合类型。端侧分支 `{kind:"participant_endpoint", actor_id, endpoint}` 必须精确匹配 Start 原签账号及实际端点。该端点本次已入册、已在本次通话的获胜 MLS 状态占有有效叶且媒体租约有效。同一账号的其他设备不能替代。服务分支 `{kind:"media_service", service_id}` 仅适用于允许服务解密且真实指派该服务的普通群。服务执行还须满足媒体绑定、功能声明和原发起者授权。Direct、Sidecar、无受权服务或禁止服务解密时只用端侧分支。
3. 普通群以 Start 的 `authorization_ref` 选择原 GrantId，分别核 `ak.call.record` 与 `ak.call.transcribe`，按原授权执行确认、配额与拒绝规则。产物的对应 initiator capability ref 逐字复用原授权。Direct 核对等参与者与关系门。Sidecar 核主人原生权，或核 Agent 当次有效准入世代、项目资格、主人签署的 `recording_allowed` 或 `transcription_allowed` 及运行端相应动作。后两类省略 GrantId。Agent 开始捕获时若主人无有效恢复接收公钥，以 `failed_precondition` 零写入拒绝。
4. Start 无首腿引导例外。`capture_metadata.key_ref` MUST 精确指向本 Call 通话专属 MLS 组（`{kind:"call", parent_scope, call_id}`）的当前有效获胜状态，满足名册、有效租约、本次入册及所有应完成的 Add／Remove 与授权条件，不得借用父群聊天组或同父流另一通电话的周期。权威确认本 Call 通话组尚未创世（不存在）时 MUST 以 `failed_precondition` 零写入拒绝；本通话组尚未覆盖当前 `call_key_access_revision`，或服务分支在已启用聊天 MLS 的父域上遇到父域覆盖落后时，MUST 以 `mls_governance_binding_stale` 零写入拒绝；前态未决按不可用合同拒绝。处于任一适用换钥屏障内不得启动。

启动录制：

```json fragment
{
  "kind": "ak.call.recording.start",
  "scope_ref": {"kind": "realm", "realm_id": "ak:realm:..."},
  "payload": {
    "call_id": "ak:call:ARzVic5s2NUShp82C8GPo-shbkm7isUWyvILLThc3aNL",
    "recording_id": "rtc-recording-0196441d-0000-7000-8000-000000000000",
    "capture_producer": {"kind": "media_service", "service_id": "ak:did_core:web:recorder.example"},
    "capture_kind": "recording",
    "recording_media_kind": "audio_video",
    "visible_notice": true,
    "capture_metadata": {
      "key_ref": {"algorithm": "MLS", "group_state_ref": "ak:event:..."},
      "retention": {"consent_confirmed": true, "retention_expires_at": "2027-09-20T00:00:00.000Z"}
    }
  }
}
```
要求：

- Start 按 capture_kind 精确要求 ak.call.record（录制）或 ak.call.transcribe（转写），不得互代。`ak.call.recording.start` 通过 **required** `capture_kind`(`recording` / `transcript`)区分录制与转写两条平行生命周期(转写见 §5.1)；它选择目标 current state family(`call_recording_state` / `call_transcript_state`)，因此 MUST 显式携带，缺失 MUST `schema_violation`，MUST NOT 由 missing-field default 推断。
- `payload.recording_media_kind` MUST 显式携带，封闭为 `audio` / `audio_video`；无缺省值，缺失 MUST `schema_violation`。
发起端构造 API 必须显式接收 `visible_notice` 和 `consent_confirmed` 两个布尔值，不得默认同意。任一非真须在签名前拒绝。线格式缺失或非真一律在 reducer 前以 422 `schema_violation` 零写入拒绝。接纳后将签名覆盖的 retention 原样带入 pending 与最终产物。无已接纳 Start 的媒体令牌或封存上传请求返回 409 `recording_consent_required`。

同一 `(call_id, recording_id)` 重复启动、录制或转写转换的 `from` 不符、非法状态机边均以 409 `failed_precondition` 和 `recording_state_transition_invalid` 零写入拒绝。调用方禁止重发该转换，必须重读当前捕获态。新段使用新的 `recording_id`。

- `payload.visible_notice` MUST 显式为 `true`；客户端 MUST 对所有参会者显示录制中。
- `payload.capture_metadata` MUST NOT 携带 `recording_start_event_id` 或 `transcript_start_event_id`：本 Event 的 ID 依赖 payload digest，写入自身 ID 会形成无解自引用。`capture_metadata.retention.consent_confirmed` MUST 为 `true`，否则在进入 reducer 前返回 `422 schema_violation`。Event 完成 digest / ID 校验后，reducer 按 `capture_kind` 把完整 accepted Event identity 写入对应 projected artifact current state；该 receiver-derived 字段不属于原 Event preimage。start event 原子写入 capture FSM 与独立 artifact current state，不能先进入捕获态再补交同意事实。
- 录制或转写 Start 的 `capture_metadata.key_ref` MUST 按 §5.3 冻结同接纳截点的真实 accepted winning MLS state；pending result 复制该 exact 引用。transcript Start 同样冻结该字段，不替代原 consent、capability、当前 Service 或原签门。
- `payload.recording_id` MUST 是该录制 artifact lifecycle 的稳定 opaque string，并进入 recording key exporter Context；缺失时 recording start event MUST `schema_violation` reject。它不是 `ak:*` typed ID；最终持久化产物仍通过 Arkret blob / artifact 引用暴露。由于 `recording_id` 是跨实现密钥派生输入（进入 §5 第 3 步的 `Context`），其 canonical 形态 MUST 由 `ak.call.state` recording start event 一次性固定并逐字节保留：取值 MUST 为 ASCII 子集 `[A-Za-z0-9._-]`、长度 1–128 字节；发送方写入后该字符串即为 canonical，**接收方 MUST NOT 做任何 normalize**（大小写折叠、Unicode NFC/NFKC、trim、re-encode 等），并 MUST 在所有引用该录制的 event / key 派生中逐字节复用 start event 的原值。任何对 `recording_id` 的本地规范化都会令派生出的 recording key 与发送方分裂、导致解密失败。
- 手动停段用相应的 `recording_transition` 或 `transcript_transition`。原生产者、Sidecar 主人的任一当前受权设备、Direct 在场对等参与者或普通群有权主持／停录者均可请求停止。停段权不授予生产权。
- 同一通话允许多段录制。`ready` / `failed` / `stopped` 之后再次进入 `recording` 时，MUST 先接受新的 `ak.call.recording.start`，且新的 `recording_id` MUST 不同于该 call 任何既有 recording start 的 `recording_id`。物化投影 MAY 只展示最新捕获态，但历史段以各自 `ak.call.recording.start` 与后续 `ak.call.state` event 保持可审计。
- 录制 artifact MUST 作为 encrypted Blob 或受控 media object 存储。
- **Backend-generated recording 必经 Arkret blob pipeline**（参见 [`media-service-binding.md` §8.1](./media-service-binding.md)）：backend 可能自带录制能力（LiveKit Egress、Janus recording plugin 等），但生成的 artifact MUST：
  1. 作为加密 blob 上传到 Arkret media service（独立服务录制与转写只走 [封存上传](./media-and-blob.md) 的 `ak.edge.capture_blob.command.upload.v1`），不得 backend 自行托管。
  2. 普通 Blob 上传继续执行既有身份、ACL 与 quota 门，不引入录制专用上传字段，也不在上传时声称已验证录制许可。发布 ready 的签名 artifact MUST 携带 `recording_initiator_capability_grant_id`；治理 Station 在发布准入时独立核对真实原 start、发起 actor、该 grant 的原接受来源和持续 live 资格。原 Start 行动的审批、quota 与字段限制在真实 Start Event/Commit 的接受事务履行一次；ready 不重做原计费或要求为旧 Event 新造审批。发布时 MUST 以原 capture 事实与当前动态源重核该 grant 的 status、root/lineage、时窗、资源及 claim/device/Applet/session/policy 等持续限制；未知动态源 MUST 拒绝。ready 作者自己的当前 Event 则独立执行其完整授权、审批及 quota 门。未发布的 Blob 不因此授予录制、读取或解密权限。
  3. 加密 key MUST 由 Arkret 协议层提供（与 [`media-service-binding.md` §8.1](./media-service-binding.md) 同源，从 MLS exporter 派生），backend 不持久化明文。Recording artifact key label 固定为 `"ak.rtc.recording_key.v1"`，`Context=canonical_json({scope_ref, call_id, focus_handle, recording_id, media_service_id, recording_start_event_id})`，输出 32 bytes；不得复用 SFrame label `"ak.rtc.frame_key.v1"` 或空 Context。
  4. 入库后通过 `ak.call.state` 的 `recording_transition` 发布 lifecycle；ready 的 `capture_metadata` 仅携唯一完整 artifact，其他字段从该 artifact 派生。
  绕过该 pipeline（如 backend 直接对外暴露 recording URL）MUST 被客户端拒绝并报 `recording_artifact_pipeline_bypassed`。这保证 backend 是 "录制执行单元" 而非 "录制档案库"。
- 治理站按最先生效的权威事实对每段只提交一次 stopped。正常挂断、入退会、有效持钥集合变更、访问修订推进或任意通话 MLS epoch 推进（含拓扑更新）立即切断旧段写入。先停采，再交付新周期媒体。需要继续时待新组状态安装完毕，以新段号重新申请。仅进程无响应或短暂失联不合成持久离会或 Stop。
- 原生产者被移除、会中离开、换钥、授权撤销、暂停或失去相应捕获许可时，治理站对仍在捕获的段先签署 stopped，再对仍 pending 的段原签 `failed(policy_revoked)`。同钥同权续期和正常结束后的连接拆除不算失权。恢复资格或重新加入不恢复原段交付权。
- 正常停段允许原生产者从原 Stop 的 `StreamCommit.committed_at` 起、严格早于 `capture_finalize_timeout_ms = 120000` 的截止点完成原段封存。按治理站首次接纳时间判定，重复停止、换代、治理交接和接收钥轮换均不得延后截止。终态后不要求重入或续租。只核原端点当前身份、原准入世代与捕获许可，产物必须仍为 pending。原生产者此时可签署 ready 或确定失败，Agent 的 ready 还须符合[段包覆盖](./content-history.md#33-个人-sidecar-的-agent-首次业务根)。
- 到期即拒绝首次 ready。治理站以真实 Service 身份原签 `failed(media_source_unavailable)`。两类 transition 的超时分支独占 `timeout_basis={stopped_state_commit_id,governance_generation}`。先比对同段许可轴的原 Stop 提交和当前治理任期，再比对产物轴 pending 的 `expected_commit_id`，同一事务成功才允许写入。失权优先于超时。交接后新治理方沿用原 Stop 时间，以当前任期重新核验。所有自动收尾均遵循[原签来源保留](../sync/authority-commit-log.md)且不能签发 ready。
- 独立服务自行原签 Ready，由经核验的当前授权寄宿 Station 另签 `ak.peer.events.command.submit.v1` 的 `authority_forward/event_submission` 转发。G 必须独立核实寄宿关系和两层签名，转发签名不能替代原签。首次到达 G 必须严格早于原 Stop 提交后 120000 ms，上传完成时间不替代到达时间。按 [封存上传](./media-and-blob.md) 复核私有授权关联与实际对象，已接纳 Ready 的精确恢复沿用 Event 幂等规则，独立于上传重试。
- 成功产物仅以对应 transition 的 `capture_metadata={artifact}` 发布。核原 Start、原生产者、完整父作用域、同段 Stop、Blob 引用和加密上下文。失败元数据引用该段原始 Start、Stop 和原因。存储失败且不可恢复时用 `storage_failed`。禁止把存储成功当成发布成功。
录制与转写的 `failure_reason_code` 共用封闭 core 集：`media_negotiation_timeout` / `permission_denied` / `backend_unavailable` / `media_source_unavailable` / `storage_failed` / `policy_revoked` / `integrity_failed`。扩展值 MUST 使用 `x_` 前缀并匹配 `^x_[a-z0-9_]{1,62}$`；其它值 MUST `schema_violation`。

- 转写与录制分别验权和派生密钥，互不授予。

### 5.1 转写生命周期（normative）

转写由显式选择 `capture_kind="transcript"` 的 Start 派生 transcribing，后续只用 `ak.call.state.transcript_transition`，遵守 §5 的相同准入和双轴规则。

- 启动转写复用 `ak.call.recording.start` event kind，但 `capture_kind="transcript"`（该字段 required，无 missing-field default）；其 `recording_id` 同样是稳定 opaque 句柄，约束与 §5 录制 `recording_id` 完全一致（ASCII 子集 `[A-Za-z0-9._-]`、1–128 字节、逐字节 canonical、接收方 MUST NOT normalize），并进入 transcript key exporter Context。缺少 `ak.call.transcribe` 时 MUST 拒绝，`reason_code="transcription_denied"`。
- 客户端 MUST 对所有参会者显示转写进行中提示（与录制提示同等级别）。
- 转写文本 MUST 作为 **encrypted Blob / 受控 media object** 存储，绝不明文落 backend。转写 artifact 的加密 key MUST 由 Arkret MLS exporter 派生，**label 固定为 ASCII 字符串 `"ak.rtc.transcript_key.v1"`**（与 SFrame `"ak.rtc.frame_key.v1"`、录制 `"ak.rtc.recording_key.v1"` 区分），端侧 Context 依 §5.3.1，服务分支 `Context=canonical_json({scope_ref, call_id, focus_handle, recording_id, media_service_id, transcript_start_event_id})`，输出 32 bytes；canonical 登记见 [`../../artifacts/registry/exporter-label-registry.json`](../../artifacts/registry/exporter-label-registry.json)。复用其它 label、空 Context，或接受 backend / KMS 自生成的 transcript key MUST fail closed `transcription_artifact_pipeline_bypassed`。
- 仅服务分支要求原指派服务显式声明 transcription_supported=true 且满足媒体绑定的明文可见性规则。端侧分支不需要服务、focus 或服务解密权限。
- v1 不为转写注册独立的 result / stop event kind；转写态变化一律通过 `ak.call.state` 写入。

### 5.2 录制 / 转写 retention policy（normative）

录制和转写的 ready 留存／删除依据只在各自唯一 artifact；pending 留存只来自已接纳 Start。两者均保留原删除、审计锁和二次同意义务。

- **保留期**：`retention.retention_expires_at` 是协议固定的**最早**可删除时间；缺省时由 `retention_policy_id` 指向的 Realm retention policy 决定。写入时 MUST NOT 为过去时刻。产物一旦以 `ready` 提交，其内联 `artifact.retention`（含 `retention_expires_at` 与 `audit_locked`）即随该不可变终态永久冻结，不经 `ak.call.state` 二次改写；具名 Realm 保留策略（`artifact.retention_policy_id`）的后续调整由正交的 `ak.policy.set`（更新 `policy` current state）承担，普通可见性撤回由 `ak.redaction`（更新 `object_redaction` current state）承担。
- **删除触发**：`retention.deletion_trigger ∈ { retention_expiry, manual, realm_policy, participant_erasure }`。`participant_erasure` 对应某参与者发起 erasure 时对其媒体片段的级联删除（见 account erasure 流程）。实际删除尝试的触发事实记录在持久服务删除审计日志的 `deletion_audit.trigger` 中；该值 MUST 与 retention 的 `deletion_trigger` 一致，不得由 Blob 服务或媒体 backend 自行改写。
- **审计锁定与部署级法律保留**：内联 `artifact.retention.audit_locked=true` 表示产物在首次 `ready` 提交时已进入永久协议级审计锁定，在 v1 中不可经 `ak.call.state` 解锁，**任何**删除路径（含 retention 到期、manual、realm_policy、participant_erasure）均 MUST 被拒绝并返回 `409 legal_hold_active`（优先于 `retention_expires_at` 与 capability）。`ready` 提交之后的动态法律保留置位与解除按 [`../governance/scope-settings.md` §4.2–§4.3](../governance/scope-settings.md) 作为 Station 本地 Blob 存储元数据（`blobs.legal_hold`）独立运行，不回写 `call_recording_artifact` / `call_transcript_artifact` current state；当本地 `blobs.legal_hold` 被受权审计动作解除后，物理删除按**原本适用的** `deletion_trigger` 继续（若已到期取 `retention_expiry`，否则按触发来源取 `manual` / `realm_policy` / `participant_erasure`），**不**新增独立 trigger 枚举值，并在服务删除审计记录中保留 `legal_hold_ref` 与对应 `trigger_event_id` 以维持完整可追溯链。
- **删除审计**：每次删除尝试 MUST 至少在持久服务删除审计日志中记录 `trigger`、`status`、`requested_by?`、`trigger_event_id?`、`requested_at`、`completed_at?`、`erasure_receipt_ref?`、`legal_hold_ref?` 与 `failure_reason_code?`，其 wire 形态见 `call-recording-artifact.schema.json#/$defs/call_recording_deletion_audit`，但删除执行不改写已终态的 `call_recording_artifact` / `call_transcript_artifact` current state（首次 `ready` 提交亦 MUST NOT 预填 `deletion_audit.status="completed"`）。删除完成时 MUST 产出或引用签名的 `ak.schema.erasure_receipt.v1`（可作为 `ak.audit.erasure_receipt` durable event），并把 `erasure_receipt_ref` 绑定到服务删除审计记录；因内联 `audit_locked` 或本地 `legal_hold` 阻塞时 MUST 记录 `status="blocked_by_legal_hold"` 与 `legal_hold_ref`，不得伪造成已删除。
- **发起端确认和告知**。录制和转写只能经 `ak.call.recording.start` 开始。发起端须由用户二次确认。Start 必须携带 `visible_notice=true` 与 `capture_metadata.retention.consent_confirmed=true`。任一缺失或非真，或以 `ak.call.state` 提交不属于 stopped、ready、failed 的捕获目标状态，均在结构校验时返回 422 schema_violation，零写入。已认证、已过披露门的捕获 Blob 上传或捕获媒体令牌兑换，若缺少对应有效已接纳的 Start 段，返回 409 failed_precondition，reason_code 为 recording_consent_required。
- **非阻塞广播**。治理站在同一接纳事务核对 active 通话、对应的 ak.call.record 或 ak.call.transcribe 权限、获胜通话 MLS epoch、发起端确认和告知字段。提交并原子更新对应捕获状态与制品后即可启动。权威流向全部参会端点广播，客户端必须持续显式展示捕获状态，迟入或重连端须从当前状态恢复提示。任何保证级别均不等待逐人同意、逐设备签名、送达回执或全员在线。
- **退出与停止**。不同意继续参与者可以挂断并提交 roster_delta 的 leave。任何参会者离会或通话 MLS epoch 前进都必须立即在实际写入端切断旧段，禁止把离会后媒体写回原段或跨代继续采集。重新捕获须重新通过 Start。
- **保证边界**。consent_confirmed 只表示发起方声明完成本端二次确认。广播可核验告知事实，不能证明每人已经听见或读到。多端、离线设备及自动化主体会使全员回执阻塞会议，设备签名也无法阻止屏外拍摄、外录或宿主系统旁路采集。界面、审计和合规声明不得宣称已取得逐人同意或具备防止带外偷录的技术能力。
- ready 录制与转写的 retention 只位于各自唯一 artifact；pending 从 Start 复制原 retention。保留期与捕获 FSM 正交，不新增写入权或第二份可写镜像。

### 5.3 录制 Blob 的单一 STREAM 编码（normative）

本节补足 §5 的录制密文编码；不复用附件的 AttachmentContentKeyContext、content salt 或 key commitment。Call recording 与 transcript 使用 `encryption_algorithm="mls_exporter_aead_xchacha20poly1305_stream"`；本对象不接受其它 whole-file／AES 算法或兼容分支。普通附件、file-transfer 与 frame 合同不变；转写复用本节的 STREAM 字节、AAD、分段、epoch 停写和恢复规则，按 §5.1 使用独立的 exporter label、Context 与 Start 字段。

#### 5.3.1 Start 来源与 epoch

Start 签署的 `capture_metadata.key_ref={algorithm:"MLS",group_state_ref}` 复用 Blob 的组状态引用。先按原引用核 EventId 或其等价摘要，再把它解析到 `{kind:"call", parent_scope, call_id}` 对应的唯一获胜 Genesis／Commit。组的父作用域逐项等于 Start 的 `scope_ref`，其周期等于该通话的当前获胜 `epoch_id`。权威确认该通话组不存在时以 `failed_precondition` 零写入拒绝，任一适用 MLS 轴覆盖落后时以 `mls_governance_binding_stale` 零写入拒绝；不得借用父域聊天组或同父流另一通电话的周期。

pending 复制 Start 的 key_ref 和 retention，附完整 Start EventId。产物保留原 key_ref 的原签表示、生产者与 Start。接收者从该状态重建原组、周期和签名来源，后续换代不改写旧段。

产物顶层用 `scope_ref` 区分 Realm 和 Sidecar。端侧 `encryption.context` 只含 `scope_ref, call_id, epoch_id, recording_id, producer_actor_id, producer_endpoint` 及对应的 `recording_start_event_id` 或 `transcript_start_event_id`。周期按 uint64 规范十进制字符串编码。服务分支只含 `scope_ref, call_id, focus_handle, recording_id, media_service_id` 及对应 Start ID，核原指派服务。各字段与原段完全一致。以该 Context 的 JCS 字节和本用途的标签执行 MLS-Exporter，输出 32 字节。录音标签为 `ak.rtc.recording_key.v1`，转写为 `ak.rtc.transcript_key.v1`。已获准恢复该段 DEK 的主人可按相同 Context、AAD 与 STREAM 规则解密，毋须恢复通话 MLS 私态。

此单文件绑定固定原 Start epoch。producer 观察到经验证的 epoch／捕获资格变化时 MUST 停止向原段采集；不得合成未授权 Stop Event。 已认证的新 epoch frame-key 安装／新 epoch 媒体帧交付，MUST 先在同一真实本地 writer fence 停写旧 Start key_ref／K_e 段，再允许新 epoch 明文进入捕获管线；异步通知 recording job 稍后暂停不足以满足此要求。codec 本身不证明 adapter 已执行该 fence。通过既有授权 Stop 及新 recording_id／新 Start／新 key_ref 才能续段，原二次确认不得被跳过。旧段可以在后继 epoch 才发布 ready，但不得改用新 key_ref。即使最终才加密单文件，旧 epoch key 持有者仍可解原 K 加密的全部内容；不能声称一个 K 跨成员变更保护后续新 epoch 内容。缺原合法 key／checkpoint 时保持不可解密，不借 Welcome、Recovery 或当前 metadata 授予历史密钥。

#### 5.3.1.1 指派媒体服务的单段密钥交付（normative）

服务端录制和转写按[协议时间总表](../conformance/scalability-constraints.md)判定。控制、停止、封存上传与 Ready 交付的实时交互适用 `ak.time_tolerance.media_interaction.v1`。原件 Event 的提交适用 `ak.time_tolerance.capture_event.v1`，仅限制未来超前，不能把实时交互的过去年龄限制用于历史原件。

启动和单段 DEK 交接分别适用 `ak.time_tolerance.capture_start.v1` 和 `ak.time_tolerance.capture_dek.v1`。交付期限以原 Start 的 `commit.committed_at` 为起点，必须为正且不得超出该场景上限和各授权截止。接收端在实际启动或接收本段密钥时 MUST 确认本机时间严格早于该期限，并复核本段当前授权、撤销、指派和各自的密钥交付资格。恰好到期即拒绝，重试不续期。无接收端挑战起点，不能从票面跨度推断实际传输时长。交付时限不替代后续使用时的授权与密钥有效期。

仅普通 Collaboration Realm 的 `media_service` 捕获生产者分支适用。发端 MUST 是仍获准持有原 Start 所绑定、已接纳的通话专属 MLS 获胜组状态的端点，持有状态不得仅由自报证明；接收端 MUST 是原 Start 指派且在交付时仍获准的精确 Service。发收两端 MUST 认证对方，使用部署绑定内部的保密、完整性保护通道；逐次核对原 Start Event／Commit、完整捕获作用域与通话、段号、`capture_kind`、focus、Service、原样 `key_ref` 与对应 epoch。交付前必须取得仍有效的权威依据，确认本段仍为原 pending 段且当前生产资格、策略、父域撤权及通话 MLS 轴符合[媒体绑定 §8.2](./media-service-binding.md#82-治理绑定normative)。Direct、Sidecar、无精确指派或未获准解密均不得使用该交付。

发端仅按 §5.3.1 中本用途的 label 与服务分支完整 canonical Context 导出恰好 32 bytes 的单段 DEK。受保护的交付 MUST 将双方身份、上述精确段绑定及其有效期限与 DEK 整体绑定；期限不得超出相关授权窗口。收端在接受和使用前重核上述绑定、当前资格及期限；不能确认则拒绝，不交付或使用替代密钥。不得交付 frame key、MLS 私态、可重用 exporter 或任意 label/context 请求能力。密钥不得进入日志、遥测、公开 Event／Blob 元数据或转给非指派服务；仅在本段获准使用期间秘密保管，结束后销毁。

开段、换 Epoch 和每次交付前，发端 MUST 在现有活跃同步连接的连续已验水位上核对 G 原签策略与 `ak.call.recording.start` 的提交、捕获服务、段和 Epoch。旧原签不能覆盖更晚提交。有效期内以既有同步连接处理停段、失权和换代，不增加周期性续签请求。

断连、同步缺口或无法确认该水位时，发端 MUST 同时关闭录制专用媒体发送与密钥交付，清除该分支的待发、重传和编码缓冲。发送线程实际写出前须排除暂停前已出队的旧任务。暂停期间不得积压或补送录制数据，不影响独立获准的会议媒体。重连后先追平并重验，仍是有效的原段、服务和 Epoch 才能从新采样恢复，否则按已接纳的新状态停段或重新开段。正常封存期限只允许处理停段前已合法取得的数据；已知撤权优先，转移不得重置期限。

首次交付必须发生在原段仍获准采集时。重试仅在同一有效窗口和相同的原始绑定下幂等重交原 DEK，不重新派生为另一段、不延长窗口，也不复活旧资格。任一项失配、过期、撤权或授权截点变化后不得首次交付或重交；已合法取得的原密钥仅可在 §5 的独立终结条件允许时用于封存已经合法采集的原段，不得继续捕获或用于新段。交付本身不授予 Blob 上传、读取、采集或 Ready 发布权限，不替代原 Start、原生产者签名、原授权持续有效和现行发布准入。该 DEK 不能用于解密 SFrame；播放、解码或向 Egress 提供明文仍需独立满足现行媒体授权。不得把入会令牌、已有 frame key 交付授权、生产者签名密钥或仅有 TLS 当作本段 DEK 交付授权。

持钥端必须使用 RFC 9180 Base 模式，以 X25519、HKDF-SHA256 和 ChaCha20-Poly1305 封装单段密钥，收件公钥仅取当前指派服务已验证的 `keyAgreement` 方法。`info` 为 `ak.rtc_capture_dek_handoff.v1` 的 UTF-8 字节。AAD 仅取 `{service_id, recipient_key_id, capture_kind, scope_ref, call_id, focus_handle, recording_id, start_event_id, start_commit_id, policy_revision, mls_epoch}` 的 JCS 字节。`recipient_key_id` 为方法 DID URL，`mls_epoch` 为 uint64 规范十进制字符串，策略修订沿用原正整数。封装结果为 32 字节 `enc` 与 48 字节 AEAD 密文顺序拼接的无填充 base64url。交付签名必须覆盖上述绑定、封装结果、发端身份与原有效期限。双方从已验证的原件独立复算，禁止依赖未认证的 AAD。Cadra 按 `(call_id, capture_kind, recording_id, mls_epoch)` 幂等接收，异绑定或异钥拒绝。仅在验签、时效、当前同步水位、原 Start 与服务资格全部通过后才能启用采集。

本节不定义新的公开 wire、路由、签名域或 grant；部署无法证明上述内部交付成立时不得启用由服务生成的捕获；其他既有捕获路径不受影响。

#### 5.3.2 唯一形状与字节

端侧及获派服务须在密文生成后写入原签 Ready 产物的 `encryption.key_commitment`。录制域为 `ak.call.recording.key_commitment.v1`，转写域为 `ak.call.transcript.key_commitment.v1`。依次拼接 UTF8(域 + LF)、原 encryption.context 的 RFC 8785 JCS 字节和原始 32 字节段钥，取 SHA-256，输出 `sha256:` 加小写十六进制。STREAM AAD 与 HPKE info 不追加结果。治理站不取段钥，须核结构、授权、Blob 和上传与 Ready 完整原件一致性。承诺不授予访问权或替代生产者授权。

`artifact.encryption` MUST 恰含 `encryption_algorithm`、`exporter_label`、`context`、`key_ref`、`key_commitment`、`nonce_prefix`、`segment_bytes`。算法固定；录制的 label 与 Context 依 §5，转写依 §5.1，二者不得互换。`nonce_prefix` 是 canonical base64url-no-pad 的恰好 19 octets，production MUST 取 CSPRNG。`segment_bytes=L` 显式声明并沿既有 STREAM 的 1KiB–8MiB、段数 2^20 及 u32 index 上限；不存在 encryption_profile、plaintext_size、segment_count、ciphertext_digest 或 content_digest wire 镜像。普通 Blob storage 的独立 classification 仍为 `{encryption_profile:"ak.blob.stream_aead.v1"}`，上传授权不变。

Blob 的 exact stored bytes 是各段 `ciphertext || 16-octet tag` 按顺序直接拼接，不嵌新的 header／framing。除最后一段外明文长度恰 L，最后为 1..L；空文件为唯一一个 0-byte 明文末段。nonce 严格是 `nonce_prefix[19] || u32_be(segment_index) || last_segment_flag`，flag 为单字节 0x00／0x01。每段从 0 连续编号，既有 STREAM 的 nonce、AEAD 和拼接算法不变。

artifact.size_bytes 是包含所有 tag 的完整 stored ciphertext octet 数 B，必须等于真实 Blob 长度；不是明文长度。接收方必须用 checked arithmetic 计算 `N=max(1,ceil(B/(L+16)))`、`P=B-16N`，并回验 `N=max(1,ceil(P/L))` 及全部上限。B 必须至少 16；P 不得负，P=0 只允许 N=1，其它末段必须 1..L；不允许额外空尾段。ceil 必须用商／余数或受检等价计算，不能先溢出 B+L+15。因为 `(N-1)L<P<=NL` 蕴含 `(N-1)(L+16)<B<=N(L+16)`，反解唯一；不满足逆式的长度间隙必须拒绝。内存／offset／下载预算在分配前按既有 limits 核对，不 wrap 或 saturate。

#### 5.3.3 独立在线 AAD

每段 AAD MUST 恰为下列 closed object 的 RFC 8785 JCS UTF-8 bytes，无换行／BOM；index 是 uint，flag 是数值 0／1，由段位置计算，不接受 caller 副本：

```text
{encryption_algorithm, exporter_label, context, key_ref,
 nonce_prefix, segment_bytes, media_type,
 segment_index, last_segment_flag}
```

前七项来自完整已认证 artifact 及其原 Start；`media_type` 为媒体格式，Blob transport 仍为 application/octet-stream。AAD MUST NOT 携 BlobRef／内嵌 digest、B／P／N、created_at、retention 或 deletion_audit。这里的 key 与 AAD 属于 RTC，不得构造假的 EncryptedAttachment 来借附件编码。

总长不入 AAD 允许未知总时长时在线加密：producer 至多保留最后一段，看到后继才把前段标 non-last；Stop 时将保留段标 last，精确 L 倍数不加空尾。不得因后续长度改变而重算已有 tag 或迫使 backend 持久化明文。接收方从 signed B 反解 N／P，严格按序与边界重建 nonce／AAD：截断会把旧 non-last nonce 的 flag 改成 last，追加会反向改变原 last；两者 tag 均失败。重排／重复受 index 约束。signed B／真实长度与完整 BlobRef 继续独立承诺整体，删去总长 AAD 不允许忽略任一校验。

#### 5.3.4 重试、崩溃与接收

同一 frozen attempt 的 exact retry MUST 重发同 ciphertext／BlobRef／key_ref／prefix／L，不重新加密。源 bytes、MIME、L、key source 或加密尝试改变时 MUST 取 fresh prefix；同 K 下不同 object／attempt 不得复用 prefix。同 Start 内恢复只复用已耐久冻结的 exact bytes；若不确定某段是否已输出，必须放弃该未发布尝试并取 fresh prefix，不能用旧 nonce 编码可能变化的输入。producer 并发所有权与恢复必须用真实持久原语，不以进程 mutex 或 caller bool 代替。发现 prefix 重复必须重抽；CSPRNG 不得被宣称数学上绝无碰撞。

达到既有段数／资源上限或 epoch 变化时停止采集，禁止 index wrap 或 random fallback。已 accepted ready 的 response loss 不授权改 Blob／Context 或另造 artifact。新 key_ref 不授读取、删除或密钥披露权限；原 Start 一次性 approval／quota、服务分支 ready 当前完整 Service 准入、Blob ACL、consent／retention／hold 门全部独立保持。

接收方先验完整 artifact／真实来源／当前读取资格，再解析获准的原 key state；核实际 B、参数、反解和每段 tag／顺序／末段／长度，最终核完整 BlobRef。流式可按既有 STREAM 合同暂消费已过 tag 的段，但最终持久化或标完整前必须整体 digest 通过；失败丢弃不完整结果，不推进完整 checkpoint。服务器不读 E2EE 明文，真实 producer 签名不是媒体真实性或密码学同意证明。

## 6. P2P→SFU 升级（normative）

通话可以 P2P 起步（`call_topology_kind="p2p"`），但当并发参与者人数 **> 2** 时 MUST 从 P2P 收敛到 SFU。

**并发升级收敛性（normative）**：分布式下各设备对"将达 3 人"的本地观测可能不同步，因而多台设备可能并发发起升级。这**不**产生 split-brain：升级 MUST 复用 [`media-service-binding.md` §5](./media-service-binding.md) 的 deterministic, no-vote focus 选举（由 oldest_membership 的 `foci_preferred[0]` 确定性选出 `session_focus`），且 `session_focus` 为 write-once（本文 §6 第 5 条 / §4.1，由 `call_focus` 的 `commit-ordered projection` CAS precondition 表达），任意子集设备并发发起的升级最终都被同一 `session_focus` 值吸收——首个被接受的 CAS 写入定锚，其余并发 CAS 收敛到同值或以 `session_focus_already_committed` 失败。因此并发升级收敛到同一 SFU focus，不依赖各设备观测同步，也不引入投票或 leader 选举。

触发与协商规则:

1. 一对一默认使用 P2P。第三人加入时有合格焦点则按本节升级。没有 SFU 时三至四人可用 mesh，超出能力不得加入。
2. **focus 协商**:升级 MUST 复用 [`media-service-binding.md` §5](./media-service-binding.md) 的 deterministic, no-vote focus 选举——由 oldest_membership 的 `foci_preferred[0]` 选出 `session_focus` 并写入首个携带 `focus={call_topology_kind:"sfu",session_focus}` 的 `ak.call.state`。升级**不**引入新的投票或 leader 选举路径。
3. 确定 session_focus 后各腿兑换凭证并更新权威名册，再提交通话 MLS Commit 推进 epoch。仅在新周期用 focus 上下文派生密钥并以 `focus_join` 迁移，禁止同周期混用两种拓扑的密钥。
4. **`call_topology_kind` 写入**:升级落定后，下一条 `ak.call.state` 的 `focus.call_topology_kind` MUST 写 `sfu`,且一旦 `session_focus` committed 即不可在本生命周期内回退到 `p2p`(回退 P2P 需新 call)。
5. **单调性**:`session_focus` 一经 committed 即 write-once——由 `call_focus` 的 CAS precondition 强制，改写 MUST 以 `session_focus_already_committed` 失败(见 §4.1);升级到 SFU 后人数回落到 2 人 MUST NOT 自动降级回 P2P。
6. **升级失败 / 迁移中断（normative）**:升级编排可能在三处失败——focus 不可达(选举出的 `session_focus` 无法建立媒体)、某设备 `focus_join` 中途失败、原 P2P leg 已拆除但 SFU leg 未建成的部分迁移态。处置规则:
   - **focus 不可达且无可选 focus**：尚未提交 `session_focus` 时，发起方 MUST 保留尚未拆除的 P2P/mesh leg，并 SHOULD 按 §5.1 在新 accepted basis 上尝试剩余候选。候选耗尽，或已提交的 focus 确认不可达时，通话 MUST 提交 `state_transition={from:"active",to:"failed",failure_reason_code:"backend_unavailable"}`；不得换写已提交的 focus、回退到 P2P 或静默遗留悬挂状态。
   - **单设备 `focus_join` 失败**:不影响其它已迁移设备；该设备 SHOULD 重试 `focus_join`，持续失败则按本地策略以 `ak.call.signal{signal_kind=hangup}` 结束发送端 `(actor_id, endpoint)` 的 leg，不结束其他 endpoint 的 leg。仅退出 focus 使用 `focus_leave`。Signal 不推进共享状态，也不是治理站空 roster 的证据；已接纳 roster entry 仅可经既有受权 `roster_delta(operation=leave)` 清除。通话 `state` 不因单设备迁移失败而回退。
   - **迁移期间不得丢媒体**:在所有参与者完成 `focus_join` **之前**,原 leg MUST NOT 被拆除(§6 第 3 条);若实现因故已提前拆除且 SFU 未建成,MUST 视为升级失败并按上面第一条处置(重试 focus 或转 `failed`),MUST NOT 静默丢弃通话状态。
   - `session_focus` 一旦 committed 即 write-once:升级失败重试只能在 `session_focus` 尚未 committed 时切换候选 focus;已 committed 后 focus 不可达只能转 `failed` 并由用户新建通话(§6 第 4 条回退 P2P 需新 call 同理)。

## 7. 通话记录（normative）

协议不定义独立的通话摘要 Event。通话到达终态后的持久记录由 `call_state` 终态 head（`state`、`call_topology_kind` 等）与各捕获段 current state（`call_recording_artifact` / `call_transcript_artifact`）共同给出；客户端从这些 typed current 渲染通话记录，无需重放 ephemeral 信令。逐段捕获状态只读对应段的 capture typed current，不存在把多段折叠成单值的持久字段。

### Owned Agent 的成员资格联动

本面 MUST 执行 [Actor 的同切面失权规则](../models/actor.md)。有效通话名册立即排除失权 Agent 的所有活跃腿，撤销媒体转发与续接资格。主人资格变化经本域权威确认使 Agent 失权时，治理站对持久名册中每条受影响腿按失权离会规则分别原签 leave，不代签 Agent。私人 Sidecar 仅由 H 执行，来源项目失联不能证明永久失权。竞争或重启后须从持久名册重新核对原 join 实例和失权依据，逐笔更新 expected_commit_id，直至原实例移除或失权依据消失。仅最后清空的获胜提交启动计时，重放不续期，空名册不提前释放终态容量。
