---
title: Device Lifecycle
status: candidate
normative: true
stability: v1
updated: 2026-12-25
---

## 0. 规范语言

本文中的规范关键字（**MUST** / **SHOULD** / **MAY** 等）按 [conformance/normative-language.md](../conformance/normative-language.md) 解释；仅大写形式具规范约束力。

设备公钥与端点授权目录、跨站 peer 目录查询及受管设备委托见 [`device-key-directory.md`](./device-key-directory.md)；MLS KeyPackage 状态机与跨站原子领取见 [`mls-keypackage-claim.md`](./mls-keypackage-claim.md)；to-device 消息、信任 checkpoint、本地缓存与备份接口及 PCR 设备恢复见 [`device-trust-and-recovery.md`](./device-trust-and-recovery.md)。

## 1. Login & Authorization Boundaries

Human 的设备授权／撤销、pairing、session issue／refresh 与 current-device 查询以 accepted Human 创世绑定的账号 Station 为唯一 PCR 权威。原生认证 TCB 可按部署需要拆分，但 MUST 在原请求的同一授权截点验证当前设备与设备／事务终局，不能添加独立 Human governor 路由或把远端 verdict 当成本地授权。合法同 Station key／endpoint／部署更新不推进治理任期；完整来源与交接拒绝合同见 [`authority-commit-log.md` §8.1](../sync/authority-commit-log.md#81-pcr-治理归属与交接资格normative)。

去中心化协议摒弃了传统的账号+密码中心化认证模式，身份的本质是持有私钥。Arkret 把以下三件事分开处理：

- **登录因子验证**：Auth Server 验证 password、passkey、OIDC、SSO 或 recovery factor，只能产出 sender-constrained handoff/session、触发 identity-root recovery，或请求已有 accepted device 批准配对；它不能自行产生设备授权。
- **设备授权**：新设备成为长期有效设备，MUST 落成 `ak.device.authorize`、DID/key-log operation 或等价 signed event。只有这一步改变设备集合。
- **设备信任确认**：[`device-trust-and-recovery.md` §2.1](./device-trust-and-recovery.md#21-verification-checkpointnormative) 的 verification checkpoint 只记录“该 exact device key 与 `hpke_key` 已被本账号在环确认过”。取得 checkpoint 不得自动创建登录态、长期 device grant 或 Realm capability。

### 1.1 认证服务（Auth Server）验证什么

Arkret 可以部署 Auth Server（企业 SSO 场景下的部署形态为 Auth Gateway），但它不是协议身份根。它验证的是“某个登录会话是否可以被绑定到某个 DID principal / device”，而不是用用户名、密码、邮箱或 OIDC subject 直接定义主体所有权。

实现 MAY 支持以下登录因子：

- 用户名 + 密码，用于传统 service account 登录。
- Passkey / WebAuthn，用于强认证或无密码登录。
- OIDC / SSO，用于企业或组织管理账号。
- 已授权设备配对，用于普通多设备加入。
- Recovery key、门限恢复或受信恢复服务，用于全部设备丢失后的恢复。

认证成功后，Auth Server MUST 产出以下至少一种可验证绑定：

- `ak.session.grant`：把短期 `session_public_key` 委托给 DID principal / device。
- `ak.device.authorize`：把新设备公钥加入当前设备集合。
- 满足 `recovery_policy` 的 `recover` / key-log event。

`session_public_key` 不仅是会话身份标记，还是会话请求的 proof-of-possession 出示密钥：日常受保护请求 MUST 使用 grant + RFC 9449 DPoP proof；高安全 profile 在此基础上追加 RFC 9421 HTTP Message Signature，使会话出示与该 key 绑定，仅截获 `ak.session.grant` 不足以重放。行使该 key 出示的具体形态、覆盖的 components 与 replay window 见 [`../sync/api-conventions.md` §3.2](../sync/api-conventions.md) 与 [`../sync/service-http-binding.md` §8](../sync/service-http-binding.md)；高安全 deployment profile 下该 PoP 出示对所有受保护 `ak.self.*` operation 升为 MUST。

资源服务器验证的是 session grant、device authorization、DID proof、capability 和 Realm policy，而不是“用户刚刚输入了正确密码”。密码、SSO session 和 service account id 都不能直接作为 `actor_id`、event sender 或 capability subject。

服务账号密码重置只改变服务账号登录凭据；除非同时存在有效 DID 控制证明或 recovery policy 事件，否则不得自动授予 DID 控制权、不得签发长期 device grant、不得访问 E2EE 密钥备份。

### 1.2 登录、设备授权与设备验证的边界

登录因子验证、设备授权与设备信任确认的三项边界以 §1 的列表为唯一规范来源。
“新设备登录”的推荐实现是：新设备先本地生成 device key，使用登录因子或已授权设备完成交互验证，再由当前有效授权方签发 `ak.device.authorize` 或短期 `ak.session.grant`。短期 Web/OIDC 登录可以只使用 `ak.session.grant`；需要 E2EE 历史、secret storage 或长期离线能力时，仍必须完成设备授权，并按 [`device-trust-and-recovery.md` §2.1](./device-trust-and-recovery.md#21-verification-checkpointnormative) 取得 verification checkpoint。


## 2. 多设备配对 (Device Pairing)

在 Arkret 中，用户的每个物理/逻辑设备都应该拥有本地独立生成的设备级密钥对 (Device Key)。
多设备登录的过程，本质上是“已授权设备将新设备加入身份控制网”的密码学授权过程。

### 2.1 配对流程 (无密码登录)
1. **新设备初始化**：用户在新手机或新电脑上打开应用，本地生成一组全新的 Ed25519 密钥对，按 §2.1.1 完成 单次创建，然后展示同一条 pending request 的三个**等价**入口：8 位人工短码、二维码 (QR Code) 与可复制的配对链接。三者 MUST 指向同一条 request；切换展示方式 MUST NOT 重建 key、request、target proof 或 code。
2. **主设备受理**：用户在任意一台已登录的已授权设备上发起配对，由 [`device-key-directory.md` §1.2.0](./device-key-directory.md#120-用户锚定的端点授权uaanormative) 允许的零级或一级人类设备扫码、输入 8 位短码或粘贴链接；三条入口 MUST 解析到同一份 pairing transcript、同一份目标设备持有证明与同一个批准动作，MUST NOT 形成三套协议或产生强弱不等的授权分支。
3. **密码学授权**：
   - 主设备验证 pairing challenge 且用户完成显式确认后，签发完整 `ak.device.authorize` Event Initial Submission、符合 DID method 的 key-log operation，或触发 recovery policy 允许的设备授权流程。
   - DID Document SHOULD 只承载身份控制密钥和服务发现入口。普通设备列表、设备信任状态、吊销状态和算法更新 SHOULD 由 `ak.device.*` 事件、device key log 或受控 device registry 表达；只有 DID method 本身要求时，才把设备 verification method 写入 DID Document。
   - 短期浏览器或临时执行环境 MAY 只拿到 `ak.session.grant`，但它不改变长期设备集合，也不得访问 E2EE 历史密钥，除非另有有效设备授权和密钥共享流程。
4. **状态下发**：主设备通过点对点信道或安全的 Station sync surface，将必要的工作区快照、加密会话历史（通过 MLS Welcome / Commit 把新设备加入合适的 group）同步给新设备。
5. **事件广播**：主设备向 principal control stream 广播自己原始签署的 `ak.device.authorize` Event Initial Submission；若封装为 Event Envelope，其 `realm_id` 是目标 principal 的 `principal_control_realm_id`。`pair_device` 请求 MUST 携带该 exact submission；payload 是 commit 阶段 `hpke_key` 与新设备 exact `device_signature` 的唯一 wire source，request 顶层不得复制二者。Account Authority / Station MUST 走普通 Event admission、复算 payload / envelope digest并验证当前设备 proof 与 candidate possession proof（`accepted_device` 分支的 possession domain 与签名对象见 §5.2.2），MUST NOT 代铸 Event、替换 payload 字段或直接写 device-list projection。新设备获得的能力由该 accepted Event、session grant、Realm capability 和 policy 共同限制，不是自动获得 principal 的全部权限。

#### 2.1.1 认证创建短链与 resolve（server-mediated，normative）

§2.1 步骤 1 的“临时连接信息”MAY 经 Station 的公开入口以短句柄承载，而非把设备公钥与配对材料整包放进二维码。公开入口不等于状态 owner：pending、abuse、未完成接纳 intent 与 terminal outcome 只有一份 durable state。采用该短链形态时 MUST 满足以下约束；它只改变“配对材料如何到达主设备”这一传输层，不改变 §2.1 步骤 3 的授权模型。

只有获得可配对 Bound AccountHandoff 且能出示匹配 DPoP 的候选设备才可创建请求。不存在未绑定账号的公开写入阶段。

实现 `resolve` 与 `status` 两项只读 open operation 的 Station MUST 在自己的 role-scoped `ServiceDescribe.supported_operation_bundles` 宣告已登记的 `ak.operation_bundle.station.device_pairing_handoff_read.v1`；未宣告该 bundle 的 Station MUST NOT 挂载或接受这两项 canonical HTTP binding。client-visible owner 固定为承载 `station_base_url` 与 `/_arkret/open/device-pairings/*` 的 Station origin。创建与短码认领是认证面，属于 `gate_audience_uri` 指向的 Account Authority，由实际承载 gate 路由的 Station 角色 endpoint 显式宣告 `ak.operation_bundle.station.account_gate_pairing.v1`，不进入上述 open 只读 bundle；未挂载 gate 路由的 Station endpoint 不得代为宣告。Account Authority 分离部署时仍负责 `gate_audience_uri` 指向的授权与原子回填边界，但它是该 Station 的后端 authority，不得在另一个 origin 重复宣告或挂载这组只读 open operation；只有 Account Authority 与 Station 合并为同一 client-visible Station origin 时才由同一 origin 同时承载 open 只读面与 gate。AA 与 Station 仅经允许的网络接口交互并维护唯一权威账本，禁止两边自建独立可写副本。客户端 MUST 从 Station describe 展开此 bundle 判断 handoff 可用性，并从 `authentication_metadata.account_authority` 定位 gate 与三项认证操作，不得把两个 origin 都当作 handoff authority。

Station TCB 内部 MAY 共库，也 MAY 拆进程或拆库；内部函数、RPC、journal 与 outbox 不构成 canonical operation。
无论部署方式，public request/outcome 都必须使用登记的 closed DTO，且 pairing 业务状态只有一份权威账本。
同一创建操作在完整账号、holder 与操作分区内以 `Idempotency-Key` 和规范请求摘要查重。重试先核当前身份，精确重放原结果，不得
铸出第二条 pending 记录。public `resolve/status` 是只读面；内部不可用统一映射 `temporarily_unavailable`，未知、
credential mismatch 与不可用 state 仍统一 `not_found`。`resolve` 返回的 `bootstrap.station_base_url` 始终是
已受信 Station 对外 HTTP JSON base（保留完整挂载路径，拼接时只保留一个分隔斜杠）。短链、resolve 与 code claim MUST 使用同一 base；gate 创建/code claim 指向 `gate_audience_uri` 对应的 Account Authority gate base。origin 只校验来源，不能区分同一主机的不同挂载。不得从 gate、私有地址或待验短链反推 Station。

1. 候选设备先通过 `ak.gate.account.read.onboarding.v1`（`binding.state == "bound"` 分支携带空委托世代前缀 `current_endpoint_auth_bundle`）从 `principal_id`（SCID）离线验证本账号当前真实 `device_generation`，按 UTF-8 字节序预先排序并去重 `algorithms`，再通过 `ak.gate.account.device_pairing.command.create.v1`（`POST /_arkret/gate/account/device-pairings`）只提交闭合的 `{target_proof, candidate_pop, display_name?, device_metadata?}`。其中包含 §5.2.2 的 `target_proof`（不含 `device_generation`）以及 UAA 候选持钥证明 `candidate_pop`（签署 `{account_id, device_generation, endpoint_subject, candidate_issued_at}`，含 `device_generation`）。Account Authority 直接对收到的原件验签（**严禁在验签前改写或重排 `algorithms`**），核对账号、gate audience、DPoP、时间、两份签名及全部共有字段（`account_id`、`device_id`、`device_public_key_did` 解码公钥、`hpke_key`、`algorithms`），并单独将 `candidate_pop.device_generation` 与权威账号当前世代核对相等，任何不一致零写入。同键异文拒绝 duplicate_conflict。对同一目标签名及 nonce 的重放，换键也不得重新分配或延长原时窗。
   核对双证明后，AA 从 `candidate_pop.endpoint_subject` 派生配对专用的闭合四字段 `new_device_public_key = {kty: "OKP", device_id: endpoint_subject.device_id, algorithm: "Ed25519", key: endpoint_subject.signing_key}`。签名公钥解码为 32 字节 Ed25519 公钥，必须与 `target_proof.device_public_key_did` 的解码值相同。`client_nonce` 唯一取自 `target_proof.client_nonce`。人类可读设备名仅用顶层 `display_name`，`device_metadata` 闭合为 `{platform?, app_id?, app_version?}`。缺省元数据在挑战中为 `null`，与显式空对象 `{}` 不同。

2. **原子创建**。首次成功响应隐含初始状态，不返回 `state`。同键精确重放只回放原响应，禁止重置已认领、授权或过期的账本状态。AA 锁内冻结身份、请求体、持有者、`target_proof`、`candidate_pop` 与单次创建结果，生成不可预测请求号、唯一可用八字符短码、server_nonce 和 expires_at，直接进入 `ready_for_claim`（`device_pairing_state` 封闭三态 `ready_for_claim | authorized | expired`，不存在 `propose`／`confirm` 或 `candidate_pending`／`candidate_signed` 中间态）。同账号只能有一条未认领的可认领请求，只有成功提交时才把其他未认领记录置为 expired。已认领未决、已授权及终态记录均不可覆盖。认领与替换必须在同一串行顺序下比较状态；锁内冻结认领者，后续仅同一认领者可继续。公开或同账号认证 resolve 均只读预览、不构成认领。
3. **短链承载**：创建成功后，新设备用同一份已签 `device_pairing_target_proof`（它已在第 1 条生成，本条不另签第二份）承载二维码 `{station_base_url}/_arkret/open/device-pairings/resolve#token=<token>&proof=<proof>`。`token = base64url_nopad(canonical_json({"r": device_pairing_request_id, "c": pairing_code}))`，`proof = base64url_nopad(canonical_json(device_pairing_target_proof))`。两者 MUST 仅位于 URL fragment 或请求 body，不得进入 path/query、访问日志或分析事件。二维码与链接 MAY 内含完整 target proof 以支持无需再次向服务端取回的路径，但它必须与第 2 条 创建 附着的那一份 **byte-equivalent**；出现差异 MUST fail closed。target proof MUST NOT 上传到匿名 resolve 请求面。二维码容量不足时 SHOULD 缩短可选 metadata，不能改为匿名服务端中转 proof。
4. **resolve 双认证分支与人工确认**：`POST /_arkret/open/device-pairings/resolve`（`ak.open.device_pairing.read.resolve.v1`）是只读预览面（`device_pairing_resolve_response_body`），不认领、不修改状态：匿名调用只返回公开 `device_pairing_bootstrap`（零 `AccountId` 或证明披露）；当调用方是同一 exact `AccountId` 当前活跃 的已认证人类设备时，一次返回闭合三元组 `{bootstrap, target_proof, candidate_pop}` 供批准设备离线扫码制证。只有没有未完成接纳 intent 的 `ready_for_claim` 记录可被 resolve。批准设备从 bootstrap 重建 challenge digest，直接按原件验证 `target_proof` 与 `candidate_pop`（严禁重排 `algorithms`）：`device_id` 必须等于冻结的 `new_device_public_key.device_id`；`device_public_key_did` 必须解码成冻结的 `signing_key`；共有字段与当前 `device_generation` 全部一致。bootstrap MUST NOT 携带 proof、HPKE 或 algorithms 镜像。UI MUST 展示账号、设备 metadata 与完整 pairing code，并要求用户显式确认；device/key fingerprint、`device_id` 与 `gate_audience_uri` MUST 继续参与机器校验，MAY 放入可展开的高级区域，MUST NOT 成为普通用户完成日常配对的必读材料。metadata 的权威只来自已重算并被 proof 承诺的 challenge。批准设备从已验双证明复制材料构造并签署 `EndpointCapabilityCert` 与完整 `ak.device.authorize`，不得采信服务器或 UI 自报替代材料。
5. **认证短码认领（code claim，normative）**：无摄像头或不便搬运长链接时，已授权设备改经 body-only `POST /_arkret/gate/account/device-pairings/claim-code`（`ak.gate.account.device_pairing.command.claim_code.v1`）**只提交规范化后的 8 位 code**取回同一份请求。服务端 MUST 在下列条件**全部**满足时才返回 `{bootstrap, target_proof, candidate_pop}`：调用方是某个 exact `AccountId` 当前 accepted 的设备；code 命中唯一的未过期、没有未完成接纳 intent 的 `ready_for_claim` 且未消费请求；`target_proof` 与 `candidate_pop` 绑定的 `account_id`、`gate_audience_uri` 及 `device_generation` 与调用方当前账号状态完全相同；双证明、冻结的 key、`device_pairing_request_id`、`pairing_code` 与 transcript digest 全部一致。响应体固定为闭合三字段 `{bootstrap, target_proof, candidate_pop}`（不在顶层重复 `device_pairing_request_id`，消费方唯一从 `bootstrap.device_pairing_request_id` 读取，并 MUST 核对 `bootstrap.pairing_code` 等于用户输入的规范化短码），MUST NOT 包含任何私钥、session credential、recovery material 或该账号内其它设备的信息。分离部署时客户端配置 `gate_account_base_url` 保留路径前缀，`bootstrap.station_base_url` 始终为上述 client-visible Station HTTP JSON base。接收端 MUST 与原绑定 Station 完整 base 比对。认领只取回并排他保留该请求给认领者、**不产生任何授权**；最终仍必须由同一批准设备显式调用 `approve.v1`（携带对应的 `claim_request_id`）并签署 `ak.device.authorize`。code MUST 只出现在请求 body 或 URL fragment，不得进入 path/query、访问日志或分析事件；服务端 MUST 对 caller device、`AccountId` 与本服务分层限速，并按第 9 条执行 exact request 的十次失败预算。取回后的人工确认与第 4 条相同：通过输入短码进入时，输入动作本身已完成短码比对，review 仍 MUST 展示该短码。

   客户端发送 `claim_code.v1` 前在当前授权实例下持久化 `claim_request_id`，通过唯一 `Idempotency-Key` 请求头发送。服务端先验调用方当前活跃设备授权资格，再按 `(account_id, approving_device_id, claim_request_id)` 串行查认领最小去重账本，仅首次未命中时才可按 `pairing_code` 定位。**最小成功去重键独立保留至该批准设备的当前授权实例（`device_authorize_event_id`）失效或撤销为止**：完整证明材料与 8 位短码仍按原配对 TTL／墓碑周期清理，但即使原配对记录与短码墓碑已清理且同一 8 位短码已被后续新请求复用，迟到重发的旧 `claim_request_id` 必先命中该最小去重记录并直接返回不可恢复（`404 not_found`），绝不回退按码查询误认领新记录；而新 `claim_request_id` 正常认领新记录。原配对记录仍未过期且处该设备已认领态时，同键同体原样返回冻结三元组（不重耗码、不延寿、不计 10 次失败预算）；异体返回 `409 duplicate_conflict`；异设备返回 `404 not_found`。批准设备授权实例失效后直接拒绝旧资格，客户端严禁将旧重试队列转交新授权实例。


   Station TCB MUST 在 pending lookup 前用 current accepted device projection 验证调用方资格。`revoked`、authority/generation mismatch 或内部 current-device 判定不可用全部 fail closed；未知 code 仍不建计数行。只有已定位真实 retained record 后出现 account / audience / proof / 冻结的 material / usable-state mismatch，才按第 9 条计数；这些失败继续统一为 `not_found`。current-device 判定只裁决 caller eligibility，不读取 pairing record、不返回 bootstrap，也不产生授权。
6. **唯一 PCR 授权提交点、三断点恢复与 exact replay**：`ak.gate.account.device_pairing.command.approve.v1` 请求体闭合为 `{device_pairing_request_id, pairing_code, authorize_event, claim_request_id?}`（短码路径另带绑定获胜 `claim_code.v1` 幂等键的 `claim_request_id`，扫码直批路径省略并在未替换 `ready_for_claim` 上原子认领并办结；请求被替换后旧扫码确认必拒，不得套入新请求）。Account Authority 首次接纳必须从该 id 的未过期 `ready_for_claim`（或同一认领者持有的已认领）冻结记录重建 challenge digest，与 authorize payload 的 `pairing_challenge_transcript_digest` 比较，再对照冻结的 `target_proof`（无 `device_generation`）与 `candidate_pop`（含 `device_generation`）、`EndpointCapabilityCert` 候选投影、当前世代及批准链（先按 [`device-key-directory.md` §1.2.0](./device-key-directory.md#120-用户锚定的端点授权uaanormative) 核即签或排期起点，且 `accepted_at < min(candidate_issued_at + 900000ms, parent_cert.expires_at?, cert.expires_at, flow_request_expires_at?)`）复核并要求原签名 **byte-equivalent**。pending 记录的 code/key 必须匹配；签名绑定的 `account_id` 必须等于批准方自己的完整 `AccountId`；批准方必须仍是该 exact AccountId 当前世代的 current accepted device。已取代或 terminal `expired` 的记录与不存在的记录统一 `not_found`。ledger 以 `(device_pairing_request_id, approving AccountId, approving device_id)` 定位；同一 holder 的相同 canonical 请求即使超期仍精确恢复原结果，同 key 异 canonical digest 或异 holder 以 `duplicate_conflict` 零写拒绝。

   Station TCB MUST 使一次成功接纳的外部结果原子包含：逐字节未改写的 `ak.device.authorize` Event、该 Event 的唯一 StreamCommit、pending/code 单次消费、`authorized` 状态与 byte-identical `account_device_pair_response_body`。唯一授权终局以 owning Station 的 **PCR 授权提交账本**为唯一提交点（提交点按同一顺序重验期限、撤权与当前世代）。跨进程三处中断点（① 意图冻结后、PCR 提交前；② PCR 提交后、AA 终态回填前；③ 回填保存后、HTTP 回包前）重启或与并发批准交错时：未决期对外统一返回 `temporarily_unavailable`；恢复时先查 PCR 提交点是否已有对应提交——无提交才重核当前权限、有效期与原绑定续办，已提交未回填则从原提交补齐回填再向有权调用者返回原字节，已回填丢包则直接重放同一结果，至多产生 `1` 条 `ak.device.authorize` 与 `1` 条 `StreamCommit`，零新增公开协调协议。成功结果不得因 TTL cleanup、失败预算或后来创建被改写。目标设备仍可经匿名 body-only status `{device_pairing_request_id,pairing_code}` 观察既有 public 状态，并执行 §5.4.1。

   唯一授权终局以 owning Station 的 PCR 授权提交账本为准。批准意图已冻结但提交前中断时，先查原意图是否已有对应提交；没有提交才按当前权限、有效期和原绑定重核后续办。已提交但结果未保存时从原提交恢复结果；已保存而应答丢失时返回同一结果。恢复不得另造授权、重复追加或将本地超时当成未提交。三处中断重启并与并发批准交错后，同一配对至多产生一次授权提交。

   共库、拆进程与拆库部署 MAY 分别使用事务、journal、outbox 或私有 RPC 实现上述不变量。Account Authority 与 owning Station 之间不存在 canonical self-call、canonical 中间态或 canonical coordination receipt；任何私有恢复状态都不得出现在 schema、fixture、operation registry、错误映射或 conformance requirement 中。

7. **防枚举**。查不到记录、材料不符、状态不允许或其他认领者持有均对读取方返回 `not_found`。不得披露另一个账号、目标、锁定次数或原始密钥。
8. **有界与清理（normative）**：免认证的 resolve 与 status 端点以及认证的创建 与 code claim 端点 MUST 限速；过期记录 MUST 对 `resolve`、`创建` 与 code claim fail closed，`status` 在凭证正确且记录尚处于有界清理保留期时返回 `expired`，清理后返回 `not_found`。成功批准、过期、被第 2 条取代或按第 9 条锁定后，该请求与其 code MUST 被单次消费，并保留有界 tombstone 以同时支持 exact retry 与阻止重放。已有未完成接纳 intent 的记录 MUST 保留足够恢复材料，普通 TTL cleanup 不得把提交结果不确定性当作过期。tombstone 保留期 MUST 至少覆盖该记录自己的 `expires_at`——被取代或锁定记录的 code 在原 TTL 结束前仍可能被重放，提前删除 tombstone 会让同一个 code 重新变成「未知」并可被再次铸出；保留期 MUST 有上界，SHOULD 在 `expires_at` 之后按同一清理周期删除。第 9 条的失败计数最晚 MUST 随该 tombstone 一起删除，MUST NOT 为保留计数而延长协议可见 TTL 或 tombstone 保留期。除未完成 intent 必须保留恢复材料外，过期记录 SHOULD 被定期清理，Server MUST NOT 无界保留。

9. **失败预算与原子锁定（normative）**：Account Authority MUST 为 gate 侧 pending record 维护服务私有的 abuse-control ledger；它的 key 精确为 `device_pairing_request_id`，计数上限固定为 10。该 ledger 不是 Event、current state、authorization、device-pairing success outcome 或客户端可见状态，任何响应都不得披露当前计数。caller device、`AccountId` 与服务级分层限速是独立的 transport abuse bucket，MUST NOT 替代或重置这份每请求失败预算。

   创建拒绝（含双证明字段失配）及定位真实记录前的认证或 Schema 失败不得计入十次预算。只有在 Account Authority 已用 `device_pairing_request_id`，或 code claim 的 exact `pairing_code`，定位到一条仍在本节有界保留期内且没有未完成接纳 intent 的真实 pending record 后，才可为该 request 计数。计数面封闭为 `ak.gate.account.device_pairing.command.claim_code.v1` 与 `ak.gate.account.device_pairing.command.approve.v1`：对已定位记录出现 code 不符、调用方 `AccountId` / handoff 绑定不符、transcript 或签名失败、proof 与 冻结的 材料不符，或者记录不处于该操作要求的可用状态时，计一次失败。接纳 intent 已开始后，任何 resolve/status/code-claim/pair retry 都不得增加预算；同 intent pair retry只恢复，异 intent直接 `duplicate_conflict`。未知 request id 不得创建计数行；code claim 只收到一个无法定位 exact request 的未知 / 错误 code 时也不得创建计数行。schema / JSON 解析失败、身份认证尚未完成、DPoP 或 transport rate limit 在定位 exact request 之前拒绝的调用同样不计入某条 pairing。

   已成功的创建、认领和接纳的精确重试不计数，已持久化成功结果不可被失败计数改写。响应形状及可观察时序不得泄露计数或是否触发锁定。

   第 1 至第 9 次计数不得改变 pending state。第 10 次计数 MUST 与 `ready_for_claim -> expired`、code 单次消费和第 8 条 tombstone 建立在**同一个 durable transaction**中线性化；并发失败不得丢计数或让第十次之后的调用读到仍可用的 pending record。该事务失败时计数与 pending state 必须一起回滚，MUST NOT 只写其中一边。此安全写入是对“拒绝路径零副作用”的唯一窄化：失败路径仍然必须零 Event、零授权、零 current state、零 success outcome 与零其它业务部分写入。

#### 2.1.2 Pairing challenge digest（normative）

challenge 本身不另签名；新设备只签 §5.2.2 的 `device_pairing_target_proof`。唯一输入由 冻结的 record 重建：

```text
new_device_pubkey_digest = "sha256:" || lowercase_hex(SHA256(JCS(new_device_public_key)))
device_metadata_digest = "sha256:" || lowercase_hex(SHA256(JCS({display_name: value_or_null, device_metadata: value_or_null})))
challenge_bytes = UTF8("ak.device_pairing.challenge.v1\n") || JCS({
  client_nonce, device_pairing_request_id, expires_at, gate_audience_uri,
  new_device_pubkey_digest, device_metadata_digest, pairing_code, server_nonce
})
pairing_challenge_transcript_digest = "sha256:" || lowercase_hex(SHA256(challenge_bytes))
```

`gate_audience_uri` 在上述 canonical transcript 中取同名 wire member 的逐字值。批准设备从 resolve bootstrap 重建，Account Authority 从自己的 持久创建记录 重建；均 MUST NOT 采信客户端自报 transcript。缺省 metadata/display_name 固定为 JSON null。两方均 MUST 比较 digest 后验证 target proof，而非只做非空检查或比较已缓存 signature。域、nonce、request id、code、expiry、key 与 metadata 任一改变均拒绝；过期 pending 不能接纳。没有 冻结的 request id 或 proof signature 的请求 MUST `schema_violation`。同一 pairing 的累计失败计数、十次边界、原子锁定与清理只按 §2.1.1 第 9 条执行；[`../sync/service-http-binding.md`](../sync/service-http-binding.md) 的 transport 绑定与限速规则不另定义 pairing state。

`AccountId` 不进入公开 challenge。匿名 resolve 不得披露账号。候选签名已绑定账号与 gate，批准端和权威站均须核对 §5.2.2 的精确输入。

唯一通路是 认证创建的 short-link：未认证目标不得使用 self to-device API；不登记第二种 challenge transcript。exact replay 先查 durable terminal outcome，首次接纳才检查 pending state。

#### 2.1.3 Pairing challenge 的 conformance 入口

`vector`: `ak.vector.device_pairing.challenge_transcript.v1`（向量说明见
[`../conformance/conformance-vectors.md` 23.10](../conformance/conformance-vectors.md)）。它覆盖
创建 到 gate 的单签名 round-trip 正例、同一 `new_device_public_key` canonical bytes 与 digest 全程不变，
以及坏 audience / 旧 pairing code / 跨 request 重放 / 过期 / 改 key / 坏签名 /
目标 device/key 不匹配 / 非 canonical transcript 域 / 公钥结构不符合 Schema /
创建漏签、错账号、错 holder、错受众、错 HPKE key、服务器挑战被替换、泄露关联账号及未授权设备提前调用 self 接口都必须有负例。

`vector`: `ak.vector.device_pairing.code_claim.v1`（向量说明见
[`../conformance/conformance-vectors.md` 23.10](../conformance/conformance-vectors.md)）。它覆盖
`create -> code claim -> pair_device` 的单次创建正例、8 位 code 在 live pending 窗口内唯一、
精确重试恢复原号、新请求仅替换同账号未认领记录、已认领请求保持原绑定、
原子取代（candidate key 相同与不同两组结果一致，已被接纳的记录不被回溯改写，exact retry 不二次取代），
以及错码 / 过期码 / 被取代的旧码 / 跨账号认领 / 创建未提交请求 /
已消费 code 一律返回同一 `not_found` 的统一失败。

`vector`: `ak.vector.device_pairing.accepted_device_attestation.v1`（向量说明见
[`../conformance/conformance-vectors.md` 23.10](../conformance/conformance-vectors.md)）。它覆盖
§5.2.2 attestation 的正例、attestation challenge digest 与本次 pairing 不匹配 /
`hpke_key` 与 `pair_device.hpke_key` 或 payload 不一致 / 两个 binding kind 的 transcript 互换
等负向量，以及 §5.4.1 装配前校验失败时目标设备 fail closed。

#### 2.1.4 Gate 落地与目标设备的结果观察（normative）

用户确认后的授权落地 MUST 发生在 `/_arkret/gate/account/*` 认证面，使用 `ak.gate.account.device_pairing.command.approve.v1`。批准设备提交冻结的 `device_pairing_request_id`、`pairing_code`、短码路径必填的 `claim_request_id`、自己 author 的完整 `ak.device.authorize`（内含双签完备的 `endpoint_capability_certificate`），以及自身 fresh device proof；从已验签 `device_pairing_target_proof` 取得的 `hpke_key` 与 `device_signature` 只写入该 authorize Event payload，不在 commit 顶层重复。gate MUST 首次接纳时从仍为 `ready_for_claim`（或同一认领者持有的已认领）冻结记录按 §2.1.2 独立重算 challenge digest，再按 §5.2.2 与 [`device-key-directory.md` §1.2.0](./device-key-directory.md#120-用户锚定的端点授权uaanormative) 同时核对冻结的 `target_proof`、`candidate_pop` 与证书双签，MUST NOT 接受无冻结 request 的替代 transcript，也不得只做逐字段相等比较。gate 与 status 返回的 `authorized_event_id` 在 wire 上固定为 `EventId` 字符串。新设备只通过 §2.1.1 status、后续 full `ak.self.account.stream.subscribe.v1` device list baseline，或重新通过 `ak.gate.account.session_grant.command.issue.v1` 取得 Standard grant 来观察授权结果；它 MUST 验证 durable device list，并在本地装配前完成 §5.4.1 的强制校验——包括显式核对所观察 `CommittedEventView::Full` 的原 Event 与 StreamCommit 内容地址、`event.event_id == commit.event_id == authorized_event_id` 以及 `commit.stream_ref == event.stream_ref == 本人 PCR`。

新设备的 MLS 建立只通过 [`device-trust-and-recovery.md` §2.2](./device-trust-and-recovery.md#22-新设备-mls-建立normative) 的独立 `MlsWelcomeDelivery`；账户级 secret-storage material 只通过 [`device-trust-and-recovery.md` §4](./device-trust-and-recovery.md#4-key-backup) 的端到端加密备份恢复，identity root / device private key 永不共享。

**pairing-originated verified checkpoint（normative）**：一次经本节落地成功的 accepted-device pairing 同时产生两个**正交**结果：lifecycle 上新设备取得 accepted `ak.device.authorize` 并成为 `active`；trust 上产生一条 `verification_source=pairing_code` 的 [`device-trust-and-recovery.md` §2.1](./device-trust-and-recovery.md#21-verification-checkpointnormative) verification checkpoint。它不是「验证成功自动变成授权」，而是同一次用户在环的配对 ceremony 同时提交了授权结果与信任证据。该 checkpoint 的建立条件是 [`device-trust-and-recovery.md` §2.1](./device-trust-and-recovery.md#21-verification-checkpointnormative) 的五项合取，其中带外确认由 §2.1.1 第 4 条的扫码 / 链接显式确认或第 5 条的输入短码满足，账号绑定由 §5.2.2 的签名 `account_id` 满足。accepted `ak.device.authorize` 与该 checkpoint MUST 在同一原子提交可见，或可从同一 accepted authorization 与已签 transcript 确定性重建；两者 MUST NOT 分叉。授权与信任此后仍是两个维度，各自按自己的规则撤销、过期与 fence。

### 2.2 设备吊销

账号设备按[单步吊销](../identity/security-transactions.md)取得 AA 单次批准并提交原签。H 原子写入终态并停止发放凭证，群治理站接收排除通知后按密钥访问修订执行 Remove 屏障。备份换钥失败不得撤销吊销。账号设备摘要只接受 account_id 主体，受管端点须按所属 Realm 的服务授权独立核验。

## 3. 企业单点登录 (SSO / OIDC Gateway)

企业通常强制要求使用 Okta、Google Workspace 等中心化身份提供商 (IdP) 进行认证。在不破坏去中心化端到端加密前提下，本协议引入 **Auth Gateway (认证网关)** 模式。

### 3.1 架构角色
- **Auth Gateway**：部署在企业内网或受控云端的高安全级别服务器。它通常是组织 DID 明确声明的 session grant issuer 或设备授权服务。只有在企业托管账号场景中，它才 MAY 按组织治理委托托管员工账号的高权限签发材料；对普通个人 DID，网关 SHOULD 只签发短期 session grant，不应托管用户 DID control/update key、device key 或 recovery key。v1 不定义独立 principal signing key。

### 3.2 登录时序

**持续时间预算**：登录／runtime Session 与单枚短期 SessionGrant 分离，起算与活动规则见 [constraint-schema §3.2](../authz/constraint-schema.md#32-持续时间限制)。轮换必须继承原 `session_chain_handle`、原会话起点与已确认活动事实；refresh、重连、重启不重置任何预算，refresh 本身不计业务活动。只有现有认证／issue 流程成功才能建立新 lineage，且不能重置父授权起点；已到期或终结的 lineage 不可恢复。示例 duration 不是部署默认值，正常无感换证不等于强制用户重登。

1. **浏览器会话初始化**：员工在浏览器打开 Web 端应用，本地生成临时会话密钥 `session_key`。
2. **OIDC 重定向**：浏览器跳转至企业 Okta 完成标准的 OAuth2 / OIDC 身份认证。
3. **认证交接**：按 identity/account-lifecycle §2.1.2 仅由 authentication-handoffs 兑换一次授权码。Account Authority 核验持有者绑定后按本地证据选择初始化、返回设备或显式恢复。返回设备必须验 AcceptedDevicePossessionProof、当前设备授权与原站撤销门。issuer 在唯一账本签发不透明 SessionGrant。不得从 OAuth claim、token 或 session_chain_handle 伪造设备，网关不得代签用户 Event。
4. **会话生效**：逐次按 sync/api-conventions §3 出示 DPoP 绑定的 grant 及新证明。高安全受保护 self 请求另验 RFC 9421。业务原签独立验证，无须逐次重复长期设备持有仪式。资源方仍核当前主体、撤权、权限、受众、origin 与重放。
5. **平滑过期**：session grant SHOULD 使用分钟到小时级 TTL，并支持即时撤销。

### 3.3 设备持有绑定与 grant 轮换（normative）

为在「会话凭据短期有效」与「设备会话可跨多日免重登」之间取得一致,session grant 采用 **grant-binding key 持有绑定 + 滚动轮换**模型:

- **持有绑定(cnf.jkt)**:签发 `ak.session.grant` 时,Auth Server MUST 要求客户端出示一个由其 **grant-binding key**(即 DPoP key,RFC 9449 DPoP 式持有证明)签名的 proof,并把该 key 的 RFC 7638 JWK 指纹写入 grant 的 `cnf.jkt`(RFC 7800 confirmation)。`cnf.jkt` 把 grant 绑定到「持有该私钥的会话/设备」,而非仅记一个 `device_id` 字符串。客户端签的是本次 holder/request proof；Auth Server 签的是自己的 credential，两者都不替代设备或 principal Event proof。
- **grant 直接出示、短期轮换**:Station 不铸第二个本地会话凭据；客户端以 `ak.session.grant` + DPoP 直接访问 `/_arkret/self/*`。grant 自身为分钟到小时级 TTL，客户端在 grant 临期时用**仍有效的 grant** 与同一 grant-binding key 轮换出新 grant。
- **轮换(rotation)**:grant 临近自身过期时，客户端用**同一 grant-binding key** 签 DPoP 持有证明，向 Auth Server 的 session-grant 轮换端点(见 [`../sync/service-http-binding.md` §2.3](../sync/service-http-binding.md))换出一张新 grant。Auth Server MUST 校验 proof 的 JWK 指纹等于旧 grant 的 `cnf.jkt`(证明持有同一 grant-binding 私钥)。稳定 request identity 是 `(predecessor_grant_id, refresh_request_digest)`；同一 issuer transaction MUST 创建保持 `cnf.jkt`、subject/scope/audience 与独立 `session_chain_handle` 的 successor，并把 predecessor 原子标为 `superseded`。exact replay 必须返回同一 successor；同 identity 异 canonical intent 必须 `duplicate_conflict` 且零状态变化。如此滚动使设备会话存活到天级，**直到设备被吊销、grant 链被吊销、或底层 `browser_session` 被终结(登出)**——三者任一即拒绝继续轮换(见 [`../identity/account-lifecycle.md` §4.1](../identity/account-lifecycle.md))。

Agent runtime 轮换沿用同一原子 successor／predecessor 规则，但其 endpoint 没有设备 ID，不能套用上段的人类设备吊销条件。
`AgentSessionGrantRefreshRequestBody` MUST 携带 完整 `agent_account_id`、已接受的
`agent_key_authorization_event_id` 与 `agent_session_refresh_proof`，MUST NOT 携带 `device_id` 或外层 `audience_id`。受众仅取自已签名的 `agent_session_refresh_proof.audience_id`，并须等于前序授权的受众。proof 的
`verification_method` 与前两者组成 predecessor `AgentRuntime` holder 的精确三元组。必须逐字验证 `agent_account_id == predecessor.account_id`、station_id 与原账号站及目标受众的关系和方法 bare DID 到 agent_account_id.principal_id 的投影。刷新 `request_canonical_digest`
覆盖 predecessor不透明凭据的ASCII字节摘要、该三元组及audience；Auth Server MUST 验证三元组与predecessor的权威issuer metadata相等，
在同一当前 authority cut 再查 Agent lifecycle、当前 runtime key 授权、controller 与 grant 链状态，
任一失效、换 key、授权 Event 被取代或 DPoP holder 不符均拒绝且零 successor／supersede 写入。

发网前按[双摘要定义](../identity/key-management.md#refresh-digests)冻结完整已签正文。运行钥签名绑定五字段意图，发行账本绑定含时间与签名的整个正文。丢响应后仅更换外层 DPoP，禁止盲目重签。
- **不引入长期离线续期凭据**:本协议以「grant-binding key 轮换 grant」承担续期职责,grant 自身保持分钟到小时级 TTL;不依赖、也不要求签发 OAuth `offline_access` 类长期续期凭据。
- **登出即终结**:轮换链挂靠在 Auth Server 的 `browser_session` 上；`browser_session` 被登出终结后，即便持有正确的 grant-binding 私钥(指纹匹配 `cnf.jkt`)也 MUST NOT 再轮换出新 grant——续期必须重新走完整认证。

Auth Server MUST 以同一 issuer ledger 作为 issue、refresh、revoke、account/device cascade 与 introspection
的唯一状态源。DPoP/holder replay lookup 每次仍须重验 method、target、audience 与 request digest。命中的
successor 已 expired / revoked / superseded 时，必须返回登记的 `session_grant_replay_expired` 或
`session_grant_replay_terminal`，不得用同一 request identity 再发一张；replay record 已无法判定时必须
`session_grant_replay_indeterminate`。完整 ID 与 replay 合同见 [`../identity/key-management.md` §6](../identity/key-management.md)。

**grant-binding key 与设备身份 key 的生命周期正交(normative)**:`grant-binding key` 是**会话认证凭据**,`cnf.jkt`、`ak.session.grant` 轮换与 hard-logout 清除只作用于它；它按 [`../identity/account-lifecycle.md` §4.1](../identity/account-lifecycle.md) 在 hard logout 时被清除、下次登录轮换,soft recovery 路径保留。§5.2 的**设备身份 key**(`device_public_key_did` / `verify_key`,签事件 / KeyPackage / MLS leaf)是 E2EE 信任根，只经 `ak.device.revoke` + 重新入册轮换。二者必须独立生成、独立存储并独立轮换：grant-binding key 的私钥字节、公钥字节、JWK thumbprint 与 `kid` 都 MUST NOT 等于或复用设备身份 key 的对应材料。违反该分离要求的会话或设备授权 MUST fail closed。会话生命周期(登录 / 登出 / grant 轮换)MUST NOT 触发设备身份 key 的重铸(见 §5.2)。

此模式只把 Web2 SSO 作为登录因子和会话授权输入。它不授予 E2EE 密钥访问权，不自动创建长期设备，不替代 `ak.device.authorize`、DID/key-log operation 或 recovery policy。


## 4. Device Identity

每个设备 MUST 有稳定 `device_id` 和设备签名密钥。`device_id` 的类型是 `id:device`，wire form MUST 为完整 `ak:device:<uuid>`；当它出现在 JSON object key 中时也同样适用，不得改写成局部别名：

```json fragment
{
  "device_id": "ak:device:019640dd-8000-7000-8000-000000000000",
  "display_name": "Alice iPhone",
  "algorithms": ["ak.hpke_x25519_aead_chacha20poly1305.v1", "ak.mls.v1"],
  "verify_key": {
    "kty": "OKP",
    "crv": "Ed25519",
    "verification_method": "did:webvh:...#ak_device_01HV_verify"
  },
  "hpke_key": {
    "kty": "OKP",
    "crv": "X25519",
    "verification_method": "did:webvh:...#ak_device_01HV_hpke"
  },
  "created_at": "2026-04-26T00:00:00Z"
}
```
`display_name` 是用户为该设备指定的人类可读名称（如 "Alice iPhone"），用于在设备列表 / 验证 / 撤销 UI 中区分同一 principal 名下的多台设备。它是 optional、可变、UI-only 字段，无唯一性约束，不参与任何 capability、reducer 或加密信任决策；设备的协议层唯一标识始终是 `device_id`。按 [`models/common-fields.md` §3](../models/common-fields.md) 与 [`overview/glossary.md`](../overview/glossary.md) 的命名约定，device record 的人类可读名称字段统一使用 `display_name`，不得用 `device_label`、`device_name` 或裸 `name` 等别名。

设备记录必须来自 root-committed PCR genesis、accepted-policy-authorized recovery unit 或当前 generation 的 accepted device 授权，并受 device-generation fence 约束。genesis 的首设备 authorize 与 recovery 的两条 Event 由各自候选设备 identity key 签署；policy factor 不代签 Event。服务端不得伪造 device identity。

## 5. Device Authorization Chain

登录发证、刷新、恢复收尾领票及其设备门对同一已签 `AcceptedDevicePossessionProof.issued_at`
均须按 `ak.time_tolerance.accepted_device_possession.v1` 验证。刷新证明按登记寿命上限签发，受上游截止截短。
`JoinGateProof.created_at` 须同时通过 `ak.time_tolerance.join_gate.v1` 的接收时刻检查与
`ak.time_tolerance.join_gate_event.v1` 的关联 Event 签发时间检查。

Arkret v1 只有一个 principal device model：DID 是 identity-root key log；Principal Control Realm（PCR）是设备目录、撤销、recovery policy 与 generation fence 的业务真相。设备不是 DID actor，也不要求 DID Document 中存在设备或入册 service fragment。

### 5.1 PCR genesis 与首设备（normative）

本节同样适用于已发布 DID 注册：初始账号与 PCR 未存在时，必须由注册时已验证 terminal 的当前 active update key 授权完整 unit，不能要求旧 inception key。`account-lifecycle.md` §2.1.2a 的完整 `proof + published_identity` 分支仍执行本节全部 create-once／首设备／lease 门；它不发布 DID。已有 accepted PCR 不得凭当前 DID key 再次 genesis。

首次创建 Human PCR 必须按[密钥管理 §5.0.1](../identity/key-management.md)提交同一完整账号 Actor 的封闭有序单元：

1. 位置 0 的 `ak.realm.create` 由注册时有效的根更新钥签名，目的为 `principal_control`。`FoundingDeviceDescriptor` 只承诺首设备材料与第二槽完整 payload 摘要，禁止携带注册控制证明摘要。仅由该 create 的 Event ID 派生 PCR Realm ID。
2. 位置 1 的 `ak.device.authorize` 使用 `registration_anchor`，由描述符设备签署，按 §5.2.1 验证第 1 代证书。
3. 位置 2 的 `ak.policy.set` 及其初版恢复策略均由该设备签署，策略投影必须与第 1 代证书的 `initial_recovery_policy` 一致。

按[事件模型 §3.2](../models/event-and-patch.md)冻结唯一毫秒时点 `T`。Station 在验签或写入前核对三槽 Event 和各自 producer proof 的创建时刻均逐字等于 `T`。单元外根控制证明绑定两项 payload 摘要、派生 PCR 与三槽种类。核对空 checkpoint、账号维度唯一创世、有效的创建租约与栅栏、全部原签与承诺后，在同一事务连续接纳三槽，任一步失败零写入。传输签名不能替代根或设备证明。

### 5.2 设备授权的持钥证明（normative）

Human PCR 只允许四分支。仅 `accepted_device` 必须携带 §5.2.2 的 `payload.device_signature`，其他三支禁止该字段，包括显式 null。`reconfirmation` 按 [`device-key-directory.md` §1](./device-key-directory.md#1-设备公钥与信任状态目录keysquery) 独立验证旧设备证书内候选原签与新代签发者的证书、Event 原签。受管 Bot 与桥接网关依[Realm Actor §§3、6](../extensions/realm-actors.md)在 `realm_control` 上由 Service 原签 `ak.realm.actor.create` 或 `ak.realm.actor.update`，端点 `possession_signature` 的域为 `ak.realm_actor_endpoint_possession.v1`。

#### 5.2.1 注册与恢复的设备证明（normative）

仅在完整有序创世或恢复单元内，候选设备签署第二槽 `producer_proof`，并独立签署 `account_generation_certificate.anchor_device_pop_signature`。核对 Event Actor 与证书的完整 `account_id`、PCR 作用域、设备 ID、身份公钥、HPKE、算法及世代。外签覆盖完整 payload，包括密钥算法、授权者、分支、世代、有效窗口与范围。必须核验证书权威证明及上游对本槽 payload 的单向摘要承诺。任何缺失或错绑均拒绝整个单元且零写入。

`pcr_recovery` 的候选钥须与冻结的已验证会话一致，同钥签署连续的 `ak.device.reanchor` 与 `ak.device.authorize`。同一事务核对非空 `recovery_session_id`、策略 ID 与修订、世代、前代证书和策略摘要、两槽证书与替代授权摘要。不得脱离单元接受候选签名。

#### 5.2.2 `accepted_device` target proof（normative）

`target_proof.device_signature` 与 `accepted_device` 的 `payload.device_signature`（含当前状态投影）只能使用 `ed25519_signature`，即裸 64 字节签名的 86 字符无填充 Base64URL，末字符必须属于 `[AQgw]`。创建配对时在任何写入前，以 `device_public_key_did` 验证 `ak.device_authorize_accepted_device_possession_proof.v1` 原签，对象、填充、长度或残余位错误、公钥失配一律以 400 或 422 拒绝且零写入。批准接纳与新设备本地装配前必须各自逐字符比对两处签名并独立重验。


候选设备在获知服务器分配字段前构造 `device_pairing_target_proof`。从该对象排除 `device_signature`，其余字段恰为 `account_id, device_id, device_public_key_did, hpke_key, algorithms, gate_audience_uri, client_nonce, issued_at`。签名输入为 `UTF8("ak.device_authorize_accepted_device_possession_proof.v1") || 0x0A || JCS(input)`，以新设备 Ed25519 身份钥直接签名。公钥 DID 必须解码为提交的同一把钥。目标证明首次接纳按 `ak.time_tolerance.target_proof.v1` 校验 `issued_at`。同包 `candidate_pop` 的 `candidate_issued_at` 独立执行配对年龄窗，两份证明均须通过。精确重试不重新计算创建期限。

批准设备核候选签名及完整 AccountId，按 §2.1.2 复算完整服务器挑战。它在 `ak.device.authorize` 的 producer 原签中同时绑定 `pairing_challenge_transcript_digest`、原 `device_signature` 和 `pairing_proof_context={gate_audience_uri,client_nonce,issued_at}`。账号取 Event actor，其余目标成员取 payload，均须与冻结候选一致。验签不依赖已清理的短链记录。候选签名不得覆盖尚未生成的请求号、短码或服务器挑战。批准签名不能替代候选证明。其他授权分支禁止两项配对专用成员。

### 5.3 Event proof key resolution（normative）

所有普通设备 Event 的 `proof.verification_method` MUST 是基于该 account actor principal 已验证、且满足操作 freshness / event-time 要求的 `did` 的 DID URL。receiver MUST 取 DID URL 的 bare `did`，用已登记 method adapter 验证并要求 `project(did) == Event.actor_id.account_id.principal_id`，再要求 fragment 逐字等于完整 `signing_device_id`（`ak:device:<uuid>`）；不得把 fragment 拼到 principal core，也不得把任何 core-plus-fragment 字符串当成 verification method。设备没有独立 DID，因此不得使用 candidate `did:key` 作为该字段。对 `authorization_binding_kind="accepted_device"` 的 authorize，`signing_device_id` 必须是 payload.`authorized_by`，不能是待授权 target device；因此 payload.`authorized_by` 在该分支下必然是设备 id，不是任何 principal DID。

该 Event proof 在 PCR 事件层同时是 `accepted_device` 分支下完整 account actor、`authorized_by`、`not_before`、`expires_at`、`scopes` 的**唯一签名承载**（§5.2.2）：它覆盖完整 canonical Event bytes，而签名方正是选定这些值的批准设备。验签方 MUST 用它校验这些字段，MUST NOT 期望目标设备的 `device_signature` 覆盖它们。



- 对 human Account 设备签署的普通 Event（不分 Control／Data），接纳它的治理 Station 按 [`device-key-directory.md` §1.2.2](./device-key-directory.md#122-真实-account-device-producer-解析normative) 的单一 producer 解析规则解析该 method：同站读取本地 accepted PCR device directory，跨站只使用 `authority_forward` 携带的 `producer_device_evidence`；非治理的 committed Event 接收方按 [`../sync/federation.md` §3](../sync/federation.md) 以治理签名为准，只有 producer 为本站托管账号时才读本地 PCR；
- 对 genesis unit 的第二条 authorize，以及 recovery unit 的 re-anchor 和 authorize 两条 Event，目录尚未包含 candidate。verifier 必须建立只在本次 unit 内可见的 candidate overlay。genesis 的 key 来自经 root 承诺的 descriptor；recovery 的 key 必须同时等于已验证 session 的 `requesting_device_public_key_did` 和 authorize payload 的 `device_public_key_did`。overlay 将规范 account DID URL/device fragment 映射到该 key，只提供验签材料，不授予权限。verifier 先验证对应 descriptor 或 accepted policy/session、payload/digest、possession signature 和全部 Event proof，全部成功后才原子写入 durable directory；
- 不得查询未接受的 projection，不得回退到同 fragment 的旧 key，也不得在验签前产生可观察目录状态。

### 5.4 后续设备配对（normative）

首设备存在后，新设备必须走 §2 pairing。新设备提供自己的 device/HPKE keys 和 §5.2.2 的 possession attestation；批准方必须是 PCR 当前 generation 中 active、未撤销的 accepted device，并对完整 authorize payload 签名。结果 `authorization_binding_kind="accepted_device"`，`authorized_by` 是**批准设备自己的 `device_id`**（完整 `ak:device:<uuid>`），不是该设备所属 principal 的 DID；authorization evidence 必须能定位批准设备的 accepted authorize Event 与 generation。

服务端可以中继 challenge 和 Event，但不得生成、替换或签署新设备 key material。旧 generation 或已撤销 device 的批准一律 fail closed；同一旧 generation 的另一个 pending/rejected recovery unit 不改变设备 lifecycle，也不得撤销已 committed generation。该边界由 `ak.vector.identity.device_reanchor.v1` 验证。企业额外审批只能作为显式启用的 PCR policy 叠加，不能成为个人账号首次建 PCR 的默认第二方。

#### 5.4.1 目标设备装配前的强制校验（normative）

§5.2.2 的 attestation 签名承诺了完整 `account_id`，但它不能保证“批准方最终把这份 attestation 用在了哪条被接受的 Event 上”。这一半只能由目标设备**事后核对已被接受的授权**保证。因此：目标设备在**完成本地身份装配之前**（即在把该 `device_id` 与 device key 当作某 principal 的成员使用、拉取或安装该 principal 的 E2EE 材料、发布 KeyPackage、写入任何 `ak.self.*` 状态之前），MUST 先取回被接受的那条 `ak.device.authorize` Event 并逐项校验：

1. Event `payload.device_signature` 与自己产出的 attestation `device_signature` **逐字节相同**，必须按 §5.2.2 校验唯一的 `ed25519_signature` 编码并用目标公钥独立重验原签；
2. `payload.device_public_key_did`、`payload.hpke_key`、`payload.algorithms` 与自己 attestation 中的对应值**逐字一致**（含 `algorithms` 的排序与去重结果）；
3. `payload.device_id` 等于自己的 `device_id`；
4. `payload.authorization_binding_kind` 为 `accepted_device`；`proof.verification_method` MUST 是该 account actor principal 已验证 `did` 下的 DID URL，取其 bare `did` 经已登记 method adapter 验证后 MUST 满足 `project(did) == Event.actor_id.account_id.principal_id`，且 fragment 逐字等于 `payload.authorized_by`；不得从 principal core 与 device fragment 拼接 verification method；
5. Event 的完整 `actor_id.account_id` 与自己 attestation 中已签的 `account_id` **逐字节相同**，并且等于自己那份 pending account handoff 所绑定的 `AccountId`；同 core 异 Station 必须拒绝。该值 MUST 同时在装配前显式呈现给用户，不得默默采纳服务端给出的任何账号；但判定权威是上述逐字节比较，MUST NOT 降级为“用户点过确认”。

任一项不符，目标设备 MUST fail closed：MUST NOT 使用该身份、MUST NOT 安装或请求该 principal 的任何密钥材料、MUST NOT 发布 KeyPackage，并 MUST 向用户告警（提示该配对已被篡改或指向了非预期账号）。这条校验同样阻断“批准方把 attestation 用到另一个 principal 下”的场景，而且现在是双重封闭：攻击者已经无法让自己账号下的 gate 接纳这份 attestation（§5.2.2 的签名 `account_id` 与批准方账号不等即拒绝），即使某个实现漏了那一道，目标设备在装配前也会因第 5 项拒绝。

**取回路径** 用户取得 `authorized_event_id` 后，仅用与原站、账号和目标设备绑定的受限会话读取两次。先用 `ak.self.committed_event.resource.get.v1` 取本人 PCR 该授权的 Full 结果及同一接纳点的 `pairing_signer`，验证 Event 和 Commit 内容地址、来源流、授权目的、历史批准设备资格与原签，再以 `ak.self.account.read.viewer.v1` 核对仍为 active、同一授权引用与有效配对验证状态。来源流必须与已验证的本人 PCR 对应。核对 `pairing_proof_context`、本地冻结挑战摘要和上述五项。不得用摘要代替原件或跳过防回退。缺失任一原件、历史证据或可信 PCR 绑定，或账号、设备、会话、治理代次发生变化时立即停止装配。受限会话不得读取其他历史或发布密钥。

### 5.5 Device trust projection（normative）

设备 trust state 仅由 accepted PCR evidence 决定：registration-anchor genesis、accepted-device authorize、PCR-policy re-anchor、revoke/list update 与 accepted StreamCommit/checkpoint。DID resolver 不提供设备目录或 generation basis。

负责建立 **账号内部 PCR projection** 的 origin Station 必须从自己的 durable accepted store 取得 `principal_genesis_receipt + authorization_chain + accepted_commit + current_device_projection`。`authorization_chain` 在此不是只挑成功授权 hop，而是从 genesis 到 current StreamCommit、足以重放目标 projection 的完整相关 PCR control history，包含 authorize/revoke/reanchor/list moves；origin Station 自行重放并要求 target status=`active`、`authorized_device_generation == current_device_generation`、generation status=`active`，再与 current projection 逐字段比较。外层 source 对“未撤销”的裸断言不构成 authority。

Arkret v1 没有让远端 verifier 证明 source 已完整披露 PCR 历史的协议。因此，依赖远端全历史无遗漏才能建立安全结论的 first-device active-series recovery 分支是 unsupported，MUST fail closed；实现不得删除校验后无条件成功，也不得用 cursor、checkpoint、receipt、Snapshot、单源签名或私有 sidecar 替代。已有 accepted device 只可使用其它独立闭合、明确授权的恢复路径。Event payload、proof 与 principal/device/key/generation/checkpoint 任一缺失、gap、冲突或 stale 均保持 `unresolved`，不得 TOFU。

上述 PCR 重放要求 **不适用于跨账号 recipient 或普通 peer transport ingress**。跨账号设备信任遵守 [`device-key-directory.md` §1.2 / §1.3](./device-key-directory.md#12-设备验签公钥目录normative)：只通过既有关系门控 `keys/query`——由自己 Station 验证 origin Station 签署的 `endpoint_liveness_attestation` 与对应端点授权链 后投影出的 `device_projection`——以及用户侧验证建立，MUST NOT 在该面披露或要求完整 PCR history。Signal source Station 验证自己托管的 exact account-device current authority；destination 只执行 [`sync/signal.md` §3/§4.3](../sync/signal.md) 的 peer transport admission，不重新认证远端设备；recipient 独立验证 current device trust、producer signature 与 MLS binding。peer HTTP 签名不替代 recipient 的设备信任，destination 缺少远端 PCR 或设备目录也不构成拒绝合法 relay 的理由。

#### 5.5.1 Device authorization current state 的封闭 value（normative）

一台设备在 PCR 内的当前授权事实是一个 current state，family 名 `device_authorization`，subject 是 `payload.device_id`。account 由该 PCR 自身定位，value **MUST NOT** 另设 `account_id` / `principal_id` 副本。一条被接纳的 `ak.device.authorize` 以**整体置换**写入该 result；同一 `device_id` 的后继 authorize 覆盖前值，不做局部 patch。

提交和快照共用 `tools/pipeline/device_authorization.py` 的四分支条件表。仅 `accepted_device` 须持久化原 `device_signature`，不得混入其他分支专属字段。其余三支禁止该字段。注册锚点世代为 1，恢复和重确认世代至少为 2。受管设备仅在 Realm 设备投影保存其专属成员，提交时的两项 CAS 条件不写入快照。首次接纳按 §2.1 校验证书与请求期限。单凭快照不能证明私有请求在接纳时有效。

封闭 value 恰由下列成员组成，不多不少：

| 成员 | 来源 | 说明 |
| --- | --- | --- |
| `device_public_key_did` | payload 逐字 | [`device-key-directory.md` §1.2](./device-key-directory.md#12-设备验签公钥目录normative) 的 `device_projection.device_signing_key_did` 是同一值在 keys/query 面的既有名，不是第二个事实 |
| `hpke_key` | payload 逐字 | |
| `algorithms` | payload 逐字 | 已按 UTF-8 bytewise 排序去重 |
| `device_key_algorithm` | payload 逐字 | |
| `authorized_by` | payload 逐字 | |
| `authorization_binding_kind` | payload 逐字 | |
| `authorized_device_generation` | payload 逐字 | 见 §5.5.2；**MUST NOT** 由 reducer 读前态产生 |
| `not_before` | payload 逐字 | |
| `expires_at` | payload 逐字（可空、可缺） | 与 `not_before` 合称 `authorization_window`，那是同一对值在服务面的呈现名，不是第三个成员 |
| `scopes` | payload 逐字（可缺） | PCR 仅接受非空字符串列表。受管分支的配对作用域和 `applet_id` 仅属于 Realm 设备投影 |
| `recovery_session_id` | payload 逐字 | 仅 PCR 恢复必填 |
| `pairing_challenge_transcript_digest` | payload 逐字（可缺） | §5.2.2 要求 accepted payload 持久保存它 |
| `device_signature` | 仅 `accepted_device`，payload 逐字 | 同上：创建 清理后重验 target signature 的材料 |
| `device_authorize_event_id` | 本 Event envelope 的 `event_id` | 唯一来源；payload **MUST NOT** 携带它 |
| `pairing_proof_context` | payload 逐字 | 仅配对必填，保留复算目标证明所需原件 |
| `account_generation_certificate` | payload 逐字 | 仅注册锚点和 PCR 恢复必填 |
| `endpoint_capability_certificate` | payload 逐字 | 仅配对和重确认必填，到期时间与授权窗口一致 |

下列值 **MUST NOT** 成为该 result 的成员：

- `device_status`——它不是存储轴，见 §5.5.3；
- `attested_at` 与证明自己的 `expires_at`——它们是 [`device-key-directory.md` §1.2](./device-key-directory.md#12-设备验签公钥目录normative) attestation 的新鲜度坐标，属于那份签名断言而不属于设备事实；
- `authorization_window`——它是 `(not_before, expires_at)` 的成对呈现名；
- 任何 `account_id` / `principal_id` 副本——subject 与 envelope 已经唯一确定它们。

**投影来源。** origin Station 根据本 result、§5.5.3 的状态折叠与 §5.5.4 的世代状态决定能否签发 [`device-key-directory.md` §1.2](./device-key-directory.md#12-设备验签公钥目录normative) 的 `endpoint_liveness_attestation`。证明以 `endpoint_bundle_ref` 和 `device_authorize_event_id` 绑定授权实例。当前状态、设备密钥、世代和原授权窗口不得重复写入证明。签发时刻与短期到期时刻也不写回本 result。

#### 5.5.2 Generation 进入 wire，reducer 派生不读前态（normative）

`authorized_device_generation` 由 `ak.device.authorize` 的 **payload 携带**，**MUST NOT** 由 reducer 从前态读出后写入。

裁决理由：v1 的两套 reducer 派生名词表——`state_writes[].state_projection.value_projection.members[].derivation` 与 `state_writes[].derived_members[]`——收录的都是本 Event（payload + envelope）的纯函数；唯二的前态读取例外是两个 authority-root successor counter，而它们之所以被允许，是因为那次写入用 `expected_commit_id` 把整个前态 CAS 冻住了，后继值没有任何作者可选空间（[`../authz/capabilities.md`](../authz/capabilities.md)）。`ak.device.authorize` 没有这样的冻结，读前态的结果在两个实现之间不可保证同值。把 generation 放上 wire 则四支处处可判定：

- `registration_anchor`：**MUST** 等于 `1`。写它的那次 `pcr_genesis_unit` 原子接受同时把 `current_device_generation` 初始化为 `1`（[`../identity/account-lifecycle.md`](../identity/account-lifecycle.md) 第 7 步），两者 **MUST** 一致。
- `pcr_recovery`：**MUST** 等于同一 recovery unit 内 `ak.device.reanchor` 的 `new_device_generation`。
- `accepted_device`：**MUST** 等于接纳时刻该 PCR 的 `current_device_generation`，也即批准设备自己的 `authorized_device_generation`（§5.4 已要求批准方处在当前 generation）。

接纳方 **MUST** 在接纳前逐条校验上述等式，不等即 fail closed，按 §5.4 已有的 generation fence 形态拒绝。payload 携带的因此是一个**被接纳方用一条等式对已提交状态判定的断言**，与 `ak.device.reanchor` 已经携带的 `previous_device_generation` 同型：后者同样是 producer 自报的前态坐标，同样由等式判定，并不因为自报而成为第二个事实来源。

接纳方在原子事务内核对已提交的授权实例与设备世代。签名者不得自报权威方尚未产生的提交顺序。

所有分支均由 Event 原签覆盖授权世代；锚点证书与能力证书分别按 §5.2 复核世代。`accepted_device` 的 §5.2.2 target proof 是一个**显式封闭的八成员对象**，本字段**不**在其中——它与 `authorized_by` / `not_before` / `expires_at` / `scopes` 同处，由批准设备覆盖完整 canonical Event bytes 的 Event proof 承担；§5.2.2 的封闭对象成员表因此不变，目标设备也不需要在 §5.4.1 的装配前比对中新增一项（它的 attestation 本就不承诺 generation）。

设备 generation **MUST NOT** 塞进 `object_*` 公共元数据派生名：公共名的规范输入不含 PCR generation。

#### 5.5.3 `device_status` 是读侧折叠，不是存储轴（normative）

按当前授权与精确设备世代读取生命周期。已接纳的吊销事实优先返回 `revoked`，其次按代次不符返回 `generation_fenced`，到期返回 `expired`。其余已生效设备为 `active`，未到生效时间的设备按反枚举规则省略。验证证据质量与生命周期分开投影。拒绝的操作不得写入吊销记录。

#### 5.5.4 Generation result 与 genesis 同批登记（normative）

PCR-local generation 是一个 Realm 级单值 current state，family 名 `device_generation`，selector 除 kind 外无成分（一个 PCR 一份）。封闭 value 恰为 `current_device_generation` 一个成员。

PCR 写入方只有两个，**都是已登记的 Event kind**：

Realm Bot 或桥接网关的代际由 ak.realm.actor.create 初始化独立 realm_actor_device_generation=1；不写 PCR singleton，后续 reset／manager.change 原子递增，详见 Realm 主体合同。
- `ak.device.authorize` 且 `authorization_binding_kind == "registration_anchor"`：置为 `1`。该 Event 是 `pcr_genesis_unit` 的三条成员之一（有序 `[ak.realm.create, ak.device.authorize, ak.policy.set]`，见 [`../identity/key-management.md`](../identity/key-management.md)），因此「generation 的初始值由 genesis unit 而非任何已登记 Event 写入」**不成立**：写它的正是这条已登记 Event，unit 只是它被原子接纳的方式。登记这一支不会产生「初始值没有写入方」的 family。
- `ak.device.reanchor`：置为 `payload.new_device_generation`。接纳方 **MUST** 同时要求 `payload.previous_device_generation` 等于当前值，且 `new_device_generation` 是其直接后继。

注册初始化与重锚推进分离；`ak.device.reanchor` 仍只适用于已有合法 recovery admission，不授予 Bot 或桥接网关 human recovery。其余 authorize 分支只写各设备的授权实例，不写 generation。受管 Principal 的 DID resolution／key rotation、Service registration epoch 变化、Device replacement／扩 scope、安装撤销或复用均 MUST NOT 隐式初始化、推进或重置 generation。

精确重试 MUST 恢复原 accepted outcome，不重执行初始化或把后来 current 改回 `1`；不同 create 仍按既有 create-once／冲突规则拒绝。确定性 reducer MUST 从已接受的 Event／StreamCommit 历史按原 stream 顺序重建这两个 PCR writer 的结果，初值来源必须是注册单元的 authorize／Commit，不能由裸数据库 seed 或当前 DID／Service 坐标补造。读侧同 cut 完整性检查 MUST 识别此注册来源，并比对最近合法 generation writer 的值与 revision；初始化本身不使任何 Device 成为 active。

`keys/query` 响应里的 `device_generation_state`（[`keys-operations.schema.json`](../../artifacts/schemas/keys-operations.schema.json)）只呈现该 result 的 `current_device_generation`；协议没有 generation 级状态成员。

generation ref **MUST NOT** 派生自 DID `versionId`、Service registration epoch、Realm authority generation 或治理 Station `governance_generation`，也不得以这些坐标替代它或要求数值相同／同步推进；各坐标独立验证，独立计数的数值偶然相同不构成错误。

### 5.6 Privacy-Preserving Push

Arkret 推送通道通过最小唤醒信号减少向 push gateway / vendor 披露长期 Account/Realm 身份与通知内容。注册 Station 已知认证 AccountId 与本地路由；本机制不对 Station 匿名，也不承诺抵抗 provider token、网络地址或时序关联。这是 [`discovery/push-notifications.md`](../discovery/push-notifications.md) 中 pairwise pseudonym `push_target_id` 的协议层定义。独立公共 Gateway 为完成 provider delivery 必须取得原始 provider route 时，只可走 `push-notifications.md` §3.4 的认证 handoff，并作为按 source Station 强隔离的受信数据处理方持有；这不是 notify payload 的放宽，也不声称对 Gateway 隐藏重复 provider token 的密码学相等性。

#### 5.6.1 `push_target_id` 派生与作用域

- 作用域：`per (account_id, device_id, push_route, salt_epoch_id)`。`account_id` 是认证 session 中完整且不可拆分的 `AccountId`；不同 AccountId／Station、device、Gateway route 或 epoch MUST 使用隔离的派生上下文，不得复制旧 target。`push_route` 标识选定 Gateway 与同一设备上的具体通道（如 `apns_main`, `fcm_voip`, `webpush_default`），不是 app 名或 Realm。相同元组与 epoch 的确定性重算得到相同值；更换 `push_registration_handle` 本身不保证 target 换新，也不产生注册授权。
- 长度与编码：`push_target_id` 的唯一 v1 wire 形态是 `ak:pseudonym:push:<tag>`，其中 `tag` MUST 是完整 32-octet HMAC-SHA256 输出的 canonical unpadded Base64URL 编码，固定 43 个 ASCII 字符。接收方 MUST 解码为恰好 32 octets，并要求重新编码后的字符串与原 `tag` 逐字相等；不得截断、扩展、补 `=` padding 或接受可解码但非 canonical 的替代字符串。其 JSON Schema lexical pattern 为 `^ak:pseudonym:push:[A-Za-z0-9_-]{42}[048AEIMQUYcgkosw]$`。
- 生成方与派生：`push_target_id` MUST 由注册 Station 按 [`discovery/push-notifications.md` §2.2](../discovery/push-notifications.md) 的 HMAC 合同生成——`HMAC-SHA256(service_push_secret[salt_epoch_id], canonical_json({account_id, device_id, push_route, salt_epoch_id}))`——并经注册响应返回给设备（`push-notifications.md` §3.1，这是该伪名唯一的契约通路）。其中 `account_id` 使用其 closed JSON 的 JCS bytes；设备 MUST 使用服务端派生值，MUST NOT 自行铸造 wire 形态的 `push_target_id`；设备不得把该值写入注册前签署的私有事件。派生算法与 epoch 不进入 Describe，不由 Gateway 假装为 Station 声明。
- 不可公开重算：不得仅对公开 DID、`device_id`、平台 push token、handle、邮箱或电话号码作公开 hash 来生成 target；派生必须依赖私密 secret。轮换周期默认 ≤ 90 天；旧／新伪名迁移映射保留 ≤ 24h 或单条未投递消息 TTL，取较短者。此为存储最小化要求，不证明持有旧 secret 或可恢复根密钥的 Station 无法重算历史 target。
- 标识形态：注册响应与 notify DTO 均 MUST 使用上述完整 typed form。`common-ids.schema.json#/$defs/push_target_id` 是唯一 schema 定义；不得在领域 schema 复制 regex，也不存在 raw Base64URL、短 token 或另一种兼容形态。该形态由 `id-kind-registry.json` 的 profile-scoped `pseudonym` 外层空间授权，不新增第二个 ID kind。

#### 5.6.2 注册与撤销

- 目标 account-private effect 的 storage owner、唯一键、value projection、field maintenance、exact retry 与零副作用拒绝由 [`../models/actor-private-effects.md` §3.3](../models/actor-private-effects.md#33-push-route) 和 canonical `contract-registry.json` 共同闭合。其 composite unique key 是 `(payload.account_id, payload.device_id, payload.push_route)`，family 固定使用 `server_revision_cas`。每条 `ak.device.push_route` Event MUST 携 `expected_server_revision`：从未写入的 route 以 `0` 创建；接受方在同一原子事务比较当前 revision，相等时存储 `revision = expected_server_revision + 1`，不相等时返回 `cas_conflict` 且零写入。`expected_server_revision` 是 account-private merge 载体，不是 authority-commit precondition；该 Event MUST NOT 携共享 reducer `preconditions` / `expected_commit_id`，也不进入 shared Realm StreamCommit coverage。
- active 写入是闭合 whole-value：`(account_id, device_id, push_route, expected_server_revision, registration_intent_digest, push_gateway_id, encryption_key, capabilities, expires_at?, updated_at?)`。`account_id` MUST 等于 Event `actor_id.account_id`，且注册与注销均须按 push-notifications.md §3.1 签入请求意图摘要；`push_gateway_id` MUST 是 canonical `did_core_id`，实现不得另收 `push_gateway_did`。active 形态 MUST 省略 `revoked`。
- 撤销写入是互斥的闭合 tombstone：`(account_id, device_id, push_route, expected_server_revision, registration_intent_digest, revoked=true, updated_at?)`。它 MUST 省略 `push_target_id`、`push_gateway_id`、`encryption_key`、`capabilities` 与 `expires_at`；撤销由 private effect unique key + revision 定址，不得为定位旧值而重传旧 `push_target_id` 或 provider 秘密。接受后 service / gateway MUST 立即停止接受旧伪名。
- 轮换是对同一 current state 的下一条完整 active 写入，不是局部 patch：客户端 SHOULD 在 push token 变化、设备恢复、Out-of-band 重新登录、或自定义 rotation 周期（默认 ≤ 90 天）时以当前 revision 和新注册响应的完整 active tuple 提交。create(revision 0) → rotate(revision 1) → revoke(revision 2) 三次成功写入后，current state revision 固定为 3；缺失 revision、stale retry 与同 revision sibling 均 fail closed。
- 存储最小化：服务方在丢弃旧 `push_target_id` 后 MUST NOT 保留可把旧／新伪名链接回同一 `(account_id, device)` 的历史 target 索引；只允许在 rotation 时短暂保留以便迁移未投递消息。短暂保留期 MUST ≤ 24h，或与单条未投递消息 TTL 取较短者；除下述不可变协议回执外，超过该窗口 MUST 物理删除旧 target、已替代的 provider 路由材料及可逆映射，不得误删当前 active route 仍需的相同 provider token。隐私 GC 仍 MUST 永久保留按上述 current state subject 定址的 revision high-water 与最小幂等／审计摘要（subject digest、revision、outcome）；这些摘要不得保留旧 target 明文，也不得因 GC 把 revision 退回 0 而让离线旧写复活。`push-notifications.md` §3.4 handoff 的 request digest、签名 receipt（含其已签 target）与终局 tombstone 按其耐久重放合同保留，不得用删历史 target 索引破坏 exact replay；这些最小协议回执不是可查询的旧／新 target 身份映射，也不构成对 Station／Gateway 的匿名保证。
- **条数与注册速率上限（normative）**：单一 `(account_id, device_id)` 维度下并存的 active `push_route` 条数 MUST ≤ 16（v1 wire 上限；登记于 [`../conformance/scalability-constraints.md` §6.1](../conformance/scalability-constraints.md)），超过时服务端 MUST 拒绝新 `ak.device.push_route` 注册（`push_route_limit_exceeded`）。同一维度的 push-route 注册 / 轮换 MUST 限速，默认窗口 60s 内 ≤ 8 次写入；超额时返回限速响应并记内部审计 `push_route_registration_rate_limited`。该上限防止单设备通过无界 push_route 放大注册状态或制造可链接性面。

create / rotate / revoke、stale sibling、exact replay 与隐私 GC 的可执行合同由 `ak.vector.push.device_route_revision_cas.v1` 固定。

#### 5.6.3 不可链接性要求

- 同一 `principal_id` 在不同 AccountId、不同设备或不同 push route 上 MUST 按 §5.6.1 隔离派生；在 secret 保密的前提下，观察者不能仅凭 target 值或公开输入建立跨上下文身份映射。不得跨 Station／组织共享 secret，也不存在自愿共享 secret 的隐私豁免。受托 Station sync surface MAY 在自己的授权上下文内持有从 exact AccountId 到本服务本地 push queue 的索引，但不得把该 Account 映射导出给 Push Gateway / vendor。`push-notifications.md` §3.4 是 provider route 的封闭例外：公共 Gateway 可在一个 authenticated source-Station tenant 内取得原始 provider token，且可见注册用 `device_id`，但 MUST NOT 建立跨 Station token equality index、合并 installation、共享加密键或向另一个 tenant 暴露查询结果；这是强租户隔离和运营信任保证，不是跨 tenant 不可关联的密码学证明。`device_id`、token、source Station、IP、计数与时序均可能留下关联，不得把 target 的隔离扩大为整个推送通道的匿名。
- 同一设备的两条 `push_route` 的伪名 MUST 互相独立；其中一条被泄露不得让攻击者推导另一条。
- 同一注册 route／epoch 的跨 Realm 投递 MUST 使用同一 `push_target_id`，因此窗口内通知可关联；不得为掩盖这一事实向 provider 发送 Realm identity 或另建按 Realm 的身份映射。push payload 内不得携带 plaintext `realm_id`/`strand_id`/`message_id`；目标拆分由 device 端解 envelope 后完成。

#### 5.6.4 Push Payload 形态

- 协议层 push payload MUST 视作 `encrypted-envelope.schema.json` 形态或等价 ephemeral encrypted blob。AAD MUST NOT 包含可链接 wire 字段，仅可携带 routing-only `wakeup_kind`（参见 `discovery/push-notifications.md`）。
- gateway / vendor MUST NOT 解密 payload。任何"丰富推送"扩展（如显示发件人）都属于 vendor-side 行为，需要 Realm 与 device 双方明确 opt-in，并对应单独的 plaintext-visible service profile，不在 v1 默认互操作范围。

#### 5.6.5 与其它子系统的边界

- Station sync surface：以 `push_target_id` 作为 push fanout 索引。由 joined-member ActorId 确定的目标 Station MAY 在运行时持有 `account_id + device_id + push_route -> push_target_id` 映射以完成投递；该映射不得暴露给 Push Gateway / vendor，日志、导出、法定披露和跨服务复制 MUST 脱敏或失效化。不是 `account_id.station_id` 的服务不得保留可逆映射。
- WebRTC 通话邀请（`webrtc-signaling.md` §9 incoming-call wakeup）通过同一 `push_target_id` 触发；payload 仍走 §5.6.4 加密通道。
- 推送规则（`push-notifications.md` §4 keyword / member_count 等）以 `push_target_id` 为目标但 MUST 在不解密 payload 的前提下完成评估，或在 E2EE Realm 中由设备本地评估，详见对应文档。

## 6. Device List Sync

设备新增、撤销、签名或算法更新只由该 principal 的 Principal Control Realm 上已提交的 `ak.device.authorize`、`ak.device.revoke` 与 `ak.device.reanchor` 表达；权威设备列表折叠这些 Event 写入的授权／撤销事实与 §5.5.4 的 `device_generation` typed current，Human PCR generation 的初始 writer 是注册单元中的 `ak.device.authorize`。Realm 受管主体使用独立 `realm_actor_device_generation`，由 `ak.realm.actor.create` 初始化。协议不定义第二个"设备列表更新"Event。它们不进入任一共享 Realm 控制面 StreamCommit coverage；共享 Realm 只能通过 MLS Welcome / Remove、device trust proof 或 explicit membership / KeyPackage event 感知其结果。

Account Subscribe 的聚合提示 `delta.device_lists` 固定为 `{changed: principal_did[], left: principal_did[]}`，只指出哪些 principal 的权威设备列表需要刷新或清除；具体设备行只从上述 typed current（本账号经 account subscribe device list baseline，跨账号经 `ak.self.keys.read.lookup.v1`）读取。实现 MUST NOT 把 `device_id` 写入 `delta.device_lists.changed/left`，也不得把聚合提示当作完整设备清单。

客户端 sync MUST 暴露 device list delta。E2EE 客户端在向 principal 发送新加密内容前，MUST 查询或同步其最新 device list。
