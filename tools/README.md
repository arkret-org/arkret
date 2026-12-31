# 协议工具分层与入口

`tools/` 顶层只保留 5 个根文件（`__init__.py`、`README.md`、`requirements.txt`、`release_gate.py`、`artifact_pipeline.py`）与 7 个职责子目录：

- `pipeline/`：派生投影、同步、规范摘要刷新与发布清单加载核心模块。
- `artifact_lint/`：机器工件与规范正文（`prose_lint.py`）结构／语义检查包。
- `checks/`：独立契约不变量、密码学 KAT、形式模型门禁与流水线注册的正式检查套件（`check_*.py`）。
- `formal/`：有界状态空间安全探索与 Tarjan 强连通分量公平活性搜索模型（共 13 个模块）。
- `generators/`：确定性 KAT 夹具／声明生成器与共享原像库（`lib/`）。
- `data/`：统一收口全部工具侧 JSON 规则、台账、锁与豁免配置（`naming/`、`registries/`、`exemptions/`）。
- `tests/`：全部工具自测与契约负例回归（`pipeline/`、`lint/`、`contracts/`），仅由严格模式发现执行，避免与默认流水线重复。

## 常用验证入口

- 默认发布门禁：`python tools/release_gate.py`（执行 `artifact_pipeline.py check`、`check_formal_models` 与站点 `crossref`）。
- 用 `--tier=l1` 选择协议工具，用 `--tier=l2` 选择站点交叉引用。默认检查全部层级，各层均验证全局发布前置条件。严格发布门禁运行 `python tools/release_gate.py --strict`。检查当前规范的命名规则覆盖情况、有界形式模型并运行工具单测。
- 严格门禁的自测可独立运行 `python -B -m tools.pipeline.tool_self_tests`。默认最多八个进程，`--jobs 1` 可串行排查。先完整发现测试，只并行调度已核对读写行为的模块。并行进程限制写入临时目录，拒绝启动外部命令。新模块、生成检查与需要启动子进程的用例留在串行阶段。协作契约模块按测试类隔离重建用例，新增模块级装配或清理钩子会让整个模块回到串行阶段。执行结果必须与发现的测试 ID 和各自次数一致。
- 有界形式模型门禁：`python -B -m tools.checks.check_formal_models`。
- 命名覆盖检查：`python -m tools.checks.check_naming_coverage --require-full`。
- 确定性生成检查：`python -m tools.checks.check_artifact_determinism`。
- 工件生成：`python tools/artifact_pipeline.py generate`。

## 有界形式模型追溯表（`tools/formal/`）

`tools/formal/` 中的模型仅在声明的有限状态边界内验证离散状态转移安全性与弱／强公平活性，**不替代密码学原语安全性证明、生产数据库事务隔离或跨机器网络实测**。默认与严格发布门禁统一通过 `python -B -m tools.checks.check_formal_models` 执行全部 13 个模块：

| 模块文件 | 对应规范章节 | 验证的不变量（`AK-INV-*` / `B*`） | 有限状态边界 | 测试与门禁入口 | 未覆盖的实现与密码学范围 |
| --- | --- | --- | --- | --- | --- |
| `formal/fairness.py` | 通用有界模型检验内核（支撑 `zh/sync/`、`zh/authz/`、`zh/identity/` 状态机活性） | `AK-INV-003`、`B3`（安全死锁／不变量反例 `FiniteFailureTrace` 与弱／强公平套索 `FairLassoTrace` 独立可复算） | `SEARCH_LIMIT = 50,000` 状态；微图暴力真值核对上界 `\|V\| <= 6, \|E\| <= 12` | `tools.checks.check_formal_models`；`tools.tests.contracts.test_endpoint_auth::FairnessTests` | 仅检验给定有限迁移图，不验证无限队列、真实时钟调度或底层 I/O 公平性 |
| `formal/agent_ceiling.py` | `zh/authz/owned-agent-authority.md` §3–§5；`zh/sync/authority-commit-log.md` §8 | `AK-INV-002`、`AK-INV-005`、`B2`（请求绑定单胜者审批锁、直接确认与请求审批隔离、过期封口不可覆盖、`G0 -> G1` 交接后必读回终态才关闭待办、4 类意图分派与未授权 404 不泄露） | 2 台竞争审批设备 `A/B`、离散时间步 `now in 0..3`、2 代治理世代 `G0/G1` | `tools.checks.check_formal_models`；`tools.tests.contracts.test_capability_and_governance_contracts::ConcurrentCuts` | 不验证 Ed25519 签名字节、HTTP DPoP 传输绑定或数据库锁超时参数 |
| `formal/authority.py` | `zh/identity/recovery-policy.md` §1、`zh/identity/security-transactions.md` §2 与 `zh/identity/account-lifecycle.md` §3（恢复会话）；`zh/sync/authority-commit-log.md` §8（Realm 交接）；`zh/authz/capabilities.md` §3（授权深度）；`zh/identity/contact-and-direct-conversation.md` §2（并发联系人创世）；`zh/crypto-media/mls-keypackage-claim.md` §1 | `AK-INV-002`、`AK-INV-005`、`B2`（恢复法定人数与世代单调递增、交接冻结前写隔离与双签摘要校验、委托链子集收敛与祖先撤销传播、双向并发请求按无符号 JCS ActorId 唯一决胜、KeyPackage 认领单归属与持久化后消费） | 恢复 `quorum in {1, 2}`、`generation <= 2`；交接 `generation <= 2, head <= 2`；委托深度 `<= 4`、3 类资源选择器；KeyPackage 2 个调用方 `A/B` | `tools.checks.check_formal_models`；`tools.tests.contracts.test_collaboration_and_object_contracts::BoundModels` | 抽象掉阈值密码学原语、真实 MLS Welcome 解密和跨站网络分片重传细节 |
| `formal/endpoint_auth.py` | `zh/crypto-media/device-key-directory.md` §1.2 | `AK-INV-001`、`AK-INV-002`、`B2`（世代与策略修订号单调不退、同世代或同修订摘要分叉立即冻结、交接未补交新鲜证明或已撤销时禁止放行实时请求） | `generation in 1..4`、`revision in 1..3`、布尔撤销／冻结／待决标志 | `tools.checks.check_formal_models`；`tools.tests.contracts.test_endpoint_auth` | 假设静态签名与证书链结构校验已先通过，不建模底层公私钥运算 |
| `formal/erasure_convergence.py` | `zh/models/realm-and-space.md` §2.6.2；`zh/identity/account-lifecycle.md` §8 | `AK-INV-002`、`AK-INV-003`、`AK-INV-006`、`B3`（应收站 `manifest_pending` 零提前完成、`B_origin(R)` 必留下界不可绕过、`no_applicable_boundaries` 与执行回执及第二张空证明严格互斥、`blocked_by_legal_hold -> supersedes_receipt_id` 唯一后继乱序到达单调胜出、`G0 -> G1` 交接未决 `503`／卸任 `409 erasure_feedback_origin_superseded` 零误隔离单跳改投与本站接任零外发本地结清） | 2 个外部受影响对端（非空下界 `P1` + 空下界 `P2`）、保留阻断与解除双阶段 `H1/H2`、3 个治理任期阶段（`G0`、交接封写、`G1`／自接任） | `tools.checks.check_formal_models`；`tools.tests.lint.test_contract_closure_and_formal_gates` | 不验证 `ak.erasure_receipt.payload.v1` Ed25519 签名字节、跨机磁盘物理覆写与分页游标 JCS 体积预算 |
| `formal/handoff_inflight.py` | `zh/crypto-media/call-state.md` §5、`zh/crypto-media/media-service-binding.md` §5 与 `zh/crypto-media/media-and-blob.md` §3（服务端媒体采集封口）；`zh/sync/authority-commit-log.md` §8 | `AK-INV-002`、`AK-INV-003`、`B3`（`G0 -> G1` 交接完整持久化摘要门禁、继承原始 `stop` 截止期 `< 120,000ms` 严格上界、`policy_revoked` 优先于超时失败、同步中断期间清空媒体缓冲并禁止直接 `ready`） | 离散采样时刻 `{0, 30000, 119999, 120000} ms`、1 次世代交接、单段采集生命周期 | `tools.checks.check_formal_models`；`tools.tests.contracts.test_capability_and_governance_contracts::ConcurrentCuts` | 不覆盖真实音视频编解码分片、Blob 对象存储写入吞吐与 Cadra 进程隔离配置 |
| `formal/idempotency_and_ws_slots.py` | `zh/sync/api-conventions.md` §6（幂等账本）；`zh/sync/websocket-binding.md` §3（连接槽认证）；`zh/extensions/mimi-interop.md` §6 | `AK-INV-002`、`AK-INV-006`、`B2`（WebSocket 双连接局部单槽独立认证与替换不继承旧会话、`409 dependency_missing` 不占幂等槽、MIMI 双层重试跨调用方／跨操作键隔离且至多产生 1 次领域副作用） | 2 个 WebSocket 槽位、2 个并发创世方 `A/B`、2 份 MIMI 补充材料 `E1/E2` | `tools.checks.check_formal_models`；`tools.tests.contracts.test_capability_and_governance_contracts::ConcurrentCuts` | 不验证真实 TCP/TLS 握手、WebSocket 帧二进制分片或 HTTP 代理连接复用 |
| `formal/pairing_reconfirm.py` | `zh/crypto-media/device-lifecycle.md` §2.1（设备配对短码认领、双证明与重确认） | `AK-INV-001`、`AK-INV-002`、`B2`（匿名预览零副作用、未排序算法数组禁止改写原字节放行、8 位短码回收后旧认领幂等键返回 404 不误领新请求、PCR 提交前后 3 处崩溃点恢复幂等、已提交方可重确认） | 2 轮配对请求序号（含短码回收）、2 台设备 `A/B`、3 个崩溃注入切点 | `tools.checks.check_formal_models`；`tools.tests.contracts.test_capability_and_governance_contracts::ConcurrentCuts` | 不验证终端二维码相机渲染、短码随机熵源质量与抗暴力速率限制桶计时精度 |
| `formal/push.py` | `zh/discovery/push-notifications.md` §3（推送注册句柄交接与网关安装回执 FSM-8） | `AK-INV-002`、`AK-INV-006`、`B3`（网关句柄不含裸 `device_id`、在途乱序／迟到回执不回退新句柄指针、注销吊销优先清除网关路由、故障模式 `collision`/`missing` 下终态拒绝可收敛） | 单租户单设备、2 次安装修订 + 注销修订 `revision <= 3`、网络在途消息数 `<= 2` | `tools.checks.check_formal_models`；`tools.tests.contracts.test_collaboration_and_object_contracts::BoundModels` | 不覆盖 APNs/FCM 厂商通道传输安全、HPKE 唤醒载荷密文格式与生产重试退避抖动 |
| `formal/rotation.py` | `zh/crypto-media/device-lifecycle.md` §5；`zh/identity/key-backup.md` §1.3（原子设备撤销与秘密存储指针竞争切换） | `AK-INV-002`、`AK-INV-005`、`B2`（设备撤销、授权消费与访问围栏三者原子同变、未完成 CAS 指针切换前禁止擦除活跃密钥、过期 CAS 交换保持无副作用） | 单次撤销事务、2 个竞争指针候选 `{1, 2}`、布尔擦除终态 | `tools.checks.check_formal_models`；`tools.tests.contracts.test_capability_and_governance_contracts::ConcurrentCuts` | 不覆盖 Argon2id/HKDF 密钥派生字节与客户端本地安全飞地物理擦除证明 |
| `formal/status.py` | `zh/identity/account-lifecycle.md` §3（账号状态副本判定表 FSM-3） | `AK-INV-002`、`AK-INV-003`、`B3`（`account-status-replica-decision-table.json` 全部分支可达且互斥、序号缺口仅标可重试 `dependency_missing` 而不推进副本、同序号分叉与修订回退必拒绝、非分叉源任意乱序投递最终收敛到链尾） | 安全性探索：序号 `1..3` × 修订 `1..2` × 双分叉臂 `A/B`；活性收敛：长度 5 全排列 `5! = 120` 乱序轮次 | `tools.checks.check_formal_models`；`tools.tests.contracts.test_collaboration_and_object_contracts::BoundModels` | 不验证跨站抓包重传间隔、账号状态记录原签 Ed25519 验签字节与磁盘持久化崩溃原子性 |
| `formal/subscribe.py` | `zh/sync/client-sync.md` §6（流订阅冻结切点、有界缓冲、持久化回填与断点续传 FSM-8） | `AK-INV-003`、`B3`（`cursor <= saved <= head` 单调保持、崩溃／磁盘满／缓冲溢出不回退也不虚推进持久化游标、撤销权限立即清空内存缓冲并重置会话游标、任意允许态均可逆向可达追平态） | `head <= 4`、内存缓冲帧上限 `<= 2`、单流有序位置连续性校验 | `tools.checks.check_formal_models`；`tools.tests.contracts.test_collaboration_and_object_contracts` | 不验证多流并发跨进程锁竞争、NDJSON 字节流半包解析与操作系统页缓存刷盘语义 |
| `formal/uaa_mls_race.py` | `zh/crypto-media/mls-keypackage-claim.md` §1.2；`zh/crypto-media/device-key-directory.md` §1.2（`EndpointLivenessAttestation` 双重上界与两层撤销竞态） | `AK-INV-001`、`AK-INV-002`、`B2`（存活证明有效期受 `attested_at + 30s` 与证书链最短到期 `min_chain_cert_expires_at` 双重封顶、`ak.time_tolerance.endpoint_attestation.v1` 的时钟容差仅容忍起算点不延长到期、治理站观测到父级或根级撤销后禁止投递新 Welcome 且保留已接纳事件历史幂等回放） | 深度 2 证书链（父证书 `25,000ms` < 窗口 `30,000ms` < 叶证书 `60,000ms`）、Welcome 投递上界 `300,000ms` | `tools.checks.check_formal_models`；`tools.tests.contracts.test_capability_and_governance_contracts::ConcurrentCuts` | 不验证 RFC 9420 TreeKEM 棘轮树密码学推导与跨站撤销广播的物理网络延迟分布 |

## 人工维护 CLI 清单

以下维护入口保留为人工运行的公开 CLI，不要求每次验证重复生成：

- `python tools/generators/regenerate_did_webvh_witness_fixture.py`：从固定测试种子重新生成 did:webvh witness 原始字节向量。
- `python tools/generators/regenerate_crypto_signature_fixture.py --check`：核对原签名算法向量及六个 LF 域的确定性字节。
- `python tools/generators/regenerate_session_grant_fixture.py --check`：核对 SessionGrant KAT 向量而不写文件。
- `python tools/generators/regenerate_recovery_transcript_fixture.py --check`：核对恢复因子签名 transcript 向量而不写文件。

这些命令不授予服务实现、数据库或跨站运行验收。过程日志放本项目已忽略的 `artifacts/`，不得在仓库根目录落临时文件。

## 夹具编写与复核

先从规范正文确定判定点、适用角色与可观察结果，再选择 [向量注册表](../spec/v1/artifacts/registry/vector-registry.json) 中已发布的执行约定。注册表的 `source_refs` 指回正式材料，夹具的 `covers_vectors` 声明它承担的向量。预留向量不能计入已验证集合。工具路径只记录在内部清单中。

每条新用例用 `(fixture_ref, case_id)` 定位。同一具名入口跨文件也不能重名。使用符合 `^[a-z][a-z0-9_]*$` 的业务名称，共享初态的变体另用 `variant_id`。不能把评审编号或行号写进名称。输入与期望由作者分别声明。签名、内容寻址标识和派生字节可以从固定种子与原文生成。生成器通过 `FIXTURE_BUILD` 声明依赖和输出，规范化使用 `reference_json.jcs_bytes`。含手工内容的源文档不能作为可删空产物登记。将混合文件的派生检查加入 `MIXED_BUILD`，以 `--check` 只读核对。具名参考执行器在 [检查器清单](data/release-tool-manifest.json) 注册，执行 `--case-results` 时输出 JSON 数组，每项只包含 `case_id` 和实际完成的 `assertions` 数量。

安全证据路径的对象成员按 JSON Pointer 转义。数组段使用 `@字段=值`，必须唯一匹配。新用例写作 `/cases/@case_id=expiry_race/expect`，变体写作 `/cases/@case_id=claim/variants/@variant_id=expired`。迁移中的存量路径仍可能指定其他字段。数组下标、无匹配或多匹配都会失败。SDK 判定点由用例的 `covers_decision_points` 指向已登记条款，要求多例共同成立时在 profile 中列全 `required_case_refs`。

### 完整示例 · 首次接纳在事务锁内到期

1. 以 [Applet 配置规范](../spec/v1/zh/extensions/applet-management-source.md) 和 [Realm 主体创建规则](../spec/v1/zh/extensions/realm-actors.md) 为依据，在 [人工场景源](data/applet-management-scenarios.json) 增加 `expiry_race`。时间值均为相对同一原点的毫秒。候选在 1000 到期，审批在 900 完成。初始没有接纳结果。
2. 在 999 执行 `retain_configuration_source` 并断言 `pending`，在 1000 通过配置入口执行 `admit`，当轮必须返回 HTTP 200 和 `denied`。再执行 `recover`，核对终态及已验签原件。最终逐项断言 Event、Commit、六类当前态行、配额和已消费 nonce 均为零。与之配对的 `last_millisecond` 在 999 成功，能排除总是拒绝的实现。
3. 执行 `python tools/artifact_pipeline.py generate` 并审查 [公开夹具](../spec/v1/artifacts/fixtures/applet-management-source-fixture.json) 差异。仅在明确核对变更范围后更新对应文件的 SHA-256 行。检查命令不会修补摘要。
4. 运行 `python -m tools.checks.check_applet_management_source --case-results`，核对该 ID 恰有一条非零断言记录。运行 `python -m unittest tools.tests.contracts.test_fixture_governance` 检验删除留存、错误放行或遗留待决状态都能触发失败。
5. 执行 `python -m tools.checks.check_fixture_digests --check`、`python -m tools.checks.check_vector_registry_traceability` 和 `python -m tools.checks.check_artifact_determinism --check`。在 Cotest 仓执行 `cargo test -p cotest --lib named_preflight_reference_contracts_are_order_independent` 核对重排与重复身份。参考模型只报告 `in_tree_contract`。独立实现仍需在各自层级确认事务原子性和跨站恢复。

## 夹具编写指南

先从 `spec/v1/artifacts/registry/vector-registry.json` 找到适用向量、角色、Profile 和执行入口。确认本例验证的判定、需要的生产消费者和可观察副作用。区分直接必需、继承适用和可选覆盖。不得把接线缺口改成保留向量。

1. 在 `spec/v1/artifacts/fixtures/` 中定位声明入口的夹具。手写场景直接编辑源文件。混合或生成夹具先在 `tools/artifact_pipeline.py` 找到源数据与生成器。手工声明业务预期，派生工具只计算确定性字节和引用。
2. 用稳定的业务标识作为 `case_id`，匹配 `^[a-z][a-z0-9_]*$`。同一入口的各文件、各分组之间也要查重。嵌套变体按所属用例内唯一的 `variant_id` 定位。证据路径写成 `/cases/@case_id=example/variants/@variant_id=retry`。展示名、协调任务号、数组位置都不能充当身份。时间线中的动作仍按声明顺序执行。
3. 明确初态、输入、时间依据、执行步骤、预期判定和副作用。拒绝用例写明错误和禁止产生的写入。结构用例声明 schema 引用、实例和有效性。已知答案测试固定原始输入、规范字节、域和派生输出。对照测试至少改变一个会影响判定的输入。
4. 在对应检查器中独立执行判定。使用公共参考入口的套件须同步 `data/named-case-contracts.json` 的分组及 ID 清单，并核对 `data/release-tool-manifest.json`。逐例返回 ID 和实际断言数。生产层执行结果按实现与层级单独登记，参考检查不能核销生产义务。
5. 检查旧新身份、下游消费者、判定点引用和生成差异。仅在人工审核具体差异后同步对应夹具的摘要。重排用例、删除一例、重复 ID、移除 ID、篡改预期和零断言均需回归。重排应保留同一结果集，其余故障应被拒绝。

### 新增一例的完整示例

以 `private-client-state-fixture.json` 中已登记的 `lost_lock_reply` 为例。复现时在独立检出中完成以下步骤，已有该例时不要重复追加。

```json
{
  "case_id": "lost_lock_reply",
  "action": "dispatch",
  "input": ["prepare", "lose_lock_reply", "restart", "recover", "send"],
  "expected": [1, 1, "sent"],
  "vector_id": "ak.vector.account.private_dispatch.v1"
}
```

初态为待发送、修订号 1、执行设备 A，无本地候选。准备时冻结原件。服务端取得锁后响应丢失，重启清空进程内状态。恢复须匹配已锁定的候选和同一执行设备，然后发送原件。预期依次为一次准备、一份被接纳的原件、本地状态为已发送。把第二项改成 2 必须失败。

将该对象加入 `cases`，确认向量在 `covers_vectors` 中且注册表回指本文件。将 ID 加入参考目录该文件的 `sections.cases`。检查 `check_fixture_cases.run` 将动作与输入传给独立状态机、再与预期比较。Cotest 在 `src/conformance/named_suite_audit.rs` 为 `ak.suite.account.private_state.v1` 注册本文件的 `/cases`，按 ID 核对返回集合。以下命令从协议仓根目录运行，最后一条要求相邻 Cotest 检出。

```sh
python -B -m tools.checks.check_fixture_cases --case-results private-client-state-fixture.json
python -B -m unittest tools.tests.contracts.test_named_contracts tools.tests.contracts.test_private_client_state
python -B -m tools.checks.check_vector_registry_traceability
python -B -m tools.checks.check_fixture_digests --check
python -B -m tools.checks.check_artifact_determinism --check
cargo test --manifest-path ../cotest/Cargo.toml -p cotest-suite-evidence -- --nocapture
```

检查输出中本例恰好出现一次、断言数大于零，且参考账本的未映射、未执行、失败、零断言各为零。正式验收还须另核生产层证据。
