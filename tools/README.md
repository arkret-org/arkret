# 协议工具分层与入口

`tools/` 顶层只保留 5 个根文件（`__init__.py`、`README.md`、`requirements.txt`、`release_gate.py`、`artifact_pipeline.py`）与 6 个职责子目录：

- `pipeline/`：派生投影、同步、规范摘要刷新与发布清单加载核心模块。
- `artifact_lint/`：机器工件与规范正文（`prose_lint.py`）结构／语义检查包。
- `checks/`：独立契约不变量、密码学 KAT 与流水线注册的正式检查套件（`check_*.py`）。
- `generators/`：确定性 KAT 夹具／声明生成器与共享原像库（`lib/`）。
- `data/`：统一收口全部工具侧 JSON 规则、台账、锁与豁免配置（`naming/`、`registries/`、`exemptions/`）。
- `tests/`：全部工具自测与契约负例回归（`pipeline/`、`lint/`、`contracts/`），仅由严格模式发现执行，避免与默认流水线重复。

## 常用验证入口

- 默认发布门禁：`python tools/release_gate.py`（执行 `artifact_pipeline.py check` 与站点 `crossref`）。
- 严格发布门禁运行 `python tools/release_gate.py --strict --base-ref origin/main`。基线取目标分支已接受提交，检查命名覆盖退化并运行工具单测。
- 命名覆盖检查：`python -m tools.checks.check_naming_coverage --require-full`。
- 确定性生成检查：`python -m tools.checks.check_artifact_determinism`。
- 工件生成：`python tools/artifact_pipeline.py generate`。
- 候选操作闭包锁刷新：`python tools/artifact_pipeline.py refresh-operation-closure-locks`。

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
