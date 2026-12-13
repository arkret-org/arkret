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
- 严格发布门禁：`python tools/release_gate.py --strict`（额外执行 `unittest discover -s tools/tests -t . -p "test_*.py"`）。
- 命名覆盖检查：`python -m tools.checks.check_naming_coverage --require-full`。
- 确定性生成检查：`python -m tools.checks.check_artifact_determinism`。
- 工件生成：`python tools/artifact_pipeline.py generate`。
- 候选操作闭包锁刷新：`python tools/artifact_pipeline.py refresh-operation-closure-locks`。

## 人工维护 CLI 清单

以下维护入口保留为人工运行的公开 CLI，不要求每次验证重复生成：

- `python -m tools.pipeline.refresh_normative_title_inventory`：协议复核确认标题增删后刷新具名规范标题库存。
- `python tools/artifact_pipeline.py refresh-normative-clause-digests AK-NC-001`：预览具名条款摘要；复核原章节与向量证据后加 `--reviewed` 保存，不随 `generate` 自动覆盖。
- `python tools/generators/regenerate_did_webvh_witness_fixture.py`：从固定测试种子重新生成 did:webvh witness 原始字节向量。
- `python tools/generators/regenerate_crypto_signature_fixture.py --check`：核对原签名算法向量及六个 LF 域的确定性字节。
- `python tools/generators/regenerate_session_grant_fixture.py --check`：核对 SessionGrant KAT 向量而不写文件。
- `python tools/generators/regenerate_recovery_transcript_fixture.py --check`：核对恢复因子签名 transcript 向量而不写文件。

这些命令不授予服务实现、数据库或跨站运行验收。过程日志放本项目已忽略的 `artifacts/`，不得在仓库根目录落临时文件。
