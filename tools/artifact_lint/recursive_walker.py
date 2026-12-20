"""Three-state four-tuple recursive JSON Schema graph evaluator with deferred cycle settlement.

Implements ruling 2026-12-20-0808 section 2.2:
- Cache key is the four-tuple:
  (document_id, schema_node_pointer, applicable_rule_id, decision_affecting_context)
- Node states are strictly VISITING, VERIFIED_PASS, VERIFIED_FAIL.
- Cycles encountered while VISITING are recorded as pending dependencies and never
  prematurely cached as VERIFIED_PASS; settlement occurs only when the strongly
  connected recursion component finishes all local checks and external dependencies,
  propagating VERIFIED_FAIL along reverse dependency edges.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

VISITING = "VISITING"
VERIFIED_PASS = "VERIFIED_PASS"
VERIFIED_FAIL = "VERIFIED_FAIL"

EvalKey = tuple[str, str, str, Any]


@dataclass(frozen=True)
class NamingDiagnostic:
    rule_id: str
    document_id: str
    json_pointer: str
    property_name: str
    branch_signature: str
    reason: str

    def semantic_key(self) -> tuple[str, str, str, str]:
        return (self.rule_id, self.property_name, self.branch_signature, self.reason)


def resolve_pointer(document: Any, pointer: str) -> Any:
    node = document
    if not pointer or pointer in ("#", "/"):
        return node
    clean = pointer.lstrip("#")
    if not clean.startswith("/"):
        raise KeyError(f"invalid JSON pointer {pointer!r}")
    for raw in clean[1:].split("/"):
        token = raw.replace("~1", "/").replace("~0", "~")
        if isinstance(node, dict) and token in node:
            node = node[token]
        elif isinstance(node, list) and token.isdigit() and int(token) < len(node):
            node = node[int(token)]
        else:
            raise KeyError(f"unresolved JSON pointer {pointer!r} at {token!r}")
    return node


def resolve_ref(
    documents: dict[str, Any], current_doc: str, ref: str
) -> tuple[str, str, Any] | None:
    target_doc, sep, fragment = ref.partition("#")
    if target_doc:
        doc_id = target_doc.removeprefix("./").rsplit("/", 1)[-1]
    else:
        doc_id = current_doc
    doc = documents.get(doc_id)
    if doc is None:
        return None
    ptr = ("/" + fragment.lstrip("/")) if (sep and fragment.lstrip("/")) else ""
    try:
        target = resolve_pointer(doc, ptr)
    except KeyError:
        return None
    return doc_id, ptr, target


def canonical_branch_signature(node: Any) -> str:
    if not isinstance(node, dict):
        return repr(node)
    if "$ref" in node:
        return f"$ref:{node['$ref']}"
    props = sorted((node.get("properties") or {}).keys())
    req = sorted(node.get("required") or [])
    kind = node.get("type", "")
    const = node.get("const", "")
    return f"type={kind}|const={const}|req={','.join(req)}|props={','.join(props)}"


class ThreeStateSchemaEvaluator:
    """Evaluate a local predicate across $ref and boolean combinators without cycle-pass leaks."""

    def __init__(self, documents: dict[str, Any]) -> None:
        self.documents = documents
        self.state: dict[EvalKey, str] = {}
        self.diagnostics: dict[EvalKey, tuple[NamingDiagnostic, ...]] = {}

    def evaluate(
        self,
        document_id: str,
        pointer: str,
        rule_id: str,
        context: Any,
        local_check: Callable[[str, str, dict[str, Any], Any], list[NamingDiagnostic]],
        context_transform: Callable[[str, str, dict[str, Any], Any], Any] | None = None,
    ) -> tuple[str, tuple[NamingDiagnostic, ...]]:
        root_key: EvalKey = (document_id, pointer, rule_id, context)
        if self.state.get(root_key) in (VERIFIED_PASS, VERIFIED_FAIL):
            return self.state[root_key], self.diagnostics[root_key]

        index_of: dict[EvalKey, int] = {}
        lowlink: dict[EvalKey, int] = {}
        stack: list[EvalKey] = []
        on_stack: set[EvalKey] = set()
        local_diags: dict[EvalKey, list[NamingDiagnostic]] = {}
        deps_of: dict[EvalKey, list[EvalKey]] = {}
        counter = 0

        def dfs(key: EvalKey) -> None:
            nonlocal counter
            doc_id, ptr, r_id, ctx = key
            index_of[key] = lowlink[key] = counter
            counter += 1
            stack.append(key)
            on_stack.add(key)
            self.state[key] = VISITING

            doc = self.documents.get(doc_id)
            diags: list[NamingDiagnostic] = []
            children: list[EvalKey] = []
            if doc is None:
                diags.append(
                    NamingDiagnostic(r_id, doc_id, ptr or "/", "", "missing_doc", f"unknown document {doc_id}")
                )
            else:
                try:
                    node = resolve_pointer(doc, ptr)
                except KeyError:
                    node = None
                if not isinstance(node, dict):
                    diags.append(
                        NamingDiagnostic(r_id, doc_id, ptr or "/", "", "invalid_node", f"unresolved pointer {ptr}")
                    )
                else:
                    next_ctx = context_transform(doc_id, ptr, node, ctx) if context_transform else ctx
                    diags.extend(local_check(doc_id, ptr, node, next_ctx))

                    ref = node.get("$ref")
                    if isinstance(ref, str):
                        resolved = resolve_ref(self.documents, doc_id, ref)
                        if resolved is None:
                            diags.append(
                                NamingDiagnostic(
                                    r_id, doc_id, ptr or "/", "$ref", f"$ref:{ref}", f"unresolved $ref {ref}"
                                )
                            )
                        else:
                            ref_doc, ref_ptr, _ = resolved
                            children.append((ref_doc, ref_ptr, r_id, next_ctx))

                    for kw in ("allOf", "anyOf", "oneOf"):
                        branches = node.get(kw)
                        if isinstance(branches, list):
                            for idx, branch in enumerate(branches):
                                if isinstance(branch, dict):
                                    child_ptr = f"{ptr}/{kw}/{idx}"
                                    children.append((doc_id, child_ptr, r_id, next_ctx))

                    for kw in ("if", "then", "else", "items", "additionalProperties"):
                        sub = node.get(kw)
                        if isinstance(sub, dict):
                            children.append((doc_id, f"{ptr}/{kw}", r_id, next_ctx))

                    props = node.get("properties")
                    if isinstance(props, dict):
                        for prop_name, prop_node in props.items():
                            if isinstance(prop_node, dict):
                                esc = prop_name.replace("~", "~0").replace("/", "~1")
                                children.append((doc_id, f"{ptr}/properties/{esc}", r_id, next_ctx))

            local_diags[key] = diags
            deps_of[key] = children

            for child in children:
                c_state = self.state.get(child)
                if c_state in (VERIFIED_PASS, VERIFIED_FAIL):
                    continue
                if child not in index_of:
                    dfs(child)
                    lowlink[key] = min(lowlink[key], lowlink[child])
                elif child in on_stack:
                    # Cycle hit: record dependency via lowlink and keep VISITING until SCC root settles!
                    lowlink[key] = min(lowlink[key], index_of[child])

            if lowlink[key] == index_of[key]:
                scc: list[EvalKey] = []
                while True:
                    member = stack.pop()
                    on_stack.remove(member)
                    scc.append(member)
                    if member == key:
                        break
                scc_set = set(scc)
                combined: list[NamingDiagnostic] = []
                seen_diag: set[tuple[str, str, str, str, str, str]] = set()
                for member in scc:
                    for d in local_diags.get(member, []):
                        sig = (d.rule_id, d.document_id, d.json_pointer, d.property_name, d.branch_signature, d.reason)
                        if sig not in seen_diag:
                            seen_diag.add(sig)
                            combined.append(d)
                    for dep in deps_of.get(member, []):
                        if dep in scc_set:
                            continue
                        assert self.state.get(dep) in (VERIFIED_PASS, VERIFIED_FAIL), (
                            f"unsettled external dependency {dep} for {member}"
                        )
                        if self.state[dep] == VERIFIED_FAIL:
                            for d in self.diagnostics[dep]:
                                sig = (
                                    d.rule_id,
                                    d.document_id,
                                    d.json_pointer,
                                    d.property_name,
                                    d.branch_signature,
                                    d.reason,
                                )
                                if sig not in seen_diag:
                                    seen_diag.add(sig)
                                    combined.append(d)
                combined.sort(key=lambda d: (d.semantic_key(), d.document_id, d.json_pointer))
                final_state = VERIFIED_FAIL if combined else VERIFIED_PASS
                final_tuple = tuple(combined)
                for member in scc:
                    self.state[member] = final_state
                    self.diagnostics[member] = final_tuple

        dfs(root_key)
        return self.state[root_key], self.diagnostics[root_key]
