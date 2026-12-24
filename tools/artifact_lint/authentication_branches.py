"""Audit every HTTP transport alternative and the signed device-authorization fields."""
from collections import Counter
import json
from .core import ARTIFACTS, TOOLS_ROOT


def authentication_errors(operations, schemes, domains, payload, cert, inventory):
    expected = Counter((op, tuple(group["security_schemes"]))
                       for group in inventory["transport"] for op in group["operations"])
    actual = Counter()
    for operation in operations:
        name = operation["operation_id"]
        for branch in operation["http_binding"]["security"] or [{}]:
            key = name, tuple(sorted(branch))
            actual[key] += 1
            if actual[key] != 1 or not set(branch) <= set(schemes):
                yield f"duplicate or unknown authentication branch {key}"
    if expected != actual:
        yield f"authentication drift: missing {expected-actual}, unexpected {actual-expected}"

    source = "./endpoint_capability_certificate/candidate_pop_signature"
    device = "./device_signature"
    branches = inventory["device_authorize_payload"]
    conditions = {c["if"]["properties"]["authorization_binding_kind"]["const"]: c["then"]
                  for c in payload["allOf"]}
    if set(conditions) != set(branches) or len(conditions) != len(payload["allOf"]):
        yield "device proof branches differ from authorization conditions"
    descriptors = {d["domain"]: d["transcript_descriptor"] for d in domains
                   if d["primitive"] == "detached_signature"}
    for kind, fields in branches.items():
        required = set(payload["required"]) | set(conditions.get(kind, {}).get("required", []))
        targets = {device} if kind == "accepted_device" else set()
        if "account_generation_certificate" in required:
            targets.add("./account_generation_certificate/anchor_device_pop_signature")
        if "endpoint_capability_certificate" in required and "candidate_pop_signature" in cert["required"]:
            targets.add(source)
        forbidden = conditions.get(kind, {}).get("not", {}).get("anyOf", [])
        if (set(fields) != targets or ("device_signature" in required) != (device in targets)
                or ({"required": ["device_signature"]} in forbidden) != (device not in targets)):
            yield f"{kind}: incomplete proof sources"
        for path, entry in fields.items():
            domain = entry.get("transcript_descriptor_id")
            descriptor = descriptors.get(domain, {})
            if (set(entry) != {"transcript_descriptor_id"}
                    or not descriptor.get("positive_negative_vector_refs")
                    or path != device and descriptor.get("proof_field_path") != "/" + path.split("/")[-1]):
                yield f"{kind}: unresolved descriptor {domain}"
        if kind == "accepted_device" and fields.get(device) != {
            "transcript_descriptor_id": "ak.device_authorize_accepted_device_possession_proof.v1"
        }:
            yield "pairing requires an independent target proof"


def check(lint, operations, domains):
    path = TOOLS_ROOT / "data/registries/authentication-branches.json"

    def load(name):
        return json.loads((ARTIFACTS / name).read_text(encoding="utf-8"))

    try:
        schemes = load("registry/contract-registry.json")["http_openapi"]["document"]["components"]["securitySchemes"]
        payload = load("schemas/event-payload.schema.json")["$defs"]["device_authorize_payload"]
        cert = load("schemas/endpoint-auth-bundle.schema.json")["$defs"]["endpoint_capability_certificate"]
        for error in authentication_errors(operations, schemes, domains, payload, cert,
                                           json.loads(path.read_text(encoding="utf-8"))):
            lint.fail(path, error)
    except (OSError, TypeError, KeyError, ValueError, AttributeError) as exc:
        lint.fail(path, f"authentication inventory unavailable: {exc}")
