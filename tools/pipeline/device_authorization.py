"""Generate the admission and retained-state branches from one authorization table."""
import json

# Generation, author, required fields, submission-only fields.
BRANCHES = {
    "registration_anchor": ({"const": 1}, "did_core_id", ("account_generation_certificate",), ()),
    "pcr_recovery": ({"minimum": 2}, "did_core_id",
                     ("account_generation_certificate", "recovery_session_id"), ()),
    "accepted_device": ({"minimum": 1}, "device_id",
                        ("endpoint_capability_certificate", "pairing_challenge_transcript_digest",
                         "pairing_proof_context", "expires_at", "device_signature"), ()),
    "reconfirmation": ({"minimum": 2}, "device_id",
                       ("endpoint_capability_certificate", "expires_at"), ()),
}


def rules(fields, *, snapshot=False):
    exclusive = {f for _, _, required, transient in BRANCHES.values()
                 for f in required + transient} - {"expires_at", "scopes"}
    for kind, (generation, author, required, transient) in BRANCHES.items():
        keys = required if snapshot else required + transient
        props = {"authorized_by": {"$ref": "./common-ids.schema.json#/$defs/" + author},
                 "authorized_device_generation": generation}
        if "expires_at" in keys:
            props["expires_at"] = {"$ref": "./time.schema.json#/$defs/timestamp"}
        if kind == "accepted_device":
            props["device_signature"] = {"$ref": "./string-profiles.schema.json#/$defs/ed25519_signature"}
        if not snapshot:
            props["scopes"] = {"$ref": "./applet-package.schema.json#/$defs/non_empty_string_array"}
        branch = {"required": list(keys), "properties": props}
        forbidden = sorted((exclusive & set(fields)) - set(keys))
        if forbidden:
            branch["not"] = {"anyOf": [{"required": [f]} for f in forbidden]}
        yield {"if": {"properties": {"authorization_binding_kind": {"const": kind}},
                      "required": ["authorization_binding_kind"]}, "then": branch}


def synchronize(root, *, check):
    base = root / "spec/v1/artifacts/schemas"
    event, current = [base / (name + ".schema.json") for name in ("event-payload", "current-state")]
    schemas = {p: json.loads(p.read_text(encoding="utf-8")) for p in (event, current)}
    payload = schemas[event]["$defs"]["device_authorize_payload"]
    state = schemas[current]["$defs"]["device_authorization_value"]
    state["properties"].pop("applet_id", None)
    for key in ("account_generation_certificate", "endpoint_capability_certificate"):
        state["properties"][key] = payload["properties"][key]
    for target in (payload, state):
        if "device_signature" in target["required"]:
            target["required"].remove("device_signature")
        target["allOf"] = list(rules(target["properties"], snapshot=target is not payload))
    for path, schema in schemas.items():
        if schema != json.loads(path.read_text(encoding="utf-8")):
            if check:
                raise ValueError(f"stale device authorization branches in {path.name}")
            path.write_text(json.dumps(schema, ensure_ascii=False, indent=2) + "\n",
                            encoding="utf-8", newline="\n")
