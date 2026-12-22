"""Check application sealing contracts against their live schema carriers."""

from .core import ARTIFACTS, load_json


def objects(node, pointer=""):
    if isinstance(node, dict):
        yield pointer, node
        for name, child in node.items():
            yield from objects(child, pointer + "/" + name)
    elif isinstance(node, list):
        for index, child in enumerate(node):
            yield from objects(child, pointer + "/" + str(index))


def check_encryption_surfaces(lint, active_vectors):
    path = ARTIFACTS / "registry/hpke-suite-registry.json"
    registry = load_json(lint, path)
    if not isinstance(registry, dict):
        return
    suites = {r["canonical_id"]: r for r in registry["suites"] if r["status"] == "active"}
    aead = load_json(lint, ARTIFACTS / "registry/aead-profile-registry.json")
    profiles = {r["canonical_id"]: r["algorithm"] for r in aead["profiles"] if r["status"] == "active"}
    schemas = {p.name: load_json(lint, p) for p in (ARTIFACTS / "schemas").glob("*.schema.json")}
    backup = schemas["key-backup.schema.json"]["properties"]["encryption"]
    branches = {
        case["if"]["properties"]["recipient_kind"]["const"]: case["then"]
        for case in backup["allOf"]
        if "enc" in case["then"]["properties"]["aead"].get("required", [])
    }
    carriers = set()
    for name, schema in schemas.items():
        for pointer, node in objects(schema):
            props = node.get("properties", {})
            if "enc" in props or "sealed_key_base64url" in props:
                if name == "key-backup.schema.json" and pointer == "/properties/encryption/properties/aead":
                    for branch in branches:
                        carriers.add(("schemas/" + name, branch))
                else:
                    root = pointer.removesuffix("/properties/entries/items")
                    carriers.add(("schemas/" + name + ("#" + root if root else ""), None))
            for field in props:
                if ("aead" in field and field not in ("aead_profile", "aead")):
                    lint.fail(ARTIFACTS / "schemas" / name, f"unclassified AEAD field: {pointer}/{field}")
            for key in ("aead_profile", "encryption_algorithm", "aead"):
                if key not in props:
                    continue
                field = props[key]
                values = set(field.get("enum", [field.get("const")]))
                if key == "aead_profile":
                    if name == "signal-envelope.schema.json":
                        valid = "mls-ciphersuite-registry.json" in field.get("description", "")
                    elif name == "key-backup.schema.json" and "pattern" in field:
                        valid = field["pattern"].startswith(r"^ak\.aead\.")
                    else:
                        valid = bool(values) and values <= profiles.keys()
                elif key == "aead":
                    valid = name == "key-backup.schema.json"
                elif "$ref" in field:
                    valid = name == "call-transcript-artifact.schema.json" and field["$ref"].endswith(
                        "call-recording-artifact.schema.json#/$defs/recording_encryption/properties/encryption_algorithm")
                elif name == "content-encryption.schema.json":
                    valid = values == {"aes128_gcm"}
                else:
                    valid = bool(values) and values <= {
                        "mls_exporter_aead_" + alg + mode
                        for alg in ("xchacha20poly1305", "aes_256_gcm") for mode in ("", "_stream")
                    }
                if not valid:
                    lint.fail(ARTIFACTS / "schemas" / name, f"unregistered AEAD source: {pointer}/{key}")
    seen = set()
    names = set()
    default = "ak.hpke_x25519_aead_chacha20poly1305.v1"
    recovery = schemas["recovery-policy.schema.json"]["$defs"]["recovery_key_agreement_entry"]
    policy = set(recovery["properties"]["hpke_suites"]["items"]["enum"])
    for row in registry["surface_profiles"]:
        name = row["surface_id"]
        ref = row["schema_ref"]
        recipient = row.get("recipient_kind")
        carrier = ref, recipient
        if name in names or carrier in seen:
            lint.fail(path, f"duplicate HPKE surface: {name}")
        seen.add(carrier)
        names.add(name)
        allowed = row["allowed_hpke_suites"]
        split = bool(recipient) or name == "realm_actor_content_backup_sealed_handover"
        if not (row.get("hpke_info") and row.get("hpke_aad")
                and row.get("info_equals_aad") is (not split)
                and (row["hpke_info"] != row["hpke_aad"]) == split
                and row.get("vector_id") in active_vectors
                and (ARTIFACTS.parent / row["defined_in"]).is_file()
                and row.get("default_hpke_suite") == default
                and default in allowed and len(set(allowed)) == len(allowed)
                and set(allowed) <= suites.keys()
                and set(allowed) == (policy if recipient == "recovery_public_key" else {default})):
            lint.fail(path, f"invalid HPKE transcript, vector or suite selection: {name}")
        selector = row.get("selector_field")
        required = name != "mls_history_grant" and recipient != "recovery_public_key"
        if row.get("selector_required") is not required:
            lint.fail(path, f"invalid HPKE selector presence: {name}")
        if recipient:
            branch = branches.get(recipient, {})
            valid = (selector == "encryption.hpke_suite"
                     and ("hpke_suite" in branch.get("required", [])) == required)
            if required:
                valid = valid and branch["properties"]["hpke_suite"].get("const") == default
            else:
                valid = valid and backup["properties"]["hpke_suite"].get("$ref") == (
                    "./recovery-policy.schema.json#/$defs/recovery_key_agreement_entry/properties/hpke_suites/items"
                )
        elif name == "mls_history_grant":
            valid = selector is None
        else:
            file, _, definition = ref.partition("#/$defs/")
            target = schemas.get(file.removeprefix("schemas/"), {}).get("$defs", {}).get(definition, {})
            valid = (selector in target.get("required", [])
                     and target.get("properties", {}).get(selector, {}).get("const") == default)
        if not valid:
            lint.fail(path, f"invalid HPKE selector: {name}")
    if names != {"mls_history_grant", "file_transfer_key_envelope", "realm_actor_content_backup_sealed_handover",
                 *("key_backup_" + branch for branch in branches)}:
        lint.fail(path, "unknown or missing HPKE application surface")
    if seen != carriers:
        lint.fail(path, f"HPKE sealing surface mismatch: {seen ^ carriers}")
