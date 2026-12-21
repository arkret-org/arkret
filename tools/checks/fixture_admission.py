"""Reference decisions for independent admission and object identity."""
import base64
import hashlib
import re


def independent(section, row):
    if section == "control_finality_cases":
        if not row["confirmed"] or not row["dependencies_complete"]:
            return "pending"
        return {"success": "preserve_confirmed_outcome", "rejected": "no_effects"}[row["outcome"]]
    data = row["input"]
    match data["action"]:
        case "compare":
            if data["left"][0] == data["right"][0] and tuple(data["left"]) != tuple(data["right"]):
                return "equal_only_when_principal_id_and_station_id_both_match"
        case "store":
            ledger = {tuple(account): {} for account in data["accounts"]}
            if len(ledger) == 2:
                return "two_independent_station_bound_accounts"
        case "onboard":
            return "reject" if data["station"] == data["deactivated_station"] else "accept_after_full_onboarding"
        case "recover":
            if data["policy"] and data["completed"] and data["generation"] > 1:
                return "reactivate_original_account_and_issue_new_generation_grant"
            return "reject"
        case "live":
            if data.get("revoked"):
                return "reject_new_live"
            if data.get("device") == "pending":
                return "reject"
            if not data.get("evidence", True):
                return "pending"
            if data.get("current_authority"):
                return "authority_commit_then_accept_live"
        case "historical":
            return "eligible" if data["position"] <= data["cut"] else "quarantined"
        case "install":
            return "accept" if data["source"] == data["target"] else "reject"
        case "retry":
            outcomes = {}
            for request in data["requests"]:
                outcomes.setdefault(request, len(outcomes))
            if len(data["requests"]) > 1 and len(outcomes) == 1:
                return "same_result_no_duplicate_effects"
    raise ValueError("unexpected admission input")


def unpadded(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def resolve_epoch(data):
    ref = data["group_state_ref"]
    if re.fullmatch(r"sha256:[0-9a-f]{64}", ref):
        ref = "ak:event:" + unpadded(bytes([1]) + bytes.fromhex(ref[7:]))
    matches = [r for r in data["authenticated_states"] if r["event_id"] == ref and r["accepted_winner"]]
    cut = data.get("checkpoint")
    if len(matches) != 1 or not cut or not cut["authorized"] or cut["event_id"] != ref:
        return None
    state = matches[0]
    if state["epoch"] != cut["epoch"]:
        return None
    if all(state[k] == cut[k] == data[k] for k in ("effective_scope", "genesis_event_id")):
        return state["epoch"]
    return None


def blob(doc, section, row, compare, validator):
    from tools.artifact_lint.blob_content_key import exporter, jcs
    if section == "salt_cases":
        value = row["value"]
        valid = bool(re.fullmatch("[A-Za-z0-9_-]{43}", value)) and unpadded(base64.urlsafe_b64decode(value + "=")) == value
        return compare(valid, row["valid"])
    if section == "descriptor_cases":
        schema = validator("schemas/blob.schema.json#/$defs/encrypted_attachment")
        return compare(schema.is_valid(row["descriptor"]), row["valid"])
    if section == "kats":
        context = row["context"]
        secret = bytes.fromhex(row["content_root_hex"])
        key = exporter(secret, context, row["hash"])
        checks = compare(jcs(context).decode(), row["context_utf8"]) + compare(key.hex(), row["content_key_hex"])
        for field, replacement in row["separation_inputs"].items():
            altered = exporter(secret, {**context, field: replacement}, row["hash"])
            checks += compare(altered != key, True)
        return checks
    identity = row["case_id"]
    alias = next(r for r in doc["cases"] if r["case_id"] == "equivalent_refs")
    if identity == "equivalent_refs":
        digest = hashlib.sha256(row["event_preimage_canonical_bytes_utf8"].encode()).digest()
        return (compare("sha256:" + digest.hex(), row["proof_hash"])
                + compare("ak:event:" + unpadded(bytes([1]) + digest), row["event_id"]))
    if identity in ("historical_epoch", "state_resolution_failure"):
        return sum(compare(resolve_epoch(probe["input"]), probe["expected_epoch"])
                   for probe in alias["resolution_cases"]
                   if (probe["expected_epoch"] is None) == (identity == "state_resolution_failure"))
    if identity == "descriptor_binding":
        return sum(blob(doc, "descriptor_cases", r, compare, validator) for r in doc["descriptor_cases"])
    checks = 0
    for kat in doc["kats"]:
        args = kat["context"]
        secret = bytes.fromhex(kat["content_root_hex"])
        key = exporter(secret, args, kat["hash"])
        if identity == "durable_retry":
            checks += compare(key.hex(), kat["content_key_hex"])
        elif identity != "thumbnail":
            raise ValueError("unknown attachment action")
        separate = {**args, "content_key_salt": kat["separation_inputs"]["content_key_salt"]}
        checks += compare(key != exporter(secret, separate, kat["hash"]), True)
    return checks
