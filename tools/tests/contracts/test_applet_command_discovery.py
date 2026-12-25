"""Executable contract checks for Applet static command discovery and public Bot surface reads."""

from __future__ import annotations

import copy
import hashlib
import json
import re
import sys
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.generators.lib.reference_json import jcs_bytes

ARTIFACTS = ROOT / "spec" / "v1" / "artifacts"
SCHEMAS = ARTIFACTS / "schemas"
FIXTURE_PATH = ARTIFACTS / "fixtures" / "applet-command-discovery-fixture.json"
ENTRYPOINT = "ak.suite.applet.command_discovery.v1"
EPOCH_DOMAIN = b"arkret-applet-registration-epoch-v1\n"
BOT_COMMAND_BODY_RE = re.compile(
    r"^@\S+[ \t]+/([a-z][a-z0-9_]{0,31}(?:\.[a-z][a-z0-9_]{0,31}){0,3})\Z"
)


def _schema_registry() -> Registry:
    registry = Registry()
    for path in sorted(SCHEMAS.glob("*.schema.json")):
        doc = json.loads(path.read_text(encoding="utf-8"))
        resource = Resource.from_contents(doc)
        if "$id" in doc:
            registry = registry.with_resource(doc["$id"], resource)
        registry = registry.with_resource(path.name, resource)
        registry = registry.with_resource(f"https://arkret.org/v1/schemas/{path.name}", resource)
    return registry


def _validator(schema_file: str, fragment: str = "") -> Draft202012Validator:
    target = {"$ref": f"https://arkret.org/v1/schemas/{schema_file}{fragment}"}
    return Draft202012Validator(target, registry=_schema_registry())


def _validate_catalog_semantics(catalog: dict) -> bool:
    if len(jcs_bytes(catalog)) > 32768:
        return False
    commands = catalog.get("commands", [])
    keys = [cmd["command_key"] for cmd in commands]
    if keys != sorted(keys) or len(keys) != len(set(keys)):
        return False
    for cmd in commands:
        contexts = cmd["contexts"]
        if contexts != sorted(contexts) or len(contexts) != len(set(contexts)):
            return False
        params = cmd.get("parameters", [])
        pkeys = [p["parameter_key"] for p in params]
        if len(pkeys) != len(set(pkeys)):
            return False
        for param in params:
            kind = param["parameter_kind"]
            if kind == "integer":
                if param["min_value"] > param["max_value"]:
                    return False
                if "default_value" in param and not (
                    param["min_value"] <= param["default_value"] <= param["max_value"]
                ):
                    return False
            elif kind == "string":
                if "default_value" in param and len(param["default_value"]) > param["max_code_point_count"]:
                    return False
            elif kind == "enum":
                opt_keys = [o["option_key"] for o in param["options"]]
                if opt_keys != sorted(opt_keys) or len(opt_keys) != len(set(opt_keys)):
                    return False
                if "default_value" in param and param["default_value"] not in opt_keys:
                    return False
    return True


def _evaluate_public_surface(
    *,
    caller_joined: bool,
    collaboration_realm: bool,
    bot_joined: bool,
    owner_status: str,
    governance_status: str,
    visibility: str,
    install_active: bool,
    runtime_fenced: bool,
    widget_fenced: bool,
    serve_denied: bool,
    has_widget_decl: bool,
    catalog: dict,
):
    if not (
        caller_joined
        and collaboration_realm
        and bot_joined
        and owner_status == "active"
        and governance_status == "active"
        and visibility == "public"
        and install_active
        and not runtime_fenced
        and not serve_denied
    ):
        return "not_found", None
    widget_allowed = (not widget_fenced) and has_widget_decl
    allowed = [
        cmd["command_key"]
        for cmd in catalog["commands"]
        if cmd["binding"]["kind"] != "widget" or widget_allowed
    ]
    if not allowed:
        return "not_found", None
    return "applet_public_bot_surface", {
        "widget_commands_allowed": widget_allowed,
        "allowed_command_keys": allowed,
    }


def _match_bot_message(
    *,
    event_kind: str,
    has_external_ref: bool,
    sender_kind: str,
    stream_position: int,
    floor: int,
    content_kind: str,
    mentions: list[dict],
    audience_mentions: list,
    body: str,
    self_bot_actor: dict,
    allowed_bot_message_keys: set[str],
) -> str | None:
    if (
        event_kind != "ak.message.create"
        or has_external_ref
        or sender_kind != "account"
        or stream_position <= floor
        or content_kind != "ak.content.text"
        or len(mentions) != 1
        or mentions[0].get("subject_actor_id") != self_bot_actor
        or audience_mentions
    ):
        return None
    matched = BOT_COMMAND_BODY_RE.fullmatch(body)
    if not matched:
        return None
    key = matched.group(1)
    return key if key in allowed_bot_message_keys else None


def run_named_suite(fixture: dict) -> tuple[list[str], list[dict[str, object]]]:
    errors: list[str] = []
    results: list[dict[str, object]] = []
    if fixture.get("runner") != {"kind": "named_suite", "entrypoint": ENTRYPOINT}:
        errors.append("unexpected runner metadata")
    if fixture.get("covers_vectors") != ["ak.vector.applet.command_discovery.v1"]:
        errors.append("unexpected covers_vectors")

    cases = {row["case_id"]: row for row in fixture.get("cases", [])}
    catalog_validator = _validator("applet-package.schema.json", "#/$defs/command_catalog")
    package_validator = _validator("applet-package.schema.json")
    epoch_validator = _validator("applet-registration-epoch-transcript.schema.json")
    exact_req_validator = _validator(
        "exact-current-state-read.schema.json",
        "#/$defs/exact_current_state_read_request_body",
    )
    exact_resp_validator = _validator(
        "exact-current-state-read.schema.json",
        "#/$defs/exact_current_state_read_response_body",
    )
    launch_validator = _validator("applet-widget-command-launch.schema.json")
    profile_validator = _validator("realm-actor.schema.json", "#/$defs/profile")

    # Case 1: valid catalog + epoch binding
    c1 = cases["catalog_requires_profile_and_binds_registration_epoch"]
    catalog = c1["input"]["command_catalog"]
    if not catalog_validator.is_valid(catalog) or not _validate_catalog_semantics(catalog):
        errors.append("valid command_catalog failed schema or semantic check")
    epoch_fixture = json.loads(
        (ARTIFACTS / "fixtures" / "applet-registration-epoch-fixture.json").read_text(encoding="utf-8")
    )
    base_transcript = copy.deepcopy(epoch_fixture["positive"]["transcript"])
    t1 = copy.deepcopy(base_transcript)
    t1["security_policy"]["claimed_profiles"] = sorted(
        set(t1["security_policy"]["claimed_profiles"])
        | {"ak.profile.applet_commands.v1", "ak.profile.applet_widget.v1"}
    )
    t1["security_policy"]["command_catalog"] = catalog
    if not epoch_validator.is_valid(t1):
        errors.append("epoch transcript with command_catalog failed validation")
    t2 = copy.deepcopy(t1)
    t2["security_policy"]["command_catalog"]["commands"][0]["title"] = "Updated Help Title"
    h1 = hashlib.sha256(EPOCH_DOMAIN + jcs_bytes(t1)).hexdigest()
    h2 = hashlib.sha256(EPOCH_DOMAIN + jcs_bytes(t2)).hexdigest()
    if h1 == h2:
        errors.append("command_catalog mutation did not alter registration_epoch")
    t_missing = copy.deepcopy(t1)
    del t_missing["security_policy"]["command_catalog"]
    if epoch_validator.is_valid(t_missing):
        errors.append("epoch transcript claiming applet_commands without catalog must fail")
    results.append({"case_id": c1["case_id"], "assertions": 5})

    # Case 2: negative schema/semantic rejections
    c2 = cases["unsorted_duplicate_or_mismatched_context_catalog_rejected"]
    unsorted = copy.deepcopy(catalog)
    unsorted["commands"].reverse()
    if _validate_catalog_semantics(unsorted):
        errors.append("unsorted command_key order must fail semantic validation")
    dup_param = copy.deepcopy(catalog)
    dup_param["commands"][1]["parameters"].append(
        copy.deepcopy(dup_param["commands"][1]["parameters"][1])
    )
    if _validate_catalog_semantics(dup_param):
        errors.append("duplicate parameter_key must fail semantic validation")
    bad_ctx = copy.deepcopy(catalog)
    bad_ctx["commands"][1]["contexts"] = ["composer", "message"]
    if catalog_validator.is_valid(bad_ctx):
        errors.append("context_message_ref outside exclusive message context must fail")
    bad_bot_msg = copy.deepcopy(catalog)
    bad_bot_msg["commands"][0]["parameters"] = [
        {
            "parameter_key": "query",
            "title": "Query",
            "parameter_kind": "string",
            "parameter_required": True,
            "max_code_point_count": 64,
        }
    ]
    if catalog_validator.is_valid(bad_bot_msg):
        errors.append("bot_message with arbitrary string parameter must fail")
    pkg_doc = {
        "schema": "ak.schema.applet_package.v1",
        "package_handle": "github-applet-v1",
        "applet_id": "ak:applet:01904100-0000-7000-8000-000000000001",
        "service_id": "ak:did_core:webvh:z5ApPLeTnL4rP2vXkBqM9wTyHfJgRdN3sV6cKuYi5oXtAeB1Z",
        "controller_principal_id": "ak:did_core:webvh:z2dmjQyDxVnosYTzHAMbzYDRZkVrD32ea9Sr2XNs8NkgMB5mn",
        "base_url": "https://applet.example/applet",
        "claimed_profiles": [
            "ak.profile.applet_commands.v1",
            "ak.profile.applet_service.v1",
        ],
        "protocols": ["github"],
        "namespaces": {"realms": [], "handles": []},
        "requested_scopes": ["ak.message.create"],
        "endpoint_policy": {"endpoints": [{"method": "POST", "path": "/transactions"}]},
        "webhook_signature_policy": {
            "kind": "http_message_signature",
            "key_ref": "did:webvh:z5ApPLeTnL4rP2vXkBqM9wTyHfJgRdN3sV6cKuYi5oXtAeB1Z:applet.example#server-key-1",
            "accepted_signature_algorithms": ["ed25519"],
        },
        "events_subscribed": True,
        "signals_subscribed": False,
        "rate_limited": True,
        "limits": {"max_transaction_event_count": 16, "max_payload_bytes": 65536},
        "ghost_policy": {"enabled": False},
        "delegation_policy": {"enabled": False},
        "e2ee_policy": {"enabled": False},
        "command_catalog": catalog,
        "package_digest": "sha256:" + "2" * 64,
        "registration_epoch": "sha256:" + "3" * 64,
        "created_at": "2026-12-25T00:00:00.000Z",
        "proof": {
            "verification_method": "did:webvh:z2dmjQyDxVnosYTzHAMbzYDRZkVrD32ea9Sr2XNs8NkgMB5mn:acme.example#controller-key-1",
            "created_at": "2026-12-25T00:00:00.000Z",
            "signature": "A" * 86,
        },
    }
    if package_validator.is_valid(pkg_doc):
        errors.append("widget command without ak.profile.applet_widget.v1 and widget must fail")
    results.append({"case_id": c2["case_id"], "assertions": 5})

    # Case 3: public bot surface exact read + fences + realm actor profile applet_interaction
    c3 = cases["public_bot_surface_gates_on_active_join_public_and_fences"]
    inp3 = c3["input"]
    bot_actor = {
        "kind": "realm",
        "realm_actor_id": {"realm_id": inp3["realm_id"], "bot_id": inp3["bot_id"]},
    }
    bot_profile = {
        "display_name": "GitHub Issue Bot",
        "applet_interaction": {
            "effective_scope": {"kind": "realm", "realm_id": inp3["realm_id"]},
            "interaction_visibility": "public",
        },
    }
    if not profile_validator.is_valid(bot_profile):
        errors.append("RealmActorProfile with applet_interaction failed validation")
    req = {
        "stream_ref": {"kind": "realm", "realm_id": inp3["realm_id"]},
        "selector": {"kind": "applet_public_bot_surface", "actor_id": bot_actor},
    }
    if not exact_req_validator.is_valid(req):
        errors.append("applet_public_bot_surface exact read request failed validation")
    bad_req = {
        "stream_ref": {"kind": "realm_control", "realm_id": inp3["realm_id"]},
        "selector": {"kind": "applet_public_bot_surface", "actor_id": bot_actor},
    }
    if exact_req_validator.is_valid(bad_req):
        errors.append("applet_public_bot_surface on realm_control stream must fail")
    status_ok, surf_ok = _evaluate_public_surface(
        caller_joined=True,
        collaboration_realm=True,
        bot_joined=True,
        owner_status="active",
        governance_status="active",
        visibility="public",
        install_active=True,
        runtime_fenced=False,
        widget_fenced=True,
        serve_denied=False,
        has_widget_decl=True,
        catalog=catalog,
    )
    if status_ok != "applet_public_bot_surface" or surf_ok["allowed_command_keys"] != ["help"]:
        errors.append("widget fence did not strip widget commands while retaining bot_message")
    resp = {
        "status": "applet_public_bot_surface",
        "realm_id": inp3["realm_id"],
        "selector": req["selector"],
        "governance_generation": "0",
        "effective_stream_head": {
            "stream_ref": req["stream_ref"],
            "commit_id": inp3["commit_id"],
            "stream_position": 12,
        },
        "surface": {
            "applet_id": inp3["applet_id"],
            "service_id": inp3["service_id"],
            "registration_event_id": inp3["registration_event_id"],
            "registration_epoch": inp3["registration_epoch"],
            "profile": {
                "display_name": "GitHub Issue Bot",
            },
            "widget_commands_allowed": surf_ok["widget_commands_allowed"],
            "allowed_command_keys": surf_ok["allowed_command_keys"],
        },
    }
    if not exact_resp_validator.is_valid(resp):
        errors.append("applet_public_bot_surface response failed schema validation")
    for kwargs in (
        {"bot_joined": False},
        {"visibility": "private"},
        {"owner_status": "paused"},
        {"runtime_fenced": True},
        {"serve_denied": True},
        {"collaboration_realm": False},
    ):
        base_kwargs = dict(
            caller_joined=True,
            collaboration_realm=True,
            bot_joined=True,
            owner_status="active",
            governance_status="active",
            visibility="public",
            install_active=True,
            runtime_fenced=False,
            widget_fenced=False,
            serve_denied=False,
            has_widget_decl=True,
            catalog=catalog,
        )
        base_kwargs.update(kwargs)
        st, _ = _evaluate_public_surface(**base_kwargs)
        if st != "not_found":
            errors.append(f"inactive gate {kwargs} must return not_found")
    results.append({"case_id": c3["case_id"], "assertions": 11})

    # Case 4: bot_message grammar, floor, and loop prevention
    c4 = cases["bot_message_enforces_single_mention_floor_and_human_sender"]
    floor = c4["input"]["command_consumption_floor"]
    base_msg = dict(
        event_kind="ak.message.create",
        has_external_ref=False,
        sender_kind="account",
        stream_position=11,
        floor=floor,
        content_kind="ak.content.text",
        mentions=[{"kind": "mention", "subject_actor_id": bot_actor}],
        audience_mentions=[],
        body=c4["input"]["valid_body"],
        self_bot_actor=bot_actor,
        allowed_bot_message_keys={"help"},
    )
    if _match_bot_message(**base_msg) != "help":
        errors.append("valid bot_message above floor did not match")
    for mutation in (
        {"stream_position": 10},
        {"event_kind": "ak.message.revise"},
        {"has_external_ref": True},
        {"sender_kind": "realm"},
        {"sender_kind": "ghost"},
        {"audience_mentions": [{"kind": "audience_mention", "audience": "strand_engaged"}]},
        {"body": "please @github-bot /help"},
        {"body": "@github-bot /issue.create_from_message"},
    ):
        trial = {**base_msg, **mutation}
        if _match_bot_message(**trial) is not None:
            errors.append(f"invalid bot_message {mutation} should not trigger")
    results.append({"case_id": c4["case_id"], "assertions": 9})

    # Case 5: widget launch schema & frozen carrier TOCTOU check
    c5 = cases["widget_launch_aborts_on_message_revision_drift_or_redaction"]
    strand_id = "ak:strand:AVK8GYTWvWfnkNjO2MMRJaNYukVBNiB0s6v8tdxK1nmu"
    msg_id = "ak:message:AQsHmGu_9sPOyJ4aG8VlWQBp8wGGhdC-BjfAaXqrIbk-"
    launch = {
        "schema": "ak.schema.applet_widget_command_launch.v1",
        "realm_id": inp3["realm_id"],
        "effective_scope": {"kind": "realm", "realm_id": inp3["realm_id"]},
        "applet_id": inp3["applet_id"],
        "service_id": inp3["service_id"],
        "registration_event_id": inp3["registration_event_id"],
        "registration_epoch": inp3["registration_epoch"],
        "bot_actor_id": bot_actor,
        "command_key": "issue.create_from_message",
        "frozen_message_context": {
            "strand_id": strand_id,
            "message_id": msg_id,
            "carrier_event_id": c5["input"]["frozen_carrier_event_id"],
            "revision_commit_id": inp3["commit_id"],
        },
        "arguments": [
            {
                "parameter_key": "priority",
                "argument_kind": "enum",
                "option_key": "normal",
            },
            {
                "parameter_key": "repository",
                "argument_kind": "string",
                "string_value": "arkret-org/arkret",
            },
        ],
    }
    if not launch_validator.is_valid(launch):
        errors.append("valid widget_command_launch_context failed schema validation")
    drifted = (
        launch["frozen_message_context"]["carrier_event_id"]
        != c5["input"]["current_carrier_event_id"]
    )
    if not drifted:
        errors.append("expected carrier drift in TOCTOU negative case")
    results.append({"case_id": c5["case_id"], "assertions": 2})

    return errors, results


class AppletCommandDiscoveryContractTest(unittest.TestCase):
    def test_named_suite_passes(self) -> None:
        fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
        errors, results = run_named_suite(fixture)
        self.assertEqual(errors, [])
        self.assertEqual(len(results), 5)


if __name__ == "__main__":
    if sys.argv[1:] == ["--case-results"]:
        _fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
        _errors, _results = run_named_suite(_fixture)
        if _errors:
            raise SystemExit("\n".join(_errors))
        print(json.dumps(_results))
    else:
        unittest.main()
