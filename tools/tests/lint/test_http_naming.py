"""Mutations cover the distinct HTTP and operation naming namespaces."""

import copy
import json
import unittest


from tools.artifact_lint.http_naming import (
    SCALAR_PARAMETER_REFS,
    http_index_errors,
    http_naming_errors,
    operation_id_errors,
    operation_value_ownership_errors,
    path_name_errors,
)
from tools.artifact_lint.core import ARTIFACTS, Lint, load_json, load_yaml


def specimen():
    path = "/_arkret/self/strands/{strand_id}/messages"
    endpoint = "ak.self.strand.messages.read.list.v1"
    operation = {
        "operationId": endpoint,
        "parameters": [
            {"in": "path", "name": "strand_id", "required": True,
             "schema": {"$ref": "../schemas/strand.schema.json#/properties/id"}},
            {"in": "query", "name": "include_payload"},
        ],
        "responses": {"200": {"headers": {"X-Arkret-Request-Id": {}}}},
    }
    return {"paths": {path: {"get": operation}}}, [{"operation_id": endpoint, "http": "GET " + path}]


class HttpNamingTests(unittest.TestCase):
    def test_registered_scalar_carrier_targets_resolve_to_real_schemas(self):
        for name, reference in SCALAR_PARAMETER_REFS.items():
            with self.subTest(name=name, reference=reference):
                filename, pointer = reference.split("#", 1)
                node = json.loads((ARTIFACTS / "schemas" / filename).read_text(encoding="utf-8"))
                for token in pointer.split("/")[1:]:
                    token = token.replace("~1", "/").replace("~0", "~")
                    node = node[int(token)] if isinstance(node, list) else node[token]
                self.assertIsInstance(node, (dict, bool))

    def test_every_component_reference_namespace_uses_canonical_pascal_case(self):
        for group in ("schemas", "requestBodies", "parameters", "responses", "headers", "examples",
                      "securitySchemes", "links", "callbacks", "pathItems", "mediaTypes"):
            document, rows = specimen()
            document["components"] = {group: {"ValidName": {}}}
            self.assertEqual(http_naming_errors(document, rows), [], group)
            for name in ("lowerCamel", "snake_case", "HTTPProof", "Bad_Name"):
                document["components"] = {group: {name: {}}}
                self.assertTrue(http_naming_errors(document, rows), (group, name))

    def test_metadata_keys_are_checked_at_oas_objects_without_scanning_instances(self):
        document, rows = specimen()
        document["x-arkret-policy"] = {"valid_name": True}
        document["components"] = {"examples": {"Sample": {"value": {
            "x-arkret-policy": {"lowerCamel": True}}}}}
        document["components"]["schemas"] = {"SampleValue": {"type": "object", "default": {
            "x-arkret-policy": {"lowerCamel": True}}}}
        operation = next(iter(document["paths"].values()))["get"]
        operation["x-arkret-auth"] = {"holder_proof": True}
        self.assertEqual(http_naming_errors(document, rows), [])
        operation["x-arkret-auth"]["service_signature"] = {"delivery_authentication_record": {"requestBodyField": False}}
        self.assertTrue(any("requestBodyField" in error for error in http_naming_errors(document, rows)))
        operation["x-arkret-auth"]["service_signature"] = [{"requestBodyField": False}]
        self.assertTrue(http_naming_errors(document, rows))
        del operation["x-arkret-auth"]["service_signature"]
        operation["x-arkret-value-ownership"] = {"class": "external_literal", "values": [{"externalCamel": True}]}
        self.assertEqual(http_naming_errors(document, rows), [])
        document["x-arkret-policy"]["lowerCamel"] = True
        self.assertTrue(any("fixed extension metadata keys" in error for error in http_naming_errors(document, rows)))
        del document["x-arkret-policy"]["lowerCamel"]
        operation["x-arkret-auth"]["holderProof"] = True
        self.assertTrue(http_naming_errors(document, rows))
        del operation["x-arkret-auth"]["holderProof"]
        operation["callbacks"] = {"Callback": {"{$request.body#/url}": {"post": {
            "x-arkret-auth": {"holderProof": True}}}}}
        self.assertTrue(http_naming_errors(document, rows))

    def test_scalar_identifier_names_cannot_use_a_bare_or_wrong_terminal(self):
        for schema in ({"type": "string"}, {"type": "string", "pattern": "^.*$"},
                       {"$ref": "../schemas/common-ids.schema.json#/$defs/realm_id"}):
            document, rows = specimen()
            next(iter(document["paths"].values()))["get"]["parameters"][0]["schema"] = schema
            self.assertTrue(http_naming_errors(document, rows), schema)

    def test_real_http_binding_names_and_identity_carriers_are_closed(self):
        lint = Lint()
        document = load_yaml(lint, ARTIFACTS / "openapi/arkret-service-api.openapi.yaml")
        registry = load_json(lint, ARTIFACTS / "registry/operation-registry.json")
        self.assertEqual(lint.errors, [])
        self.assertEqual(http_naming_errors(document, registry["operations"]), [])
        path = document["paths"]["/_arkret/self/authz/effective-grants/resolve"]
        self.assertNotIn("get", path)
        binding = path["post"]
        self.assertFalse(any(p["in"] == "query" for p in binding.get("parameters", [])))
        ref = binding["requestBody"]["content"]["application/json"]["schema"]["$ref"]
        self.assertEqual(ref, "../schemas/service-operation-dtos.schema.json#/$defs/EffectiveGrantsRequestBody")
        body = load_json(lint, ARTIFACTS / "schemas/service-operation-dtos.schema.json")["$defs"][
            "EffectiveGrantsRequestBody"]
        self.assertEqual(body["properties"]["subject_actor_id"],
                         {"$ref": "./common-ids.schema.json#/$defs/actor_id"})
        self.assertNotIn("subject_actor_id", body.get("required", []))
        self.assertFalse({"subject", "subject_station_id"} & set(body["properties"]))

    def test_compound_query_identity_name_cannot_hide_a_bare_or_different_carrier(self):
        for name, carrier in (("subject_account_id", "account_id"), ("subject_actor_id", "actor_id"),
                              ("source_realm_actor_id", "realm_actor_id")):
            document, rows = specimen()
            parameter = {"in": "query", "name": name, "content": {"application/json": {
                "schema": {"$ref": "../schemas/common-ids.schema.json#/$defs/" + carrier}}}}
            next(iter(document["paths"].values()))["get"]["parameters"][1] = parameter
            self.assertEqual(http_naming_errors(document, rows), [])
            for changed in (
                {"in": "query", "name": name, "schema": {"type": "string"}},
                {**parameter, "schema": {"type": "string"}},
                {"in": "query", "name": name, "content": {"application/json": {"schema": {"type": "object"}}}},
                {"in": "query", "name": name, "content": {"application/json": {"schema": {
                    "$ref": "../schemas/common-ids.schema.json#/$defs/did_core_id"}}}},
            ):
                invalid = copy.deepcopy(document)
                next(iter(invalid["paths"].values()))["get"]["parameters"][1] = changed
                self.assertTrue(http_naming_errors(invalid, rows), (name, changed))

    def test_compound_query_schema_local_references_and_flat_deep_object(self):
        document, rows = specimen()
        parameter = {"in": "query", "name": "realm_actor_id", "style": "deepObject", "explode": True,
                     "schema": {"$ref": "#/components/schemas/RealmActorId"}}
        document["components"] = {"schemas": {"RealmActorId": {
            "$ref": "../schemas/common-ids.schema.json#/$defs/realm_actor_id"}}}
        next(iter(document["paths"].values()))["get"]["parameters"][1] = parameter
        self.assertEqual(http_naming_errors(document, rows), [])
        for changed in ({**parameter, "explode": False}, {**parameter, "name": "actor_id"},
                        {**parameter, "schema": {"$ref": "#/components/schemas/Missing"}}):
            invalid = copy.deepcopy(document)
            next(iter(invalid["paths"].values()))["get"]["parameters"][1] = changed
            self.assertTrue(http_naming_errors(invalid, rows), changed)
        document["components"]["schemas"]["RealmActorId"] = {"$ref": "#/components/schemas/RealmActorId"}
        self.assertTrue(http_naming_errors(document, rows))

    def test_repeated_compound_identity_values_require_decoded_content_schemas(self):
        for name, carrier in (("account_ids", "account_id"), ("source_actor_ids", "actor_id"),
                              ("target_realm_actor_ids", "realm_actor_id")):
            document, rows = specimen()
            item = {"type": "string", "contentMediaType": "application/json", "contentSchema": {
                "$ref": "../schemas/common-ids.schema.json#/$defs/" + carrier}}
            parameter = {"in": "query", "name": name, "style": "form", "explode": True,
                         "schema": {"type": "array", "items": item}}
            next(iter(document["paths"].values()))["get"]["parameters"][1] = parameter
            self.assertEqual(http_naming_errors(document, rows), [])
            invalid_items = [
                {"type": "string"},
                {"type": "string", "contentMediaType": "application/json"},
                {key: value for key, value in item.items() if key != "contentMediaType"},
                {**item, "contentMediaType": "text/plain"},
                {**item, "contentEncoding": "base64"},
                {**item, "type": "object"},
                {**item, "contentSchema": {"type": "object"}},
                {**item, "contentSchema": {"$ref": "../schemas/common-ids.schema.json#/$defs/did_core_id"}},
                {**item, "contentSchema": {"$ref": "../schemas/common-ids.schema.json#/$defs/" + (
                    "account_id" if carrier != "account_id" else "actor_id")}},
            ]
            for changed_item in invalid_items:
                invalid = copy.deepcopy(document)
                selected = next(iter(invalid["paths"].values()))["get"]["parameters"][1]
                selected["schema"]["items"] = changed_item
                with self.subTest(name=name, item=changed_item):
                    self.assertTrue(http_naming_errors(invalid, rows))
            for changed in (
                {**parameter, "style": "deepObject"}, {**parameter, "style": "simple"},
                {**parameter, "explode": False}, {**parameter, "in": "path"},
                {**parameter, "content": {"application/json": {"schema": parameter["schema"]}}},
                {**parameter, "schema": {"type": "string"}},
            ):
                invalid = copy.deepcopy(document)
                next(iter(invalid["paths"].values()))["get"]["parameters"][1] = changed
                errors = http_naming_errors(invalid, rows)
                with self.subTest(name=name, parameter=changed):
                    self.assertTrue(any("compound identity collection" in error for error in errors), errors)

    def test_repeated_identity_content_schema_follows_local_aliases(self):
        document, rows = specimen()
        document["components"] = {"schemas": {
            "ActorId": {"$ref": "../schemas/common-ids.schema.json#/$defs/actor_id"},
            "EncodedActor": {"type": "string", "contentMediaType": "application/json",
                             "contentSchema": {"$ref": "#/components/schemas/ActorId"}},
            "EncodedActors": {"type": "array", "items": {"$ref": "#/components/schemas/EncodedActor"}},
        }}
        parameter = {"in": "query", "name": "actor_ids", "style": "form", "explode": True,
                     "schema": {"$ref": "#/components/schemas/EncodedActors"}}
        next(iter(document["paths"].values()))["get"]["parameters"][1] = parameter
        self.assertEqual(http_naming_errors(document, rows), [])
        for reference in ("#/components/schemas/Missing", "#/components/schemas/ActorId"):
            invalid = copy.deepcopy(document)
            invalid["components"]["schemas"]["ActorId"] = {"$ref": reference}
            self.assertTrue(http_naming_errors(invalid, rows), reference)

    def test_repeated_identity_aliases_reject_shape_and_content_siblings_at_every_layer(self):
        document, rows = specimen()
        annotation = {"description": "The same complete decoded identity.", "title": "Identity alias"}
        document["components"] = {"schemas": {
            "ActorId": {"$ref": "../schemas/common-ids.schema.json#/$defs/actor_id", **annotation},
            "ActorIdAlias": {"$ref": "#/components/schemas/ActorId", **annotation},
            "EncodedActor": {"type": "string", "contentMediaType": "application/json",
                             "contentSchema": {"$ref": "#/components/schemas/ActorIdAlias", **annotation}},
            "EncodedActorAlias": {"$ref": "#/components/schemas/EncodedActor", **annotation},
            "EncodedActors": {"type": "array", "items": {
                "$ref": "#/components/schemas/EncodedActorAlias", **annotation}},
            "EncodedActorsAlias": {"$ref": "#/components/schemas/EncodedActors", **annotation},
        }}
        parameter = {"in": "query", "name": "actor_ids", "style": "form", "explode": True,
                     "schema": {"$ref": "#/components/schemas/EncodedActorsAlias", **annotation}}
        operation = next(iter(document["paths"].values()))["get"]
        operation["parameters"][1] = parameter
        self.assertEqual(http_naming_errors(document, rows), [])
        path = next(iter(document["paths"]))
        cases = (
            (("paths", path, "get", "parameters", 1, "schema"), {"type": "string"}),
            (("components", "schemas", "EncodedActorsAlias"), {"minItems": 1}),
            (("components", "schemas", "EncodedActors", "items"), {"contentEncoding": "base64"}),
            (("components", "schemas", "EncodedActorAlias"), {"contentMediaType": "text/plain"}),
            (("components", "schemas", "EncodedActor", "contentSchema"), {"type": "string"}),
            (("components", "schemas", "ActorIdAlias"), {"allOf": [{"type": "string"}]}),
            (("components", "schemas", "ActorId"), {"type": "string"}),
        )
        for parts, sibling in cases:
            invalid = copy.deepcopy(document)
            target = invalid
            for part in parts:
                target = target[part]
            target.update(sibling)
            errors = http_naming_errors(invalid, rows)
            with self.subTest(path=parts, sibling=sibling):
                self.assertTrue(any("transparent aliases" in error for error in errors), errors)

    def test_single_compound_identity_canonical_references_allow_only_annotations(self):
        annotations = {"title": "Identity alias", "description": "One complete identity.", "$comment": "Alias.",
                       "examples": [], "default": {}, "deprecated": False, "readOnly": True, "writeOnly": False}
        for carrier in ("actor_id", "account_id", "realm_actor_id"):
            for local in (False, True):
                document, rows = specimen()
                reference = {"$ref": "../schemas/common-ids.schema.json#/$defs/" + carrier, **annotations}
                if local:
                    document["components"] = {"schemas": {"Identity": reference}}
                    schema = {"$ref": "#/components/schemas/Identity", **annotations}
                else:
                    schema = reference
                parameter = {"in": "query", "name": carrier, "content": {"application/json": {"schema": schema}}}
                next(iter(document["paths"].values()))["get"]["parameters"][1] = parameter
                self.assertEqual(http_naming_errors(document, rows), [])
                for sibling in ({"type": "string"}, {"properties": {"unknown_member": {}}},
                                {"contentEncoding": "base64"}, {"contentSchema": {"type": "string"}}):
                    invalid = copy.deepcopy(document)
                    target = (invalid["components"]["schemas"]["Identity"] if local else
                              next(iter(invalid["paths"].values()))["get"]["parameters"][1]["content"]["application/json"]["schema"])
                    target.update(sibling)
                    errors = http_naming_errors(invalid, rows)
                    with self.subTest(carrier=carrier, local=local, sibling=sibling):
                        self.assertTrue(any("transparent aliases" in error for error in errors), errors)

    def test_url_parameters_cannot_hide_json_behind_refs(self):
        from unittest.mock import patch
        from tools.artifact_lint import bindings

        document = load_yaml(Lint(), ARTIFACTS / "openapi/arkret-service-api.openapi.yaml")
        from copy import deepcopy
        for shape in ({"$ref": "../schemas/common-ids.schema.json#/$defs/actor_id"},
                      {"type": "array", "items": {"type": "object"}},
                      {"oneOf": [{"type": "string"}, {"type": "object"}]},
                      {"type": "string", "contentMediaType": "application/json"}):
            mutated = deepcopy(document)
            operation = mutated["paths"]["/_arkret/self/committed-events/subscribe"]["post"]
            operation.setdefault("parameters", []).append({"in": "query", "name": "filter", "schema": shape})
            lint = Lint()
            with patch.object(bindings, "load_yaml", return_value=mutated):
                bindings.check_openapi_core_selector_constraints(lint)
            self.assertTrue(any("JSON selectors belong" in error for error in lint.errors), shape)

    def test_real_actor_ids_are_native_and_canonical(self):
        from tools.artifact_lint.core import schema_validator
        lint = Lint()
        document = load_yaml(lint, ARTIFACTS / "openapi/arkret-service-api.openapi.yaml")
        path = document["paths"]["/_arkret/self/committed-events/subscribe"]
        self.assertNotIn("get", path)
        body = path["post"]["requestBody"]
        ref = body["content"]["application/json"]["schema"]["$ref"]
        file, pointer = ref.split("#")
        validator = schema_validator(ARTIFACTS / "openapi" / file, "#" + pointer)
        account = {"kind": "account", "account_id": {
            "principal_id": "ak:did_core:web:alice.example", "station_id": "ak:did_core:web:station.example"}}
        missing_station = {"kind": "account", "account_id": {"principal_id": "ak:did_core:web:alice.example"}}
        for value, valid in (
            (account, True), ({"kind": "service", "service_id": "ak:did_core:web:service.example"}, True),
            (missing_station, False), ({}, False), ("did:web:alice.example", False),
            ({**account, "unknown_member": True}, False),
        ):
            with self.subTest(value=value):
                self.assertEqual(validator.is_valid({"actor_ids": [value]}), valid)
                self.assertFalse(validator.is_valid({"actor_ids": [json.dumps(value)]}))
        self.assertFalse(validator.is_valid({"actor_ids": [account, account]}))

    def test_canonical_public_dto_mirrors_cannot_create_type_name_aliases(self):
        document, rows = specimen()
        reference = {"$ref": "../schemas/service-operation-dtos.schema.json#/$defs/CommittedEventView"}
        document["components"] = {"schemas": {"CommittedEventView": reference}}
        self.assertEqual(http_naming_errors(document, rows), [])
        document["components"]["schemas"] = {"EventView": reference}
        errors = http_naming_errors(document, rows)
        self.assertTrue(any("canonical public DTO mirror" in error for error in errors), errors)

    def test_prose_http_index_rejects_stale_missing_extra_and_duplicate_rows(self):
        row = {"operation_id": "ak.self.account_data.read.list.v1", "http": "GET /_arkret/self/account-data"}
        row_text = "| `ak.self.account_data.read.list.v1` | `GET /_arkret/self/account-data` | - | - | refs |"
        def table(rows):
            return "<!-- BEGIN GENERATED OPERATION FIELD TABLE -->\n" + rows + "\n<!-- END GENERATED OPERATION FIELD TABLE -->"
        text = table(row_text)
        self.assertEqual(http_index_errors(text, [row]), [])
        for invalid in ("", table(""), text.replace("/account-data", "/account_data"), table(row_text + "\n" + row_text)):
            self.assertTrue(http_index_errors(invalid, [row]))
        self.assertTrue(http_index_errors(text, []))
        self.assertEqual(http_index_errors(row_text + "\n" + text, [row]), [])
        for extra in ("  " + row_text, row_text.replace("ak.self.account_data.read.list.v1", "not_registered"),
                      row_text.replace("`GET /_arkret/self/account-data`", "GET /_arkret/self/account-data"),
                      "|" + row_text + "|", "invalid row"):
            self.assertTrue(http_index_errors(table(row_text + "\n" + extra), [row]))

    def test_distinct_namespaces_and_exact_http_binding(self):
        document, rows = specimen()
        self.assertEqual(http_naming_errors(document, rows), [])
        document["external_examples"] = {"url": "https://identity.example/.well-known/openid-configuration", "verificationMethod": "external"}
        document["components"] = {"securitySchemes": {"DpopProof": {"in": "header", "name": "DPoP"}}}
        self.assertEqual(http_naming_errors(document, rows), [])
        rows[0]["http"] = "POST /_arkret/self/strands/{strand_id}/messages"
        self.assertTrue(http_naming_errors(document, rows))

    def test_operation_segment_mutations_cannot_hide_after_prefix(self):
        for value in (
            "ak.self._strands.read.list.v1", "ak.self.123.read.list.v1",
            "ak.self.strands_.read.list.v1", "ak.self.strands..read.list.v1",
            "ak.self.strands.read..v1", "ak.self.strands.read.list.v2",
            "ak.self.strands.compute.list.v1", "ak.self.strands.command.post.v1",
        ):
            self.assertTrue(operation_id_errors(value), value)
        for value in ("ak.server.read.describe.v1", "ak.self.strand.messages.read.list.v1", "ak.self.strand.resource.get.v1"):
            self.assertEqual(operation_id_errors(value), [], value)

    def test_paths_do_not_inherit_symbol_separators_or_external_url_syntax(self):
        for value in (
            "/_arkret/self/account_data", "/_arkret/self/v1/strands", "/_arkret/self/Strands",
            "/_arkret/self/strands/", "/_arkret/self//strands", "/_arkret/self/strands?limit=1",
            "/_arkret/self/strands#fragment", "/_arkret/self/%73trands", "/_arkret/self/{strandId}",
            "/_arkret/self/resources:ensure/next", "/_matrix/client/v3/account_data",
            "/_arkret/edge/push/registrations:apply",
            "/_arkret/root/identity/service-registrations/resolve:ensure",
            "/_arkret/self/sidecars:ensure",
        ):
            self.assertTrue(path_name_errors(value), value)
        for value in (
            "/_arkret/describe",
            "/_arkret/self/account-data/{account_data_key}",
            "/_arkret/edge/push/registrations/apply",
            "/_arkret/root/identity/service-registrations/ensure",
            "/_arkret/self/sidecars/ensure",
        ):
            self.assertEqual(path_name_errors(value), [], value)

    def test_root_metadata_is_an_exact_exception(self):
        document = {"paths": {"/_arkret/describe": {"get": {"operationId": "ak.server.read.describe.v1"}}}}
        rows = [{"operation_id": "ak.server.read.describe.v1", "http": "GET /_arkret/describe"}]
        self.assertEqual(http_naming_errors(document, rows), [])
        rows[0]["http"] = "GET /_arkret/self/describe"
        self.assertTrue(http_naming_errors(document, rows))

    def test_slash_command_segment_accepted_and_colon_action_rejected(self):
        slash_path = "/_arkret/edge/push/registrations/apply"
        colon_path = "/_arkret/edge/push/registrations:apply"
        endpoint = "ak.edge.push.registration.command.apply.v1"
        document = {"paths": {slash_path: {"post": {"operationId": endpoint}}}}
        rows = [{"operation_id": endpoint, "http": "POST " + slash_path}]
        self.assertEqual(http_naming_errors(document, rows), [])

        colon_doc = {"paths": {colon_path: {"post": {"operationId": endpoint}}}}
        colon_rows = [{"operation_id": endpoint, "http": "POST " + colon_path}]
        errors = http_naming_errors(colon_doc, colon_rows)
        self.assertTrue(any("must not contain ':'" in error for error in errors), errors)

    def test_path_parameters_are_required_and_match_the_template(self):
        for field, value in (("name", "strandId"), ("name", "event_id"), ("required", False)):
            document, rows = specimen()
            operation = next(iter(document["paths"].values()))["get"]
            operation["parameters"][0][field] = value
            self.assertTrue(http_naming_errors(document, rows), (field, value))

    def test_query_names_and_endpoint_versions_are_not_implicit_aliases(self):
        for mutate in ("query", "version", "missing", "duplicate"):
            document, rows = specimen()
            operation = next(iter(document["paths"].values()))["get"]
            if mutate == "query":
                operation["parameters"][1]["name"] = "includePayload"
            elif mutate == "version":
                operation["operationId"] = operation["operationId"].removesuffix(".v1")
            elif mutate == "missing":
                rows = []
            else:
                rows += copy.deepcopy(rows)
            self.assertTrue(http_naming_errors(document, rows), mutate)

    def test_query_collection_names_do_not_depend_on_comma_or_array_encoding(self):
        for name in ("link_kind_allow", "link_kind_deny", "link_kind_allowlist", "allow_link_kinds", "permitted_link_kinds"):
            for schema in ({"type": "string"}, {"type": "array", "items": {"type": "string"}}):
                document, rows = specimen()
                operation = next(iter(document["paths"].values()))["get"]
                operation["parameters"][1] = {"in": "query", "name": name, "schema": schema}
                self.assertTrue(http_naming_errors(document, rows), (name, schema))
        for name in ("allowed_link_kinds", "denied_link_kinds"):
            document, rows = specimen()
            next(iter(document["paths"].values()))["get"]["parameters"][1]["name"] = name
            self.assertEqual(http_naming_errors(document, rows), [])

    def test_header_identity_is_case_insensitive_but_not_json_snake_case(self):
        document, rows = specimen()
        operation = next(iter(document["paths"].values()))["get"]
        for name in ("DPoP", "MIMI-Room-URI", "Source-Service-ID"):
            operation["parameters"].append({"in": "header", "name": name})
        self.assertEqual(http_naming_errors(document, rows), [])
        operation["parameters"].append({"in": "header", "name": "arkret-operation"})
        self.assertTrue(http_naming_errors(document, rows))

    def test_response_and_security_scheme_headers_are_included(self):
        document, rows = specimen()
        operation = next(iter(document["paths"].values()))["get"]
        operation["responses"]["200"]["headers"]["x-arkret-request-id"] = {}
        self.assertTrue(http_naming_errors(document, rows))
        document, rows = specimen()
        document["components"] = {"securitySchemes": {"proof": {"in": "header", "name": "Bad Header"}}}
        self.assertTrue(http_naming_errors(document, rows))

    def test_references_cannot_hide_unchecked_parameter_names(self):
        document, rows = specimen()
        operation = next(iter(document["paths"].values()))["get"]
        document["components"] = {"parameters": {"Selector": operation["parameters"][1]}}
        operation["parameters"][1] = {"$ref": "#/components/parameters/Selector"}
        self.assertEqual(http_naming_errors(document, rows), [])
        document["components"]["parameters"]["Selector"]["name"] = "includePayload"
        self.assertTrue(http_naming_errors(document, rows))
        document["components"]["parameters"]["Selector"] = {"$ref": "#/components/parameters/Selector"}
        self.assertTrue(http_naming_errors(document, rows))

    def test_unknown_method_objects_cannot_bypass_the_complete_walker(self):
        for field in ("GET", "fetch", "additionalOperations"):
            document, rows = specimen()
            item = next(iter(document["paths"].values()))
            item[field] = {"CUSTOM": copy.deepcopy(item["get"])} if field == "additionalOperations" else copy.deepcopy(item["get"])
            self.assertTrue(http_naming_errors(document, rows), field)

    def test_path_item_reference_siblings_are_real_operations(self):
        document, rows = specimen()
        path = next(iter(document["paths"]))
        original = document["paths"][path]
        document["components"] = {"pathItems": {"Base": copy.deepcopy(original)}}
        added = copy.deepcopy(original["get"])
        added["operationId"] = "ak.self.strand.messages.command.submit.v1"
        document["paths"][path] = {"$ref": "#/components/pathItems/Base", "post": added}
        self.assertTrue(http_naming_errors(document, rows))
        rows.append({"operation_id": added["operationId"], "http": "POST " + path})
        self.assertEqual(http_naming_errors(document, rows), [])
        added["parameters"][1]["name"] = "includePayload"
        self.assertTrue(http_naming_errors(document, rows))

    def test_path_item_reference_overlaps_are_undefined_and_rejected(self):
        document, rows = specimen()
        path = next(iter(document["paths"]))
        original = copy.deepcopy(document["paths"][path])
        document["components"] = {"pathItems": {"Base": original}}
        document["paths"][path] = {"$ref": "#/components/pathItems/Base", **copy.deepcopy(original)}
        errors = http_naming_errors(document, rows)
        self.assertTrue(any("undefined duplicate sibling" in error for error in errors))

    def test_reference_object_siblings_do_not_override_the_referenced_parameter(self):
        document, rows = specimen()
        operation = next(iter(document["paths"].values()))["get"]
        document["components"] = {"parameters": {"Selector": copy.deepcopy(operation["parameters"][1])}}
        operation["parameters"][1] = {
            "$ref": "#/components/parameters/Selector", "summary": "External Reference Object",
            "description": "Descriptions can annotate the reference", "name": "badName",
        }
        self.assertEqual(http_naming_errors(document, rows), [])

    def test_malformed_short_endpoint_on_action_path_returns_diagnostics(self):
        for path in ("/_arkret/self/resources:send", "/_arkret/self/resources/send"):
            document = {"paths": {path: {"post": {"operationId": "x"}}}}
            self.assertTrue(http_naming_errors(document, [{"operation_id": "x.v1", "http": "POST " + path}]), path)

    def test_same_method_path_uniqueness_rejects_duplicate_and_aliased_bindings(self):
        path = "/_arkret/self/items/apply"
        doc = {"paths": {path: {"post": {"operationId": "ak.self.items.command.apply.v1"}}}}
        rows = [
            {"operation_id": "ak.self.items.command.apply.v1", "http": "POST " + path},
            {"operation_id": "ak.self.items.command.apply_alt.v1", "http": "POST " + path},
        ]
        errors = http_naming_errors(doc, rows)
        self.assertTrue(any("duplicate per-method canonical path binding" in error for error in errors), errors)

        aliased_doc = {
            "paths": {
                "/_arkret/self/items/{item_a}": {
                    "post": {
                        "operationId": "ak.self.items.command.first.v1",
                        "parameters": [{"in": "path", "name": "item_a", "required": True, "schema": {"type": "string"}}],
                    }
                },
                "/_arkret/self/items/{item_b}": {
                    "post": {
                        "operationId": "ak.self.items.command.second.v1",
                        "parameters": [{"in": "path", "name": "item_b", "required": True, "schema": {"type": "string"}}],
                    }
                },
            }
        }
        aliased_rows = [
            {"operation_id": "ak.self.items.command.first.v1", "http": "POST /_arkret/self/items/{item_a}"},
            {"operation_id": "ak.self.items.command.second.v1", "http": "POST /_arkret/self/items/{item_b}"},
        ]
        aliased_errors = http_naming_errors(aliased_doc, aliased_rows)
        self.assertTrue(any("aliases the route" in error for error in aliased_errors), aliased_errors)

    def test_literal_and_parameter_route_boundary_requires_disjoint_schema(self):
        def build(param_schema, *, literal_method="post", param_method="post", param_name="item_key"):
            literal_path = "/_arkret/self/items/apply"
            param_path = f"/_arkret/self/items/{{{param_name}}}"
            doc = {
                "paths": {
                    literal_path: {literal_method: {"operationId": "ak.self.items.command.apply.v1"}},
                    param_path: {
                        param_method: {
                            "operationId": "ak.self.items.command.update.v1",
                            "parameters": [
                                {"in": "path", "name": param_name, "required": True, "schema": param_schema}
                            ],
                        }
                    },
                }
            }
            rows = [
                {"operation_id": "ak.self.items.command.apply.v1", "http": f"{literal_method.upper()} {literal_path}"},
                {"operation_id": "ak.self.items.command.update.v1", "http": f"{param_method.upper()} {param_path}"},
            ]
            return doc, rows

        for ambiguous_schema in ({"type": "string"}, {"type": "string", "pattern": "^[a-z-]+$"}):
            doc, rows = build(ambiguous_schema)
            errors = http_naming_errors(doc, rows)
            self.assertTrue(
                any("ambiguous literal/parameter matching boundary" in error for error in errors),
                (ambiguous_schema, errors),
            )

        disjoint_doc, disjoint_rows = build(
            {"$ref": "../schemas/common-ids.schema.json#/$defs/event_id"},
            param_name="event_id",
        )
        self.assertEqual(http_naming_errors(disjoint_doc, disjoint_rows), [])

        diff_method_doc, diff_method_rows = build({"type": "string"}, literal_method="post", param_method="get")
        self.assertEqual(http_naming_errors(diff_method_doc, diff_method_rows), [])

    def test_ruling_1416_slash_command_paths_and_target_uri_matching(self):
        expected_bindings = {
            "ak.edge.push.registration.command.apply.v1": (
                "/_arkret/edge/push/registrations/apply",
                "/_arkret/edge/push/registrations:apply",
            ),
            "ak.root.identity.organization_registration.command.ensure.v1": (
                "/_arkret/root/identity/organization-registrations/ensure",
                "/_arkret/root/identity/organization-registrations/{organization_id}:ensure",
            ),
            "ak.root.identity.organization_registration.command.prepare.v1": (
                "/_arkret/root/identity/organization-registrations/prepare",
                "/_arkret/root/identity/organization-registrations/{organization_id}:prepare",
            ),
            "ak.root.identity.organization_registration.command.revoke.v1": (
                "/_arkret/root/identity/organization-registrations/revoke",
                "/_arkret/root/identity/organization-registrations/{organization_id}:revoke",
            ),
            "ak.root.identity.service_registration.command.ensure.v1": (
                "/_arkret/root/identity/service-registrations/ensure",
                "/_arkret/root/identity/service-registrations/resolve:ensure",
            ),
            "ak.self.sidecar.command.ensure.v1": (
                "/_arkret/self/sidecars/ensure",
                "/_arkret/self/sidecars:ensure",
            ),
        }
        lint = Lint()
        document = load_yaml(lint, ARTIFACTS / "openapi/arkret-service-api.openapi.yaml")
        registry = load_json(lint, ARTIFACTS / "registry/operation-registry.json")
        self.assertEqual(lint.errors, [])
        by_op = {row["operation_id"]: row["http"] for row in registry["operations"]}

        for op_id, (new_path, old_path) in expected_bindings.items():
            with self.subTest(operation_id=op_id):
                self.assertEqual(by_op.get(op_id), "POST " + new_path)
                self.assertIn(new_path, document["paths"])
                self.assertNotIn(old_path, document["paths"])
                self.assertEqual(document["paths"][new_path]["post"]["operationId"], op_id)
                canonical_target_uri = "https://service.example" + new_path
                stale_target_uri = "https://service.example" + old_path
                self.assertEqual(canonical_target_uri, "https://service.example" + by_op[op_id].split(" ", 1)[1])
                self.assertNotEqual(stale_target_uri, canonical_target_uri)

    def test_operation_http_binding_rejects_unprojected_value_ownership(self):
        lint = Lint()
        registry = load_json(lint, ARTIFACTS / "registry/operation-registry.json")
        self.assertEqual(operation_value_ownership_errors(registry["operations"]), [])
        bad_ops = [
            {
                "operation_id": "ak.self.probe.read.list.v1",
                "http_binding": {
                    "parameters": [
                        {
                            "name": "direction",
                            "in": "query",
                            "schema": {
                                "type": "string",
                                "enum": ["inbound", "outbound"],
                                "x-arkret-value-ownership": {
                                    "class": "owned_symbol",
                                    "authority": "arkret-service-api.openapi.yaml#/paths/~1_arkret~1self~1probe/get/parameters/0/schema",
                                    "owner": "arkret-service-api.openapi.yaml#/paths/~1_arkret~1self~1probe/get/parameters/0/schema",
                                    "values": ["inbound", "outbound"],
                                },
                            },
                        }
                    ]
                },
            }
        ]
        errors = operation_value_ownership_errors(bad_ops)
        self.assertTrue(any("carries unprojected member(s)" in err for err in errors), errors)
        self.assertTrue(any("cites derived OpenAPI output" in err for err in errors), errors)


if __name__ == "__main__":
    unittest.main()
