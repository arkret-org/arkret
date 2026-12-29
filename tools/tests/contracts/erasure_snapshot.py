"""Reference for internal home peer sealing, status gap resolution, and paginated holder erasure verification."""

from copy import deepcopy
from hashlib import sha256
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from jsonschema import Draft202012Validator, ValidationError, validators
from referencing.exceptions import Unresolvable

from tools.artifact_lint.core import build_schema_registry
from tools.generators.lib.session_grant_reference import b64u, jcs_text, strict_base64url
from tools.tests.contracts.test_http_admission_and_continuation import EDGE, read, validator

VECTOR = EDGE["erasure_propagation"]["home_snapshot"]
MAX_RESPONSE_BYTES = VECTOR["max_response_bytes"]
STATUS_GET = "ak.gate.account.erasure_request.resource.get.v1"
DOMAIN = b"ak.account_erasure_peer_manifest_proof.v1\n"
RECEIPT = b"ak.erasure_receipt.payload.v1\n"
RECORD_DOMAIN = "ak.account_status_record_proof.v1"
NOW = VECTOR["accepted_at"]
ACCOUNT = "schemas/account-operations.schema.json#/$defs/"
MANIFEST = validator(ACCOUNT + "account_erasure_affected_peer_manifest")
RECORD = validator(ACCOUNT + "account_status_record")
RESOLVE_REQ = validator(ACCOUNT + "account_status_resolve_request_body")
RESOLVE_RESP = validator(ACCOUNT + "account_status_resolve_response_body")
HOME = "ak:did_core:web:home.example"
ORIGIN = "ak:did_core:web:origin.example"
CURSOR_PLACEHOLDER = "ak:cursor:" + ("A" * 43)


def _page_unique_items(validator, enabled, instance, schema):
    """Compare whole JSON objects only within buckets that can contain equal items."""
    if not enabled or not validator.is_type(instance, "array") or len(instance) < 2:
        return
    standard = Draft202012Validator.VALIDATORS["uniqueItems"]
    buckets = {}
    for item in instance:
        key = item.get("service_id", item.get("receipt_id")) if type(item) is dict else None
        if type(key) is not str:
            yield from standard(validator, enabled, instance, schema)
            return
        buckets.setdefault(key, []).append(item)

    # Equal objects must share their string ID. The converse is not guaranteed.
    for candidates in buckets.values():
        if len(candidates) > 1 and any(standard(validator, enabled, candidates, schema)):
            yield ValidationError(f"{instance!r} has non-unique elements")
            return


def _page_validator_class():
    """Reuse successful lookups only within the exact same resolver scope."""
    targets = {}
    standard = Draft202012Validator.VALIDATORS["$ref"]

    def reference(current, ref, instance, schema):
        resolver = getattr(current, "_resolver", None)
        if resolver is None or getattr(current, "_ref_resolver", None) is not None:
            yield from standard(current, ref, instance, schema)
            return
        key = id(resolver), ref
        if key not in targets:
            try:
                resolved = resolver.lookup(ref)
            except Unresolvable:
                yield from standard(current, ref, instance, schema)
                return
            if len(targets) >= 1024:
                targets.clear()
            # Keep the resolver alive so an id can never alias another scope.
            targets[key] = resolver, resolved
        resolved = targets[key][1]
        yield from current.descend(instance, resolved.contents, resolver=resolved.resolver)

    return validators.extend(Draft202012Validator, {"uniqueItems": _page_unique_items, "$ref": reference})


def _status_validator():
    base = validator(ACCOUNT + "account_erasure_status_response_body")
    page_validator = _page_validator_class()
    return page_validator(base.schema, registry=build_schema_registry(), format_checker=base.format_checker)


STATUS = _status_validator()


def wire(value):
    return jcs_text(value).encode()


def digest(value):
    return "sha256:" + sha256(wire(value)).hexdigest()


def require(valid):
    if not valid:
        raise ValueError("incomplete or inconsistent evidence")


def signer(service):
    return Ed25519PrivateKey.from_private_bytes(sha256(b"fixture:" + service.encode()).digest())


def method(service):
    return service.replace("ak:did_core:", "did:") + "#assertion"


def history(*services):
    return {(service, method(service), NOW): signer(service).public_key() for service in services}


def _resign_status_record(template, origin, home, sequence, previous_id):
    record = deepcopy(template)
    record["account_authority_id"] = origin
    record["account_id"]["station_id"] = home
    record["status_sequence"] = sequence
    if previous_id is None:
        record.pop("previous_account_status_record_id", None)
    else:
        record["previous_account_status_record_id"] = previous_id
    record["issued_at"] = NOW
    record.pop("proof", None)
    record.pop("account_status_record_id", None)
    record["account_status_record_id"] = "ak:account_status_record:" + b64u(
        b"\x01" + sha256(wire(record)).digest()
    )
    proof = dict(
        payload_digest=digest(record),
        verification_method=method(origin),
        created_at=record["issued_at"],
    )
    proof["signature"] = b64u(
        signer(origin).sign((RECORD_DOMAIN + "\n").encode() + wire(dict(proof, context=RECORD_DOMAIN)))
    )
    record["proof"] = proof
    RECORD.validate(record)
    return record


def status_chain(origin=ORIGIN, home=HOME):
    cases = {
        case["name"]: case["private_current_record"]
        for case in read("fixtures/account-status-issuer-ledger-fixture.json")[
            "controller_gate_basis_contract"
        ]["cases"]
    }
    first = _resign_status_record(cases["initial_active_default"], origin, home, 1, None)
    second = _resign_status_record(
        cases["successor_suspended"], origin, home, 2, first["account_status_record_id"]
    )
    third = _resign_status_record(
        cases["successor_erasure_pending"], origin, home, 3, second["account_status_record_id"]
    )
    return [first, second, third]


def status_record(origin=ORIGIN):
    return status_chain(origin=origin, home=HOME)[-1]


def verify_status_record(record, keys, expected_origin, expected_account, expected_seq, previous_id):
    RECORD.validate(record)
    require(
        record["account_authority_id"] == expected_origin
        and record["account_id"] == expected_account
        and record["status_sequence"] == expected_seq
    )
    if expected_seq == 1:
        require("previous_account_status_record_id" not in record)
    else:
        require(record.get("previous_account_status_record_id") == previous_id)
    unsigned = deepcopy(record)
    proof = unsigned.pop("proof")
    record_id = unsigned.pop("account_status_record_id")
    expected_id = "ak:account_status_record:" + b64u(b"\x01" + sha256(wire(unsigned)).digest())
    require(record_id == expected_id)
    unsigned["account_status_record_id"] = record_id
    require(proof["payload_digest"] == digest(unsigned))
    key = keys[expected_origin, proof["verification_method"], record["issued_at"]]
    signed_proof = {k: v for k, v in proof.items() if k != "signature"}
    key.verify(
        strict_base64url(proof["signature"], 64),
        (RECORD_DOMAIN + "\n").encode() + wire(dict(signed_proof, context=RECORD_DOMAIN)),
    )


def binding(record):
    return {k: record[k] for k in ("account_authority_id", "account_id", "account_status_record_id")}


class HomeIndex:
    """Home Station historical peer index sealed internally within the logical Station deployment."""

    def __init__(self, record):
        self.account = deepcopy(record["account_id"])
        self.home = self.account["station_id"]
        self.origin = record["account_authority_id"]
        self.index = {}
        self.sealed = None
        self.outbox = {}

    def register(self, account, service, mandatory=()):
        if self.sealed or account != self.account or service in {self.home, self.origin}:
            return False
        self.index.setdefault(service, set()).update(mandatory)
        return True

    def seal_internal(self, record):
        require(
            record["account_id"] == self.account
            and record["account_authority_id"] == self.origin
            and record["status"] == "erasure_pending"
        )
        if self.sealed:
            require(self.sealed["manifest"]["record_digest"] == digest(record))
            return deepcopy(self.sealed)
        peers = [
            dict(service_id=s, mandatory_storage_boundaries=sorted(self.index[s]))
            for s in sorted(self.index)
        ]
        core = dict(
            schema="ak.schema.account_erasure_affected_peer_manifest.v1",
            **binding(record),
            record_digest=digest(record),
            status_sequence=record["status_sequence"],
            total_peer_count=len(peers),
            peers_digest=digest(peers),
            issued_at=NOW,
        )
        proof = dict(
            payload_digest=digest(core),
            verification_method=method(self.home),
            created_at=NOW,
            signature=b64u(signer(self.home).sign(DOMAIN + wire(core))),
        )
        manifest = dict(core, proof=proof)
        MANIFEST.validate(manifest)
        self.sealed = json.loads(wire(dict(manifest=manifest, peers=peers)))
        self.outbox = {p["service_id"]: wire(record) for p in peers}
        return deepcopy(self.sealed)


def verify_manifest(manifest, peers, account, origin, keys):
    MANIFEST.validate(manifest)
    core = dict(manifest)
    proof = core.pop("proof")
    home = account["station_id"]
    require(core["account_id"] == account and core["account_authority_id"] == origin)
    require(core["issued_at"] == proof["created_at"] and proof["payload_digest"] == digest(core))
    key = keys[home, proof["verification_method"], core["issued_at"]]
    key.verify(strict_base64url(proof["signature"], 64), DOMAIN + wire(core))
    require(len(peers) == core["total_peer_count"] and digest(peers) == core["peers_digest"])
    services = [p["service_id"] for p in peers]
    require(services == sorted(set(services) - {home, origin}))
    for peer in peers:
        bounds = peer["mandatory_storage_boundaries"]
        require(bounds == sorted(set(bounds)))
    return {p["service_id"]: set(p["mandatory_storage_boundaries"]) for p in peers}


def signed_result(record, issuer, manifest, boundary=None, outcome="completed", number=1,
                  supersedes=None, legal_hold_ref=None):
    body = dict(
        schema="ak.schema.erasure_receipt.v1",
        receipt_id=f"ak:receipt:01970e58-0004-7000-8000-{number:012d}",
        trigger=dict(
            kind="account_status_record",
            account_status_record_id=record["account_status_record_id"],
        ),
        issuer_id=issuer,
        subject=dict(kind="principal", subject_ref=record["account_id"]["principal_id"]),
        applicable_storage_boundaries=manifest,
        outcome=outcome,
        completed_at=NOW,
    )
    if supersedes is not None:
        body["supersedes_receipt_id"] = supersedes
    if legal_hold_ref is not None:
        body["legal_hold_ref"] = legal_hold_ref
    if manifest:
        body.update(scope=dict(storage_boundary=boundary or manifest[0]), erased_classes=[])
    else:
        body["outcome"] = "no_applicable_boundaries"
    signature = b64u(signer(issuer).sign(RECEIPT + wire(body)))
    return dict(body, proofs=[dict(verification_method=method(issuer), signature=signature)])


class AccountStatusAuthority:
    """Account Authority status-ledger resolver enforcing relationship and sealed erasure disclosure."""

    def __init__(self, records, *, retention_until=100):
        self.origin = records[0]["account_authority_id"]
        self.account = deepcopy(records[0]["account_id"])
        self.records = deepcopy(records)
        self.retention_until = retention_until
        self.active_relationships = set()
        self.sealed_erasure_peers = set()
        self.erasure_sequence = None

    def grant_relationship(self, account, service):
        self.active_relationships.add((wire(account), service))

    def revoke_relationship(self, account, service):
        self.active_relationships.discard((wire(account), service))

    def seal_erasure(self, sealed, keys):
        record = self.records[-1]
        require(sealed["manifest"]["record_digest"] == digest(record))
        floors = verify_manifest(
            sealed["manifest"], sealed["peers"], self.account, self.origin, keys
        )
        self.sealed_erasure_peers = set(floors)
        self.erasure_sequence = record["status_sequence"]

    def resolve(self, caller, request, *, now=0):
        RESOLVE_REQ.validate(request)
        if request["account_authority_id"] != self.origin or request["account_id"] != self.account:
            return 404, "not_found"
        has_live_rel = (wire(self.account), caller) in self.active_relationships
        has_erasure_grant = (
            self.erasure_sequence is not None
            and now < self.retention_until
            and caller in self.sealed_erasure_peers
        )
        if not (has_live_rel or has_erasure_grant):
            return 404, "not_found"
        upper = len(self.records) if has_live_rel else self.erasure_sequence
        start = request["from_status_sequence"]
        limit = request["limit"]
        available = [r for r in self.records if start <= r["status_sequence"] <= upper]
        window = available[:limit]
        has_more = len(available) > limit
        body = dict(
            account_authority_id=self.origin,
            account_id=self.account,
            records=window,
            has_more=has_more,
        )
        if has_more:
            body["next_status_sequence"] = window[-1]["status_sequence"] + 1
        RESOLVE_RESP.validate(body)
        return 200, json.loads(wire(body))


class PeerStatusReplica:
    """External Station status replica that never skips predecessors or erases from receipts alone."""

    def __init__(self, service_id, account, origin, keys, *, local_boundaries=(), admitted=()):
        self.service_id = service_id
        self.account = deepcopy(account)
        self.origin = origin
        self.keys = keys
        self.local_boundaries = sorted(set(local_boundaries))
        self.ledger = {}
        for rec in admitted:
            self._append_verified(rec)
        self.pending_receipts = []
        self.fenced = False
        self.deletions = 0
        self.feedback = []

    def _append_verified(self, rec):
        expected_seq = len(self.ledger) + 1
        prev_id = self.ledger[expected_seq - 1]["account_status_record_id"] if expected_seq > 1 else None
        verify_status_record(rec, self.keys, self.origin, self.account, expected_seq, prev_id)
        self.ledger[expected_seq] = deepcopy(rec)

    def receive_primary_receipt(self, receipt):
        self.pending_receipts.append(deepcopy(receipt))
        return "accepted_evidence_only"

    def receive_status_publication(self, record, authority, *, now=0, page_limit=2):
        target_seq = record["status_sequence"]
        while len(self.ledger) + 1 < target_seq:
            req = dict(
                account_authority_id=self.origin,
                account_id=self.account,
                from_status_sequence=len(self.ledger) + 1,
                limit=page_limit,
            )
            code, payload = authority.resolve(self.service_id, req, now=now)
            if code != 200:
                return code, payload
            records = payload["records"]
            if not records:
                return 409, "sequence_gap"
            for item in records:
                if item["status_sequence"] == len(self.ledger) + 1:
                    self._append_verified(item)
        if len(self.ledger) + 1 == target_seq:
            self._append_verified(record)
        latest = self.ledger[len(self.ledger)]
        if latest["status"] == "erasure_pending" and not self.fenced:
            self.fenced = True
            if not self.local_boundaries:
                self.feedback.append(signed_result(latest, self.service_id, [], number=1))
            else:
                for idx, boundary in enumerate(self.local_boundaries, 1):
                    self.deletions += 1
                    self.feedback.append(
                        signed_result(
                            latest, self.service_id, self.local_boundaries, boundary=boundary, number=idx
                        )
                    )
        return 200, "converged"


def winning_receipts(receipts):
    superseded = {
        r["supersedes_receipt_id"]
        for r in receipts
        if "supersedes_receipt_id" in r
    }
    winners = [r for r in receipts if r["receipt_id"] not in superseded]
    return sorted(
        winners,
        key=lambda r: (r["issuer_id"], r.get("scope", {}).get("storage_boundary", "")),
    )


class HolderErasureStatusService:
    """Paginated holder erasure evidence service bounded by the 8 MiB response budget."""

    def __init__(self, application, *, holder_jkt="jkt-holder-1", retention_until=100,
                 max_response_bytes=MAX_RESPONSE_BYTES, cursor_ttl=10):
        self.service_id = ORIGIN
        self.application = deepcopy(application)
        self.holder_jkt = holder_jkt
        self.retention_until = retention_until
        self.max_response_bytes = max_response_bytes
        self.cursor_ttl = cursor_ttl
        self.erasure_state = "accepted"
        self.sealed = None
        self.receipts = []
        self.tokens = {}
        self.cuts = {}
        self.cursors = {}
        self.token_seq = 0
        self.cut_seq = 0

    def issue_token(self, jkt, *, expires_at):
        require(jkt == self.holder_jkt)
        self.token_seq += 1
        token = f"erasure_token_{self.token_seq:04d}_" + ("x" * 32)
        self.tokens[token] = (jkt, expires_at)
        return token

    def recover_token(self, jkt, *, now, ttl=20):
        if now >= self.retention_until or jkt != self.holder_jkt:
            return 404, "not_found"
        return 200, self.issue_token(jkt, expires_at=min(self.retention_until, now + ttl))

    def update_state(self, erasure_state, *, sealed=None, receipts=None):
        self.erasure_state = erasure_state
        if sealed is not None:
            self.sealed = deepcopy(sealed)
        if receipts is not None:
            self.receipts = winning_receipts(receipts)

    def _freeze_cut(self):
        self.cut_seq += 1
        peers = deepcopy(self.sealed["peers"]) if self.sealed else []
        manifest = deepcopy(self.sealed["manifest"]) if self.sealed else None
        winners = deepcopy(self.receipts)
        cut = dict(
            cut_id=self.cut_seq,
            erasure_state=self.erasure_state,
            manifest=manifest,
            peers=peers,
            peer_bytes=[len(wire(p)) for p in peers],
            receipts=winners,
            receipt_bytes=[len(wire(r)) for r in winners],
            total_receipt_count=len(winners),
            receipts_digest=digest(winners),
        )
        self.cuts[self.cut_seq] = cut
        return cut

    def _pack_slice(self, cut, peer_idx, receipt_idx):
        peers_total = len(cut["peers"])
        receipts_total = len(cut["receipts"])
        base = dict(
            application=self.application,
            erasure_state=cut["erasure_state"],
            peers=[],
            total_receipt_count=cut["total_receipt_count"],
            receipts_digest=cut["receipts_digest"],
            receipts=[],
            has_more=False,
        )
        if cut["manifest"] is not None:
            base["affected_peer_manifest"] = cut["manifest"]
        final_overhead = len(wire(base))
        more_probe = dict(base, next_cursor=CURSOR_PLACEHOLDER, has_more=True)
        more_overhead = len(wire(more_probe))
        require(final_overhead <= self.max_response_bytes)

        # Compute whether remaining items fit in the final page without a cursor.
        rem_peer_bytes = (
            sum(cut["peer_bytes"][peer_idx:]) + max(0, peers_total - peer_idx - 1)
            if peer_idx < peers_total
            else 0
        )
        rem_receipt_bytes = (
            sum(cut["receipt_bytes"][receipt_idx:]) + max(0, receipts_total - receipt_idx - 1)
            if receipt_idx < receipts_total
            else 0
        )
        if final_overhead + rem_peer_bytes + rem_receipt_bytes <= self.max_response_bytes:
            return cut["peers"][peer_idx:], cut["receipts"][receipt_idx:], peers_total, receipts_total, False

        used = more_overhead
        p_end = peer_idx
        while p_end < peers_total:
            delta = cut["peer_bytes"][p_end] + (1 if p_end > peer_idx else 0)
            if used + delta > self.max_response_bytes:
                break
            used += delta
            p_end += 1

        r_end = receipt_idx
        if p_end == peers_total:
            while r_end < receipts_total:
                delta = cut["receipt_bytes"][r_end] + (1 if r_end > receipt_idx else 0)
                if used + delta > self.max_response_bytes:
                    break
                used += delta
                r_end += 1

        require(p_end > peer_idx or r_end > receipt_idx)
        return cut["peers"][peer_idx:p_end], cut["receipts"][receipt_idx:r_end], p_end, r_end, True

    def get_status(self, request_id, token, dpop_jkt, *, cursor=None, now=0):
        if token not in self.tokens:
            return 401, "unauthenticated"
        bound_jkt, token_exp = self.tokens[token]
        if dpop_jkt != bound_jkt:
            return 401, "unauthenticated"
        if now >= token_exp:
            return 401, "erasure_status_token_expired"
        if request_id != self.application["request_id"] or now >= self.retention_until:
            return 404, "not_found"

        if cursor is None:
            cut = self._freeze_cut()
            peer_idx, receipt_idx = 0, 0
        else:
            if not isinstance(cursor, str) or not cursor.startswith("ak:cursor:") or len(cursor) != len(CURSOR_PLACEHOLDER):
                return 400, "cursor_invalid"
            stored = self.cursors.get(cursor)
            if stored is None:
                return 400, "cursor_integrity_invalid"
            scope, cut_id, peer_idx, receipt_idx, expires_at = stored
            expected_scope = (self.service_id, STATUS_GET, request_id, wire(self.application["account_id"]), dpop_jkt)
            if scope != expected_scope:
                return 400, "cursor_integrity_invalid"
            if now >= expires_at or cut_id not in self.cuts:
                return 409, "cursor_expired"
            cut = self.cuts[cut_id]

        peers_slice, receipts_slice, next_p, next_r, has_more = self._pack_slice(cut, peer_idx, receipt_idx)
        body = dict(
            application=self.application,
            erasure_state=cut["erasure_state"],
            peers=peers_slice,
            total_receipt_count=cut["total_receipt_count"],
            receipts_digest=cut["receipts_digest"],
            receipts=receipts_slice,
            has_more=has_more,
        )
        if cut["manifest"] is not None:
            body["affected_peer_manifest"] = cut["manifest"]
        if has_more:
            scope = (self.service_id, STATUS_GET, request_id, wire(self.application["account_id"]), dpop_jkt)
            seed = wire([self.service_id, request_id, dpop_jkt, cut["cut_id"], next_p, next_r, now])
            next_cursor = "ak:cursor:" + b64u(sha256(seed).digest())
            self.cursors[next_cursor] = (
                scope,
                cut["cut_id"],
                next_p,
                next_r,
                min(self.retention_until, now + self.cursor_ttl),
            )
            body["next_cursor"] = next_cursor
        encoded = wire(body)
        require(len(encoded) <= self.max_response_bytes)
        return 200, json.loads(encoded)


def assemble_holder_pages(pages):
    require(isinstance(pages, list) and bool(pages))
    first = pages[0]
    has_manifest = "affected_peer_manifest" in first
    header_keys = ("application", "erasure_state", "total_receipt_count", "receipts_digest")
    header = {k: wire(first[k]) for k in header_keys}
    manifest_wire = wire(first["affected_peer_manifest"]) if has_manifest else None

    all_peers = []
    all_receipts = []
    seen_Receipt_Phase = False
    for idx, page in enumerate(pages):
        STATUS.validate(page)
        require(len(wire(page)) <= MAX_RESPONSE_BYTES)
        require(("affected_peer_manifest" in page) == has_manifest)
        for k in header_keys:
            require(wire(page[k]) == header[k])
        if has_manifest:
            require(wire(page["affected_peer_manifest"]) == manifest_wire)
        is_last = idx + 1 == len(pages)
        require(page["has_more"] == (not is_last))
        if page["peers"]:
            require(not seen_Receipt_Phase)
            all_peers.extend(page["peers"])
        if page["receipts"]:
            seen_Receipt_Phase = True
            all_receipts.extend(page["receipts"])

    if has_manifest:
        manifest = first["affected_peer_manifest"]
        require(len(all_peers) == manifest["total_peer_count"])
        require(digest(all_peers) == manifest["peers_digest"])
    else:
        require(not all_peers)
    require(len(all_receipts) == first["total_receipt_count"])
    require(digest(all_receipts) == first["receipts_digest"])
    return dict(
        application=first["application"],
        erasure_state=first["erasure_state"],
        affected_peer_manifest=first.get("affected_peer_manifest"),
        peers=all_peers,
        receipts=all_receipts,
    )


def offline_complete(pages_or_body, origin, keys):
    pages = [pages_or_body] if isinstance(pages_or_body, dict) else list(pages_or_body)
    try:
        assembled = assemble_holder_pages(pages)
        if assembled["erasure_state"] != "completed" or assembled["affected_peer_manifest"] is None:
            return False
        account = assembled["application"]["account_id"]
        manifest = assembled["affected_peer_manifest"]
        floors = verify_manifest(manifest, assembled["peers"], account, origin, keys)
        mandatory = {origin, account["station_id"]}
        expected = mandatory | floors.keys()
        groups, winners, ids = {}, [], set()
        for signed in assembled["receipts"]:
            receipt = dict(signed)
            issuer = receipt["issuer_id"]
            require(issuer in expected and (issuer, receipt["receipt_id"]) not in ids)
            ids.add((issuer, receipt["receipt_id"]))
            require(
                receipt["trigger"]
                == dict(
                    kind="account_status_record",
                    account_status_record_id=manifest["account_status_record_id"],
                )
            )
            require(receipt["subject"] == dict(kind="principal", subject_ref=account["principal_id"]))
            proofs = receipt.pop("proofs")
            for proof in proofs:
                key = keys.get(
                    (issuer, proof["verification_method"], receipt.get("issued_at", receipt["completed_at"]))
                )
                if key is None:
                    continue
                try:
                    key.verify(strict_base64url(proof["signature"], 64), RECEIPT + wire(receipt))
                    break
                except InvalidSignature:
                    continue
            else:
                return False
            applicable = receipt["applicable_storage_boundaries"]
            require(groups.setdefault(issuer, applicable) == applicable == sorted(set(applicable)))
            require(floors.get(issuer, set()).issubset(applicable))
            if not applicable:
                require(issuer not in mandatory and receipt["outcome"] == "no_applicable_boundaries")
                winners.append((issuer, ""))
            else:
                boundary = receipt["scope"]["storage_boundary"]
                require(boundary in applicable and receipt["outcome"] == "completed")
                winners.append((issuer, boundary))
        return groups.keys() == expected and winners == sorted(
            (issuer, b) for issuer, group in groups.items() for b in (group or [""])
        )
    except (KeyError, ValueError, InvalidSignature, Exception):
        return False
