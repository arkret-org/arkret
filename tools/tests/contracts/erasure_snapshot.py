"""Reference for separate home, issuer and offline holder erasure ledgers."""

from copy import deepcopy
from hashlib import sha256
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tools.generators.lib.session_grant_reference import b64u, jcs_text, strict_base64url
from tools.tests.contracts.test_http_admission_and_continuation import EDGE, read, validator

VECTOR = EDGE["erasure_propagation"]["home_snapshot"]
RESOLVE = "ak.peer.account_status.erasure_peers.read.resolve.v1"
DOMAIN = b"ak.account_erasure_peer_manifest_proof.v1\n"
RECEIPT = b"ak.erasure_receipt.payload.v1\n"
NOW = VECTOR["accepted_at"]
SIZE = VECTOR["page_size"]
ACCOUNT = "schemas/account-operations.schema.json#/$defs/"
SHAPE = validator(ACCOUNT + "account_erasure_affected_peer_snapshot")
PAGE = validator(ACCOUNT + "account_erasure_peers_resolve_response_body")
STATUS = validator(ACCOUNT + "account_erasure_status_response_body")
HOME = "ak:did_core:web:home.example"
ORIGIN = "ak:did_core:web:origin.example"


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


def status_record(origin=ORIGIN):
    cases = read("fixtures/account-status-issuer-ledger-fixture.json")["controller_gate_basis_contract"]["cases"]
    record = next(case["private_current_record"] for case in cases if case["name"] == "successor_erasure_pending")
    record["account_authority_id"] = origin
    record["account_id"]["station_id"] = HOME
    del record["proof"], record["account_status_record_id"]
    record["account_status_record_id"] = "ak:account_status_record:" + b64u(b"\x01" + sha256(wire(record)).digest())
    proof = dict(payload_digest=digest(record), verification_method=method(origin), created_at=record["issued_at"])
    domain = "ak.account_status_record_proof.v1"
    proof["signature"] = b64u(signer(origin).sign((domain + "\n").encode() + wire(dict(proof, context=domain))))
    record["proof"] = proof
    validator(ACCOUNT + "account_status_record").validate(record)
    return record


def binding(record):
    return {k: record[k] for k in ("account_authority_id", "account_id", "account_status_record_id")}


class HomeIndex:
    """Inputs are authenticated bindings and an independently admitted status chain."""

    def __init__(self, record):
        self.account = deepcopy(record["account_id"])
        self.origin = record["account_authority_id"]
        self.index = {}
        self.sealed = None
        self.reads = 0
        self.cursors = {}

    def register(self, account, service, mandatory=()):
        if self.sealed or account != self.account or service in {HOME, self.origin}:
            return False
        self.index.setdefault(service, set()).update(mandatory)
        return True

    def accept(self, record):
        require(record["account_id"] == self.account and record["account_authority_id"] == self.origin
                and record["status"] == "erasure_pending")
        if self.sealed:
            require(self.sealed["manifest"]["record_digest"] == digest(record))
            return
        peers = [dict(service_id=s, mandatory_storage_boundaries=sorted(self.index[s])) for s in sorted(self.index)]
        core = dict(schema="ak.schema.account_erasure_affected_peer_manifest.v1", **binding(record),
                    record_digest=digest(record), status_sequence=record["status_sequence"],
                    total_peer_count=len(peers), page_count=max(1, (len(peers) + SIZE - 1) // SIZE),
                    peers_digest=digest(peers), issued_at=NOW)
        proof = dict(payload_digest=digest(core), verification_method=method(HOME), created_at=NOW,
                     signature=b64u(signer(HOME).sign(DOMAIN + wire(core))))
        self.sealed = json.loads(wire(dict(manifest=dict(core, proof=proof), peers=peers)))
        self.outbox = {p["service_id"]: wire(record) for p in peers}

    def resolve(self, caller, request, now=0):
        if (caller != self.origin or request["account_authority_id"] != caller
                or request["account_id"] != self.account):
            return 404, "not_found"
        self.reads += 1
        if not self.sealed:
            return 409, "failed_precondition"
        manifest = self.sealed["manifest"]
        if request["account_status_record_id"] != manifest["account_status_record_id"]:
            return 409, "account_status_record_fork"
        scope = wire([caller, HOME, RESOLVE, self.origin, self.account, request["account_status_record_id"],
                      manifest["peers_digest"]])
        index = 0
        if "cursor" in request:
            cursor = request["cursor"]
            if not cursor.startswith("ak:cursor:"):
                return 400, "cursor_invalid"
            stored, index, expiry = self.cursors.get(cursor, (None, None, None))
            if expiry is not None and now >= expiry:
                return 410, "cursor_expired"
            if scope != stored:
                return 403, "cursor_context_mismatch"
        page = dict(manifest=manifest, page_index=index, peers=self.sealed["peers"][index * SIZE:(index + 1) * SIZE],
                    has_more=index + 1 < manifest["page_count"])
        if page["has_more"]:
            token = "ak:cursor:" + b64u(sha256(scope + wire([now, index + 1])).digest())
            self.cursors[token] = scope, index + 1, now + 10
            page["next_cursor"] = token
        return 200, json.loads(wire(page))


def verify_snapshot(snapshot, account, origin, keys):
    SHAPE.validate(snapshot)
    peers = snapshot["peers"]
    core = dict(snapshot["manifest"])
    proof = core.pop("proof")
    home = account["station_id"]
    require(core["account_id"] == account and core["account_authority_id"] == origin)
    require(core["issued_at"] == proof["created_at"] and proof["payload_digest"] == digest(core))
    key = keys[home, proof["verification_method"], core["issued_at"]]
    key.verify(strict_base64url(proof["signature"], 64), DOMAIN + wire(core))
    require(len(peers) == core["total_peer_count"] and digest(peers) == core["peers_digest"])
    require(core["page_count"] == max(1, (len(peers) + SIZE - 1) // SIZE))
    services = [p["service_id"] for p in peers]
    require(services == sorted(set(services) - {home, origin}))
    for peer in peers:
        bounds = peer["mandatory_storage_boundaries"]
        require(bounds == sorted(set(bounds)))
    return {p["service_id"]: set(p["mandatory_storage_boundaries"]) for p in peers}


def assemble(pages, record, keys):
    require(bool(pages))
    manifest = pages[0]["manifest"]
    require(len(pages) == manifest["page_count"] and manifest["record_digest"] == digest(record))
    for field in (*binding(record), "status_sequence"):
        require(manifest[field] == record[field])
    peers = []
    for index, page in enumerate(pages):
        PAGE.validate(page)
        require(page["page_index"] == index and page["has_more"] == (index + 1 < len(pages)))
        require(wire(page["manifest"]) == wire(manifest))
        peers.extend(page["peers"])
    snapshot = json.loads(wire(dict(manifest=manifest, peers=peers)))
    verify_snapshot(snapshot, record["account_id"], record["account_authority_id"], keys)
    return snapshot


def signed_result(record, issuer, manifest, boundary=None, outcome="completed", number=1):
    body = dict(schema="ak.schema.erasure_receipt.v1",
                receipt_id=f"ak:receipt:01970e58-0004-7000-8000-{number:012d}",
                trigger=dict(kind="account_status_record", account_status_record_id=record["account_status_record_id"]),
                issuer_id=issuer, subject=dict(kind="principal", subject_ref=record["account_id"]["principal_id"]),
                applicable_storage_boundaries=manifest, outcome=outcome, completed_at=NOW)
    if manifest:
        body.update(scope=dict(storage_boundary=boundary or manifest[0]), erased_classes=[])
    else:
        body["outcome"] = "no_applicable_boundaries"
    signature = b64u(signer(issuer).sign(RECEIPT + wire(body)))
    return dict(body, proofs=[dict(verification_method=method(issuer), signature=signature)])


def offline_complete(body, origin, keys):
    if not STATUS.is_valid(body) or body["erasure_state"] != "completed":
        return False
    account = body["application"]["account_id"]
    snap = body["affected_peer_snapshot"]
    try:
        floors = verify_snapshot(snap, account, origin, keys)
        mandatory = {origin, account["station_id"]}
        expected = mandatory | floors.keys()
        groups, winners, ids = {}, [], set()
        for signed in body["receipts"]:
            receipt = dict(signed)
            issuer = receipt["issuer_id"]
            require(issuer in expected and (issuer, receipt["receipt_id"]) not in ids)
            ids.add((issuer, receipt["receipt_id"]))
            require(receipt["trigger"] == dict(kind="account_status_record",
                                               account_status_record_id=snap["manifest"]["account_status_record_id"]))
            require(receipt["subject"] == dict(kind="principal", subject_ref=account["principal_id"]))
            proofs = receipt.pop("proofs")
            for proof in proofs:
                key = keys.get((issuer, proof["verification_method"], receipt.get("issued_at", receipt["completed_at"])))
                if key is None:
                    continue
                try:
                    key.verify(strict_base64url(proof["signature"], 64), RECEIPT + wire(receipt))
                    break
                except InvalidSignature:
                    continue
            else:
                return False
            manifest = receipt["applicable_storage_boundaries"]
            require(groups.setdefault(issuer, manifest) == manifest == sorted(set(manifest)))
            require(floors.get(issuer, set()).issubset(manifest))
            if not manifest:
                require(issuer not in mandatory)
                winners.append((issuer, ""))
            else:
                boundary = receipt["scope"]["storage_boundary"]
                require(boundary in manifest and receipt["outcome"] == "completed")
                winners.append((issuer, boundary))
        return groups.keys() == expected and winners == sorted(
            (issuer, b) for issuer, group in groups.items() for b in (group or [""]))
    except (KeyError, ValueError, InvalidSignature):
        return False
