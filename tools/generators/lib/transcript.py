"""Typed transcript projections for registered object-signature domains."""
import base64
import copy
import hashlib
import json

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


from tools.generators.lib.reference_json import jcs_bytes as canonical


def pointer(value, path):
    if not path:
        return value
    if not path.startswith("/"):
        raise ValueError(path)
    for part in path[1:].split("/"):
        key = part.replace("~1", "/").replace("~0", "~")
        value = value[int(key)] if isinstance(value, list) else value[key]
    return value


def project(descriptor, carrier, context):
    unsigned = copy.deepcopy(carrier)
    for path in descriptor["stripped_fields"]:
        parent, _, key = path.rpartition("/")
        del pointer(unsigned, parent)[key]
    bindings = descriptor["injected_context_bindings"]
    external = {source[1:] for source in bindings.values() if source.startswith("@")}
    if context.keys() != external:
        raise ValueError("missing or unregistered transcript context")
    if not bindings:
        return unsigned

    def resolve(source):
        if source.startswith("@"):
            return context[source[1:]]
        if source == "$domain":
            return descriptor["domain"]
        if source == "$algorithm":
            return "Ed25519"
        if source == "$digest":
            return "sha256:" + hashlib.sha256(canonical(unsigned)).hexdigest()
        if source.startswith("$unsigned"):
            return pointer(unsigned, source[len("$unsigned"):])
        if source.startswith("$omit:"):
            return {k: v for k, v in carrier.items() if k not in source[6:].split(",")}
        if source.startswith("$auth:"):
            return {k: v for k, v in carrier["requester_authorization"].items()
                    if k not in source[6:].split(",")}
        return pointer(carrier, source)

    if "" in bindings:
        if len(bindings) != 1:
            raise ValueError("ambiguous root projection")
        return resolve(bindings[""])
    result = {}
    for name, source in bindings.items():
        if name.endswith("?") and source[1:] not in carrier:
            continue
        result[name.rstrip("?")] = resolve(source)
    return result


def preimage(descriptor, carrier, context):
    if descriptor["preimage_encoding"] == "jcs_binding_object":
        proof, = carrier["proofs"]
        if set(proof) != {"verification_method", "created_at", "signature"}:
            raise ValueError("unexpected disclosure proof shape")
        encoded = pointer(carrier, descriptor["proof_field_path"])
        raw_sig = base64.urlsafe_b64decode(encoded + "==")
        if len(raw_sig) != 64 or base64.urlsafe_b64encode(raw_sig).decode("ascii").rstrip("=") != encoded:
            raise ValueError("expected a canonical 64-byte Ed25519 signature")
        return canonical(project(descriptor, carrier, context))
    if descriptor["preimage_encoding"] == "nul_prefixed_jcs":
        return descriptor["domain"].encode("ascii") + bytes([0]) + canonical(project(descriptor, carrier, context))
    if descriptor["preimage_encoding"] != "domain_prefixed_jcs":
        raise ValueError("unsupported encoding")
    return (descriptor["domain"] + "\n").encode() + canonical(project(descriptor, carrier, context))


def verify(descriptor, public_key, signature, message):
    if descriptor["allowed_algorithms"] != ["Ed25519"]:
        raise ValueError("unregistered algorithm")
    Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)


def context_preimage(row, carrier, index=0):
    """Build the registered Applet or MIMI binding after carrier validation."""
    if (row["preimage_construction"] != "domain_prefixed_jcs"
            or row["prefix_form"] != "UTF8(context + LF)"
            or row["signature_algorithm"] != "Ed25519"):
        raise ValueError("wrong object proof profile")
    domain = row["context"]
    if domain in {"ak.realm_invite_link.accept_proof.v1", "ak.realm_invite_link.preview_proof.v1"}:
        if index or set(carrier) != set(row["binding_fields"]):
            raise ValueError("invalid invite proof binding")
        expected = next(x["source"].removeprefix("constant ") for x in row["injected_fields"]
                        if x["field"] == "audience")
        if carrier["audience"] != expected:
            raise ValueError("wrong invite audience")
        return (domain + chr(10)).encode() + canonical(carrier)
    if domain in {"ak.account_erasure_recover_proof.v1", "ak.agent_action_request_attestation.v1"}:
        fields = row["binding_fields"]
        excluded = {"signature"}
        if domain == "ak.account_erasure_recover_proof.v1":
            excluded.add("holder_public_key")
        if index != 0 or set(carrier) != set(fields) | excluded:
            raise ValueError("invalid single-signer carrier")
        return (domain + "\n").encode() + canonical({k: carrier[k] for k in fields})
    field = {"ak.applet_package_proof.v1": "proof",
             "ak.mimi_request_consent_request_proof.v1": "proofs",
             "ak.mimi_update_consent_request_proof.v1": "signature"}[domain]
    unsigned = dict(carrier)
    proof = unsigned.pop(field)
    if field == "proofs":
        if not 0 <= index < len(proof):
            raise ValueError("invalid signer index")
        proof = proof[index]
    elif index != 0:
        raise ValueError("single signer")
    if field == "proof":
        source = {k: v for k, v in unsigned.items() if k not in ("package_digest", "registration_epoch")}
        if unsigned["package_digest"] != "sha256:" + hashlib.sha256(canonical(source)).hexdigest():
            raise ValueError("package digest mismatch")
    binding = {"context": domain}
    sources = {v["field"]: v["source"] for v in row["injected_fields"]}
    for name in row["binding_fields"]:
        key = name.rstrip("?")
        if key == "payload_digest":
            binding[key] = "sha256:" + hashlib.sha256(canonical(unsigned)).hexdigest()
        elif key == "issuer":
            binding[key] = unsigned[sources[key].removeprefix("request.")]
        elif key == "operation_id":
            binding[key] = sources[key].removeprefix("constant ")
        elif key in ("verification_method", "created_at", "domain", "audience"):
            if key in proof or not name.endswith("?"):
                binding[key] = proof[key]
        else:
            binding[key] = unsigned[key]
    return (domain + "\n").encode() + canonical(binding)
