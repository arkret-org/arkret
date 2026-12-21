"""Reference arithmetic for v1 snapshot conformance vectors (integer-only JCS)."""
from hashlib import sha256

from tools.generators.lib.reference_json import jcs_bytes

PAGE = 4_194_304
LIMIT = PAGE - 1
NORMAL = 1984 * LIMIT
MAXIMUM = 2048 * LIMIT
ROW = 1_048_576
CALL_ROW = 4_190_000
CALL_RESERVE = 2 * (CALL_ROW + 1) + ROW + 1
BRAKES = {"realm_freeze", "realm_archive", "realm_tombstone"}
CALL_LARGE = {"call_roster", "call_moderation"}


def admitted(old, new, *, safety=False):
    return 0 <= old <= MAXIMUM and 0 <= new <= MAXIMUM and (safety or new <= max(old, NORMAL))


def charged_weight(ordinary, active_calls, *, private=False):
    """ordinary excludes live call slots and the three precharged Realm slots."""
    if ordinary < 0 or not 0 <= active_calls <= 16:
        raise ValueError("invalid weight or call count")
    return ordinary + active_calls * CALL_RESERVE + (0 if private else len(BRAKES) * (ROW + 1))


def digest(entries):
    return "sha256:" + sha256(jcs_bytes(entries)).hexdigest()


def ordered_rows(rows, verified_source):
    previous = None
    for row in rows:
        selector = row["selector"]
        kind = selector["kind"]
        if kind == "message_revision":
            raise ValueError("timeline content")
        size = len(jcs_bytes(row))
        if size > (CALL_ROW if kind in CALL_LARGE else ROW):
            raise ValueError("oversized row")
        key = jcs_bytes(verified_source(row)), kind.encode(), jcs_bytes(selector)
        if previous is not None and key <= previous:
            raise ValueError("duplicate or unordered selector")
        previous = key
        yield row, size


def pages(rows, verified_source):
    current, weight = [], 0
    for row, size in ordered_rows(rows, verified_source):
        if weight + size + 1 > LIMIT:
            yield current
            current, weight = [], 0
        current.append(row)
        weight += size + 1
    yield current


def verify(manifest, stream, verified_source):
    """Validate isolated pages after manifest authentication, before installation."""
    hashes = manifest["page_digests"]
    if not 1 <= len(hashes) <= 4096:
        raise ValueError("page count")
    total = int(manifest["total_entry_count"])

    def flatten():
        previous_size = 0
        count = 0
        for index, page in enumerate(stream):
            count += 1
            if "snapshot_id" in manifest and page.get("snapshot_id") != manifest["snapshot_id"]:
                raise ValueError("snapshot identity")
            if index >= len(hashes) or page["page_index"] != index:
                raise ValueError("page sequence")
            if ("next_cursor" in page) != (index + 1 < len(hashes)):
                raise ValueError("continuation")
            entries = page["entries"]
            if not entries and (total or len(hashes) != 1):
                raise ValueError("empty page")
            size = len(jcs_bytes(entries))
            if size > PAGE or digest(entries) != hashes[index]:
                raise ValueError("page bytes")
            if index and previous_size + 1 + len(jcs_bytes(entries[0])) <= PAGE:
                raise ValueError("premature split")
            previous_size = size
            yield from entries
        if count != len(hashes):
            raise ValueError("missing page")

    if sum(1 for _ in ordered_rows(flatten(), verified_source)) != total:
        raise ValueError("entry count")


def checkpoint_rows(checkpoint):
    """Convert the fixtures' single-stream reducer table into canonical page order."""
    return sorted(checkpoint["current_state_entries"],
                  key=lambda row: (row["selector"]["kind"], jcs_bytes(row["selector"])))


def checkpoint_core(checkpoint):
    entries = checkpoint_rows(checkpoint)
    fields = {k: v for k, v in checkpoint.items() if k not in
              {"current_state_entries", "snapshot_id", "signature", "total_entry_count", "page_digests"}}
    return dict(fields, total_entry_count=str(len(entries)), page_digests=[digest(entries)])


def manifest_of(checkpoint):
    return {key: value for key, value in checkpoint.items() if key != "current_state_entries"}


def validate_checkpoint(checkpoint, validator):
    """Check fixture page, never accept the internal reducer table as a wire field."""
    manifest = manifest_of(checkpoint)
    entries = checkpoint_rows(checkpoint)
    validator("").validate(manifest)
    page = dict(snapshot_id=manifest["snapshot_id"], page_index=0, entries=entries)
    validator("#/$defs/snapshot_page").validate(page)
    heads = manifest["visible_stream_heads"]
    if len(heads) != 1:
        raise ValueError("single-source fixture required")
    verify(manifest, [page], lambda _: heads[0]["stream_ref"])
    return manifest
