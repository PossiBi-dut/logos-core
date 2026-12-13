# SPDX-License-Identifier: MPL-2.0
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Storage invariants for the immutable B1 cognition root."""
from __future__ import annotations

import re
from collections.abc import Mapping, MutableMapping
from copy import deepcopy
from typing import Any

from .models import (Conflict, IntegrityError, InvalidInput, checked_text, classify_path,
                     valid_digest, valid_id)


MAX_COGNITION_BYTES = 16 * 1024 * 1024
ENABLE_OP = "enable_cognition"
MARKER = re.compile(r"^<!-- logos-entry(-end)?:([a-f0-9]{64}) -->$", re.M)
RESERVED = re.compile(r"<!--\s*logos-entry(?:-end)?\s*:", re.I)
MANAGED_ROLES = frozenset({"topic", "judgment", "lexicon", "error_taxonomy"})


def empty_root(runtime_binding: str) -> dict[str, Any]:
    return {"schema": 1, "runtime_binding": valid_digest(runtime_binding, "runtime binding"),
            "entries": {}, "links": {}, "operations": {}}


def append_separator(text: str) -> str:
    if not text or text.endswith("\n\n"):
        return ""
    return "\n" if text.endswith("\n") else "\n\n"


def wrap_entry(identifier: str, body: str) -> str:
    valid_digest(identifier, "entry ID")
    if not isinstance(body, str) or not body.strip() or RESERVED.search(body):
        raise InvalidInput("Managed entry body is empty or contains a reserved anchor")
    return f"<!-- logos-entry:{identifier} -->\n{body}\n<!-- logos-entry-end:{identifier} -->"


def _spans(text: str):
    active = None
    start = 0
    markers = list(MARKER.finditer(text))
    if len(markers) != len(RESERVED.findall(text)):
        raise IntegrityError("Malformed or misplaced managed entry anchor")
    for marker in markers:
        closing, identifier = marker.groups()
        if closing is None:
            if active is not None:
                raise IntegrityError("Nested managed entry anchors")
            active, start = identifier, marker.end() + 1
        else:
            if active != identifier or marker.start() <= start:
                raise IntegrityError("Unmatched managed entry anchor")
            yield identifier, text[start:marker.start() - 1]
            active = None
    if active is not None:
        raise IntegrityError("Unclosed managed entry anchor")


def entry_body(text: str, identifier: str) -> str:
    valid_digest(identifier, "entry ID")
    bodies = [body for key, body in _spans(text) if key == identifier]
    if len(bodies) != 1:
        raise IntegrityError("Managed entry has no unique anchor")
    return bodies[0]


def validate_anchors(root, assets, documents):
    from .store import digest
    if (not isinstance(root, dict) or set(root) != {"schema", "runtime_binding", "entries", "links", "operations"}
            or type(root["schema"]) is not int or root["schema"] not in (1, 2)):
        raise IntegrityError("Invalid cognition root")
    valid_digest(root["runtime_binding"], "runtime binding")
    for name in ("entries", "links", "operations"):
        if not isinstance(root[name], Mapping):
            raise IntegrityError("Invalid cognition map")
    seen = set()
    for path, text in documents.items():
        for identifier, body in _spans(text):
            row = root["entries"].get(identifier)
            if (identifier in seen or not isinstance(row, dict) or row.get("path") != path
                    or not body.strip() or assets[path].role not in MANAGED_ROLES or assets[path].scope == "shared"
                    or row.get("body_sha256") != digest(body.encode("utf-8"))):
                raise IntegrityError("Managed anchor disagrees with entry or asset policy")
            seen.add(identifier)
    if seen != root["entries"].keys():
        raise IntegrityError("Managed entry is missing its anchor")


def has_pinned_answer(root, pin):
    row = root["entries"][pin["id"]]
    return any(edge["kind"] == "answer" and edge["source"] == pin
               and edge["target"]["id"] != pin["id"] and edge["target"] in row["dependencies"]
               for edge in root["links"].values())


def validate_new_answers(root, operation):
    # New publication policy. Older B1 manifests and hashes remain verifiable.
    for pin in root["operations"][operation]["targets"]:
        if root["entries"][pin["id"]]["status"] == "answered" and not has_pinned_answer(root, pin):
            raise IntegrityError("An answered revision requires its own fixed answer relation")


def validate_edge(parent, child, revision, parent_version):
    deltas = {name: changed(parent[name], child[name]) for name in MAPS}
    before_entries, after_entries = deltas["entries"]
    before_links, after_links = deltas["links"]
    before_ops, after_ops = deltas["operations"]
    if parent["schema"] > child["schema"]:
        raise IntegrityError("Cognition format cannot downgrade")
    if parent["runtime_binding"] != child["runtime_binding"]:
        raise IntegrityError("Cognition runtime binding changed")
    changed_ids = set()
    for identifier, before in before_entries.items():
        after = after_entries.get(identifier)
        if after == before:
            continue
        if not after or after["rev"] != before["rev"] + 1 or after["path"] != before["path"]:
            raise IntegrityError("Entry removal, relocation or revision gap")
        if child["schema"] == 2 and any(
                field in before and after.get(field) != before[field]
                for field in ("created_order", "created_at", "origin")):
            raise IntegrityError("Entry revision changed its creation metadata")
        if any(ref not in after["materials"] for ref in before["materials"]):
            raise IntegrityError("Entry revision removed a formation source")
        for pin in before["dependencies"]:
            if pin not in after["dependencies"] and not any(
                    ref["kind"] == "entry" and ref["id"] == pin["id"] and ref["rev"] == pin["rev"]
                    for ref in after["materials"]):
                raise IntegrityError("Entry revision discarded a pinned dependency")
        changed_ids.add(identifier)
    for identifier in after_entries.keys() - before_entries.keys():
        if child["entries"][identifier]["rev"] != 1:
            raise IntegrityError("New entry must start at revision one")
        changed_ids.add(identifier)
    for before, after in ((before_links, after_links), (before_ops, after_ops)):
        if any(after.get(key) != row for key, row in before.items()):
            raise IntegrityError("Previously committed cognition record changed")
    operation = revision.get("operation")
    new_ops = after_ops.keys() - before_ops.keys()
    if revision.get("op") != "commit_change" or not isinstance(operation, str) or new_ops != {operation}:
        raise IntegrityError("Metadata change needs exactly one matching operation")
    record = child["operations"][operation]
    if (not isinstance(revision.get("actor"), dict)
            or revision["actor"].get("principal_id") != record["principal"]):
        raise IntegrityError("Receipt principal differs from committed actor")
    if record["parent"] != parent_version or {(r["id"], r["rev"]) for r in record["targets"]} != {
            (i, child["entries"][i]["rev"]) for i in changed_ids}:
        raise IntegrityError("Operation result differs from the committed revisions")
    for key in after_links.keys() - before_links.keys():
        row = after_links[key]
        source, target = row["source"], row["target"]
        if ((child["schema"] == 2 and source["id"] == target["id"])
                or source["id"] not in changed_ids or source["rev"] != child["entries"][source["id"]]["rev"]
                or target not in child["entries"][source["id"]]["dependencies"]):
            raise IntegrityError("New link is not supported by the committed entry dependencies")
    if child["schema"] == 2:
        for pin in record["targets"]:
            row = child["entries"][pin["id"]]
            if row["status"] == "answered" and not any(
                edge["kind"] == "answer" and edge["source"] == pin and edge["target"] in row["dependencies"]
                for edge in after_links.values()
            ):
                raise IntegrityError("An answered revision requires its own fixed answer relation")
    return record


def verify_fixed_materials(refs, snap):
    from .store import digest
    for ref in refs:
        if ref["kind"] == "receipt":
            if ref["id"] not in snap.receipts:
                raise IntegrityError("Fixed receipt missing from its source version")
        elif ref["kind"] == "entry":
            row = (snap.cognition or {}).get("entries", {}).get(ref["id"])
            if not row or row["rev"] != ref["rev"]:
                raise IntegrityError("Fixed entry revision missing from its source version")
        elif ref["kind"] == "asset":
            text = snap.documents.get(ref["path"])
            if text is None:
                raise IntegrityError("Fixed Markdown material missing from its source version")
            if "start" in ref and (ref["end"] > len(text)
                    or digest(text[ref["start"]:ref["end"]].encode("utf-8")) != ref["sha256"]):
                raise IntegrityError("Fixed material range differs from its source version")


WRITABLE = MANAGED_ROLES
STATES = {"adopted", "tentative", "suspended", "open", "partial", "answered", "closed"}
CHANGES = {"create", "correction", "world_change", "narrow", "alternative", "progress"}
RELATIONS = {"answer", "support", "counterexample", "alternative", "qualifies", "related"}
UNAVAILABLE = "Material is unavailable in this scope"


class ProjectionTooLarge(InvalidInput):
    """The complete authorized projection exceeds the existing response limit."""


def _keys(value, required, optional=()):
    if not isinstance(value, dict) or not set(required) <= value.keys() <= set(required) | set(optional):
        raise InvalidInput("Unsupported fields for this operation")


def _revision(value):
    if type(value) is not int or not 1 <= value <= 2**53 - 1:
        raise InvalidInput("Invalid entry revision")
    return value


def _hash(obj):
    from .store import canonical_json, digest
    return digest(canonical_json(obj))


def _enum(value, allowed):
    if not isinstance(value, str) or value not in allowed:
        raise InvalidInput("Unsupported declared state or relation")


def _list(items, validator, *, limit=16):
    if not isinstance(items, list) or len(items) > limit:
        raise InvalidInput("Invalid bounded set")
    seen = set()
    for item in items:
        validator(item)
        key = _hash(item)
        if key in seen:
            raise InvalidInput("Duplicate element")
        seen.add(key)


def _pin(p):
    _keys(p, ("id", "rev"))
    valid_digest(p["id"])
    _revision(p["rev"])


def _material(m):
    if not isinstance(m, dict):
        raise InvalidInput("Invalid material reference")
    kind = m.get("kind")
    if kind == "host":
        _keys(m, ("kind", "ref"))
        valid_digest(m["ref"])
    elif kind == "asset":
        fields = {"kind", "version", "path"}
        span = {"start", "end", "sha256"}
        if not (m.keys() == fields or m.keys() == fields | span):
            raise InvalidInput("Invalid fixed asset span")
        valid_digest(m["version"])
        classify_path(m["path"])
        if "start" in m:
            if (type(m["start"]) is not int or type(m["end"]) is not int
                    or not 0 <= m["start"] < m["end"]):
                raise InvalidInput("Invalid fixed asset span")
            valid_digest(m["sha256"])
    elif kind in ("receipt", "entry"):
        _keys(m, ("kind", "version", "id", "rev") if kind == "entry" else ("kind", "version", "id"))
        valid_digest(m["version"])
        valid_digest(m["id"])
        if kind == "entry":
            _revision(m["rev"])
    else:
        raise InvalidInput("Unsupported material type")


def _fixed_material(m):
    if isinstance(m, dict) and m.get("kind") == "host":
        _keys(m, ("kind", "ref", "origin"))
        _material({"kind": "host", "ref": m["ref"]})
        origin = m["origin"]
        _keys(origin, ("kind", "ref_key", "subject", "event_id", "locator", "sha256", "observed_at", "occurred_at"))
        _enum(origin["kind"], {"statement", "source_excerpt", "tool_result"})
        if origin["ref_key"] != m["ref"]:
            raise IntegrityError("Material locator does not match")
        for field in ("subject", "event_id", "locator"):
            valid_id(origin[field])
        valid_digest(origin["sha256"])
        occurred, observed = origin["occurred_at"], origin["observed_at"]
        if type(occurred) is not int or type(observed) is not int or not 0 <= occurred <= observed <= 2**53 - 1:
            raise InvalidInput("Invalid material event or observation time")
        return
    _material(m)


def _new_link(link):
    _keys(link, ("target", "kind", "reason"))
    _pin(link["target"])
    _enum(link["kind"], RELATIONS)
    checked_text(link["reason"], "relation reason", 2000)


def _clock(value):
    from datetime import datetime
    if not isinstance(value, str) or len(value) > 80:
        raise InvalidInput("Invalid commit time")
    try:
        if datetime.fromisoformat(value).utcoffset() is None:
            raise ValueError
    except ValueError as exc:
        raise InvalidInput("Invalid commit time") from exc


def validate_cognition(cognition, assets, documents, receipts):
    """Validate the canonical metadata object independently of model requests.

    Version edges and reserved marker ownership are checked by the store's
    cognition codec. Foreign source *permission* is only decided by a live guard.
    """
    _keys(cognition, ("schema", "runtime_binding", "entries", "links", "operations"))
    if type(cognition["schema"]) is not int or cognition["schema"] not in (1, 2):
        raise InvalidInput("Unsupported cognitive metadata")
    valid_digest(cognition["runtime_binding"])
    entries, links, operations = (cognition[k] for k in ("entries", "links", "operations"))
    if not all(isinstance(m, Mapping) for m in (entries, links, operations)):
        raise InvalidInput("Invalid cognitive metadata")
    for identifier, row in entries.items():
        validate_entry(identifier, row, assets, entries)
    for identifier, row in links.items():
        validate_link(identifier, row, entries, reject_self=cognition["schema"] == 2)
    for identifier, row in operations.items():
        validate_operation(identifier, row, entries)


def validate_entry(id_, row, assets, entries):
    valid_digest(id_)
    _keys(row, ("path", "rev", "body_sha256", "status", "change", "reason", "at", "materials", "dependencies"), ENTRY_FIELDS)
    validate_entry_fields(row)
    path, role = classify_path(row["path"])
    if role not in WRITABLE or path not in assets:
        raise InvalidInput("Invalid managed entry target")
    _revision(row["rev"])
    valid_digest(row["body_sha256"])
    _enum(row["status"], STATES)
    _enum(row["change"], CHANGES)
    checked_text(row["reason"], "change reason", 2000)
    _clock(row["at"])
    _list(row["materials"], _fixed_material)
    _list(row["dependencies"], _pin)
    for p in row["dependencies"]:
        _check_pin_in_catalog(p, entries)


def validate_link(key, link, entries, *, reject_self=True):
    valid_digest(key)
    _keys(link, ("source", "target", "kind", "reason", "at"))
    _new_link({k: link[k] for k in ("target", "kind", "reason")})
    _pin(link["source"])
    for end in ("source", "target"):
        _check_pin_in_catalog(link[end], entries)
    _clock(link["at"])
    if key != _hash(link):
        raise IntegrityError("Relation address does not match")
    if reject_self and link["source"]["id"] == link["target"]["id"]:
        raise InvalidInput("An entry cannot link to itself")


def validate_operation(key, row, entries):
    valid_digest(key)
    _keys(row, ("parent", "principal", "payload_sha256", "targets", "at"), ("key", "notes"))
    valid_digest(row["parent"])
    valid_digest(row["payload_sha256"])
    valid_id(row["principal"])
    _clock(row["at"])
    _list(row["targets"], _pin)
    if "key" in row:
        checked_text(row["key"], "operation key", 128)
    if "notes" in row:
        _list(row["notes"], lambda path: classify_path(path))
    if not row["targets"] and not row.get("notes"):
        raise InvalidInput("Empty committed operation")
    for p in row["targets"]:
        _check_pin_in_catalog(p, entries)


def _check_pin_in_catalog(pin, entries):
    row = entries.get(pin["id"])
    if not isinstance(row, dict) or type(row.get("rev")) is not int or row["rev"] < pin["rev"]:
        raise InvalidInput("Invalid fixed entry revision")



MAPS = ("entries", "links", "operations")
INACTIVE = ("closed", "suspended")
ORIGINS = {"conversation", "owner", "import", "external_read"}
ENTRY_FIELDS = ("title", "cue", "pinned", "origin", "created_at", "updated_at", "created_order")
PREFIX = re.compile(r"[0-9a-f]{2}")
_LEGACY_UNSAFE_LABEL = re.compile(r"\r|\n|\x00|<!--|-->|</|<system|```|^\s*# ", re.I)
UNSAFE_LABEL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]|<!--|-->|</|<system|`|# ", re.I)


def single_line(value, field, limit, *, unsafe=UNSAFE_LABEL):
    if not isinstance(value, str) or len(value) > limit or unsafe.search(value):
        raise InvalidInput(f"Invalid single-line entry {field}")
    return value


def validate_entry_fields(row, *, new_labels=False):
    for field, size in (("title", 64), ("cue", 128)):
        if field in row:
            single_line(row[field], field, size, unsafe=UNSAFE_LABEL if new_labels else _LEGACY_UNSAFE_LABEL)
            if new_labels and row[field] and not row[field].isprintable():
                raise InvalidInput(f"Invalid single-line entry {field}")
    if "pinned" in row and type(row["pinned"]) is not bool:
        raise InvalidInput("Invalid pinned flag")
    if "origin" in row:
        _enum(row["origin"], ORIGINS)
    for field in ("created_at", "updated_at"):
        if field in row:
            _clock(row[field])
    if "created_order" in row and (type(row["created_order"]) is not int or row["created_order"] < 1):
        raise InvalidInput("Invalid creation order")


class ShardMap(MutableMapping):
    """A sparse immutable bucket map with copy-on-write item changes."""

    def __init__(self, name, addresses, loader):
        self.name, self.addresses, self.loader = name, addresses, loader
        self.loaded = {}
        self.dirty = set()

    def bucket(self, prefix):
        if prefix not in self.loaded:
            address = self.addresses.get(prefix)
            if address is None:
                return {}
            record = self.loader(address)
            if (not isinstance(record, dict) or set(record) != {"schema", "kind", "bucket", "items"}
                    or type(record["schema"]) is not int or record["schema"] != 2 or record["kind"] != "shard"
                    or record["bucket"] != f"{self.name}:{prefix}" or not isinstance(record["items"], dict)
                    or not record["items"]):
                raise IntegrityError("Invalid cognition shard")
            for key in record["items"]:
                if not key.startswith(prefix):
                    raise IntegrityError("Cognition key is in the wrong shard")
                valid_digest(key)
            self.loaded[prefix] = record["items"]
        return self.loaded[prefix]

    def __getitem__(self, key):
        return self.bucket(key[:2])[key]

    def _writable_bucket(self, prefix):
        if prefix not in self.dirty:
            self.loaded[prefix] = dict(self.bucket(prefix))
            self.dirty.add(prefix)
        return self.loaded[prefix]

    def __setitem__(self, key, value):
        valid_digest(key)
        self._writable_bucket(key[:2])[key] = value

    def __delitem__(self, key):
        del self._writable_bucket(key[:2])[key]

    def __iter__(self):
        for prefix in sorted(self.addresses.keys() | self.dirty):
            yield from self.bucket(prefix)

    def __len__(self):
        return sum(len(self.bucket(prefix)) for prefix in self.addresses.keys() | self.dirty)

    def __deepcopy__(self, memo):
        clone = ShardMap(self.name, self.addresses, self.loader)
        clone.loaded = deepcopy(self.loaded, memo)
        clone.dirty = self.dirty.copy()
        return clone


def decode_root(root, loader):
    if (not isinstance(root, dict) or set(root) != {"schema", "kind", "runtime_binding", "counts", *MAPS}
            or type(root["schema"]) is not int or root["schema"] != 2 or root["kind"] != "root"):
        raise IntegrityError("Invalid sharded cognition root")
    valid_digest(root["runtime_binding"])
    counts = root["counts"]
    if (not isinstance(counts, dict) or counts.keys() != {"entries", "active", "links", "operations"}
            or any(type(n) is not int or n < 0 for n in counts.values()) or counts["active"] > counts["entries"]):
        raise IntegrityError("Invalid cognition counts")
    for name in MAPS:
        if not isinstance(root[name], dict):
            raise IntegrityError("Invalid shard address map")
        for prefix, address in root[name].items():
            if not PREFIX.fullmatch(prefix):
                raise IntegrityError("Invalid cognition bucket prefix")
            valid_digest(address)
    return {"schema": 2, "runtime_binding": root["runtime_binding"],
            **{name: ShardMap(name, root[name], loader) for name in MAPS}}


def bucket_counts(root):
    return {**{name: len(root[name]) for name in MAPS},
            "active": sum(row["status"] not in INACTIVE for row in root["entries"].values())}


def changed(before, after):
    """Return only changed rows. Identical bucket addresses perform zero I/O."""
    if isinstance(before, ShardMap) and isinstance(after, ShardMap):
        old, new = {}, {}
        for prefix in before.addresses.keys() | after.addresses.keys() | before.dirty | after.dirty:
            if (prefix in before.dirty or prefix in after.dirty
                    or before.addresses.get(prefix) != after.addresses.get(prefix)):
                a, b = before.bucket(prefix), after.bucket(prefix)
                old.update({key: row for key, row in a.items() if b.get(key) != row})
                new.update({key: row for key, row in b.items() if a.get(key) != row})
        return old, new
    return ({key: row for key, row in before.items() if after.get(key) != row},
            {key: row for key, row in after.items() if before.get(key) != row})


def prose(text):
    """Remove complete anchored regions while retaining all ordinary Markdown."""
    return re.sub(r"^<!-- logos-entry:([0-9a-f]{64}) -->\n.*?^<!-- logos-entry-end:\1 -->",
                  "", text, flags=re.M | re.S)


def anchor_fingerprints(text):
    from .store import digest
    return [(identifier, digest(body.encode())) for identifier, body in _spans(text)]


def _safe_note(before, after):
    try:
        if anchor_fingerprints(before) == anchor_fingerprints(after):
            return after
    except IntegrityError:
        pass
    raise InvalidInput("Prose edits must preserve all managed anchors")


def create_note(before, text):
    if before is not None:
        raise Conflict("The note already exists")
    return _safe_note("", text)


def _note_cas(before, expected_hash):
    from .store import digest
    valid_digest(expected_hash, "expected_hash")
    if before is None or digest(before.encode()) != expected_hash:
        raise Conflict("The note changed or is unavailable")


def append_note(before, text, expected_hash):
    _note_cas(before, expected_hash)
    return _safe_note(before, before + append_separator(before) + text)


def patch_note(before, old_text, new_text, expected_hash):
    _note_cas(before, expected_hash)
    if not old_text or before.count(old_text) != 1:
        raise Conflict("The patch must match exactly once")
    return _safe_note(before, before.replace(old_text, new_text, 1))

NOTE_ROLES = MANAGED_ROLES | {"void", "drafts"}


def fast_entry_body(text, identifier):
    """Read one verified, immutable anchor without scanning unrelated spans."""
    start_tag = f"<!-- logos-entry:{identifier} -->\n"
    end_tag = f"\n<!-- logos-entry-end:{identifier} -->"
    start = text.find(start_tag)
    end = text.find(end_tag, start + len(start_tag))
    if start == -1 or end == -1:
        raise IntegrityError("Managed entry anchor is missing")
    return text[start + len(start_tag):end]


def initial_binding(lineage):
    return _hash({"lineage": lineage, "purpose": "local cognition"})


def allocate_entry(operation, index):
    """Keep each batch local to one uniformly selected bucket.

    The nonce keeps the full ID a SHA-256 digest while bounding write
    amplification when one operation creates several entries.
    """
    from hashlib import sha256
    seed = sha256(bytes.fromhex(operation) + bytes([index]))
    bucket = int(operation[:2], 16)
    nonce = 0
    while True:
        candidate = seed.copy()
        candidate.update(nonce.to_bytes(4, "big"))
        value = candidate.digest()
        if value[0] == bucket:
            return value.hex()
        nonce += 1


def unified_item(item):
    if not isinstance(item, dict):
        raise InvalidInput("Invalid commit item")
    op = item.get("op")
    if item.get("kind") == "entry":
        if op not in ("create", "revise"):
            raise InvalidInput("Invalid entry operation")
        required = {"body", "reason", "path"} if op == "create" else {"entry_id", "base_rev", "body", "reason"}
        _keys(item, required | {"kind", "op"},
              ("change", "title", "cue", "pinned", "status", "links", "dependencies", "materials")
              + (("path", "reassessed_revocations") if op == "revise" else ()))
        checked_text(item["body"], "entry body", 30000)
        checked_text(item["reason"], "change reason", 2000)
        validate_entry_fields(item, new_labels=True)
        if "status" in item:
            _enum(item["status"], STATES)
        _enum(item.get("change", "create" if op == "create" else "correction"),
              {"create"} if op == "create" else CHANGES - {"create"})
        if op == "revise":
            _revision(item["base_rev"])
        if "reassessed_revocations" in item:
            _list(item["reassessed_revocations"], valid_digest, limit=32)
            if not item["reassessed_revocations"]:
                raise InvalidInput("reassessed_revocations must be a non-empty list of revocation digests")
        _list(item.get("links", []), _new_link)
        _list(item.get("dependencies", []), _pin)
        _list(item.get("materials", []), _material)
        return
    if item.get("kind") != "note" or op not in ("create_note", "append_note", "patch_note"):
        raise InvalidInput("Invalid commit item kind or operation")
    fields = {"old_text", "new_text"} if op == "patch_note" else {"text"}
    if op != "create_note":
        fields.add("expected_hash")
    _keys(item, {"kind", "op", "path"} | fields, ("why",))
    _, role = classify_path(item["path"])
    checked_text(item.get("why", ""), "why", 2000, allow_empty=role in {"void", "drafts"})
    for field in fields - {"expected_hash"}:
        checked_text(item[field], field, 4 * 1024 * 1024, allow_empty=field == "new_text")


def operation_id(lineage, relationship, principal, key):
    return _hash({"lineage": lineage, "relationship": relationship, "principal": principal, "key": key})
