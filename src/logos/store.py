# SPDX-License-Identifier: MPL-2.0
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Content-addressed Exiform assets with a single durable publication point.

This is trusted local infrastructure, not a process sandbox. The host must protect
its state directory and the operator entry point from untrusted callers.
"""
from __future__ import annotations

import copy
import fcntl
import hashlib
import json
import os
import stat
import tempfile
import threading
import uuid
from collections.abc import Mapping
from contextlib import AbstractContextManager, ExitStack, contextmanager, nullcontext
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterator

from . import cognition as cog
from .models import (AccessDenied, Actor, ApprovalRequired, Conflict, require_binding, Asset, IntegrityError, InvalidInput, MaintenanceRequired,
                     EMPTY_TEXT_ROLES, NON_PASSIVE, OLD_JOURNAL_DIR, Snapshot,
                     checked_text, classify_path, historical_journal, layout_for_paths, lock_held, track_lock,
                     valid_digest, valid_id, utc_now)

SCHEMA = 1
# The legacy default-persona directory mirrors these assets for direct readers.
DEFAULT_EXIFORM_TEMPLATES = Path(__file__).resolve().parents[2] / "templates" / "default-exiform"
MAX_DOC_BYTES = 4 * 1024 * 1024
MAX_ATTACHMENT_BYTES = 64 * 1024 * 1024
MAX_MANIFEST_BYTES = 64 * 1024 * 1024
MIGRATION_OP = "layered_baseline_migration"
_PublishGuard = Callable[[], AbstractContextManager]
_STATE_DIRS = ("objects", "versions", "proposals")
_MANIFEST_KEYS = {"schema", "persona_id", "relationship_id", "owner_id", "primary_id",
                  "shared_readers", "lineage", "parent", "assets", "receipts", "revision"}


def canonical_json(value: Any) -> bytes:
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                       allow_nan=False) + "\n").encode("utf-8")


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fsync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def regular_bytes(path: Path, limit: int, *, managed: bool = True) -> bytes:
    def permitted(info):
        return (stat.S_ISREG(info.st_mode) and info.st_size <= limit and (
            not managed or (info.st_nlink == 1 and info.st_uid == os.geteuid() and not info.st_mode & 0o077)))

    st = path.lstat()
    if not permitted(st):
        raise IntegrityError("A managed file is not a bounded regular file")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as handle:
        actual = os.fstat(handle.fileno())
        if (actual.st_dev, actual.st_ino) != (st.st_dev, st.st_ino) or not permitted(actual):
            raise IntegrityError("A managed file changed while opening")
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise IntegrityError("A managed file exceeds its size limit")
    return data


def atomic_bytes(path: Path, data: bytes, *, immutable: bool = False,
                 before_replace: Callable[[], None] | None = None, around_replace: _PublishGuard | None = None) -> None:
    if path.is_symlink():
        raise IntegrityError("A managed file must not be a symbolic link")
    if immutable and path.exists():
        if regular_bytes(path, len(data)) != data:
            raise IntegrityError("An existing immutable object does not match its content")
        return
    fd, name = tempfile.mkstemp(prefix=".stage-", dir=path.parent)
    temp = Path(name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        # A time-limited permission can expire during staging/fsync. Check its trusted
        # predicate immediately before the only visibility-changing operation.
        with around_replace() if around_replace is not None else nullcontext():
            if before_replace is not None:
                before_replace()
            os.replace(temp, path)
            fsync_dir(path.parent)
    finally:
        if temp.exists():
            temp.unlink()


def decode_json(data: bytes) -> Any:
    try:
        return json.loads(data.decode("utf-8"))
    except (ValueError, UnicodeError) as exc:
        raise IntegrityError("Invalid managed JSON record") from exc


def check_empty_destination(path: str | Path) -> Path:
    original = Path(path).expanduser()
    if original.is_symlink():
        raise InvalidInput("Destination must be a real empty directory")
    resolved = original.resolve()
    if resolved.exists() and (not resolved.is_dir() or any(resolved.iterdir())):
        raise InvalidInput("Destination must be absent or empty; existing data will not be overwritten")
    return resolved


def create_private_dir(path: Path) -> None:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink() or not path.is_dir():
        raise IntegrityError("Managed directory is invalid")


def read_asset_tree(root: str | Path) -> dict[str, bytes]:
    """Read an owner-reviewed template/export, preserving all entity bytes."""
    supplied = Path(root)
    if supplied.is_symlink():
        raise InvalidInput("Template/export must not be a symbolic link")
    base = supplied.resolve()
    if not base.is_dir():
        raise InvalidInput("Template/export directory does not exist")
    assets: dict[str, bytes] = {}
    for path in sorted(base.rglob("*")):
        if path.is_symlink():
            raise InvalidInput("Template/export must not contain symbolic links")
        if path.is_dir():
            continue
        rel = path.relative_to(base).as_posix()
        if rel == "logos-export.json":
            continue
        rel, role = classify_path(rel)
        assets[rel] = regular_bytes(path, MAX_ATTACHMENT_BYTES if role == "attachment" else MAX_DOC_BYTES,
                                    managed=False)
        if role != "attachment":
            try:
                assets[rel].decode("utf-8")
            except UnicodeError as exc:
                raise InvalidInput("Managed Markdown must be UTF-8") from exc
    layout_for_paths(assets)
    return assets


def read_markdown_tree(root: str | Path) -> dict[str, str]:
    """Original text-only helper. Mixed callers should use read_asset_tree."""
    assets = read_asset_tree(root)
    if any(classify_path(path)[1] == "attachment" for path in assets):
        raise InvalidInput("Template/export contains an unsupported non-Markdown asset")
    return {path: data.decode("utf-8") for path, data in assets.items()}


def _validate_source(source: Any) -> None:
    if not isinstance(source, dict) or source.get("kind") not in {"host_event", "operator", "unverified", "template", "import"}:
        raise InvalidInput("Invalid source metadata")
    for k, value in source.items():
        if not isinstance(k, str) or (value is not None and (not isinstance(value, str) or len(value) > 1000)):
            raise InvalidInput("Invalid source metadata value")
    if source["kind"] == "host_event" and not (source.get("session_id") and source.get("event_id")):
        raise InvalidInput("Host event provenance requires both session and event identifiers")


def validate_manifest(manifest: Any) -> dict[str, Asset]:
    if not isinstance(manifest, dict) or type(manifest.get("schema")) is not int or manifest["schema"] not in (1, 2):
        raise InvalidInput("Unsupported version manifest")
    schema2 = manifest["schema"] == 2
    revision = manifest.get("revision")
    if not isinstance(revision, dict) or not isinstance(revision.get("op"), str):
        raise InvalidInput("Invalid revision envelope")
    if set(manifest) != (_MANIFEST_KEYS | {"cognition"} if schema2 else _MANIFEST_KEYS):
        raise InvalidInput("Invalid fields for this manifest format")
    if schema2:
        ref = manifest["cognition"]
        if (not isinstance(ref, dict) or set(ref) != {"format", "sha256", "bytes"}
                or type(ref["format"]) is not int or ref["format"] not in (1, 2)
                or type(ref["bytes"]) is not int or not 0 < ref["bytes"] <= cog.MAX_COGNITION_BYTES
                or (manifest.get("parent") is None and not (ref["format"] == 2
                    and revision["op"] == "privacy_rebaseline"))):
            raise InvalidInput("Invalid cognition reference or schema 2 lineage")
        valid_digest(ref["sha256"], "cognition hash")
    for field in ("persona_id", "relationship_id", "owner_id", "primary_id", "lineage"):
        valid_id(manifest[field], field)
    readers = manifest["shared_readers"]
    if not isinstance(readers, list) or len(readers) > 128 or len(set(readers)) != len(readers):
        raise InvalidInput("Invalid explicit shared-reader grants")
    for reader in readers:
        valid_id(reader, "shared reader")
    if manifest["parent"] is not None:
        valid_digest(manifest["parent"], "parent version")
    if not isinstance(manifest["assets"], dict):
        raise InvalidInput("Invalid Exiform asset map")
    layout = layout_for_paths(manifest["assets"])
    if revision["op"] == cog.ENABLE_OP and not schema2:
        raise InvalidInput("Invalid cognition format activation")
    if schema2 and revision["op"] == MIGRATION_OP:
        raise InvalidInput("Layout migration requires a schema 1 source and target")
    if revision["op"] == MIGRATION_OP:
        if (layout != "layered" or manifest["parent"] is None
                or valid_digest(revision.get("legacy_head"), "legacy head") != manifest["parent"]):
            raise InvalidInput("A layered migration must retain its exact legacy parent")
        valid_digest(revision.get("cold_inventory_sha256"), "cold inventory")
    assets = {}
    for rel, row in manifest["assets"].items():
        asset = Asset.from_dict(row)
        if asset.path != rel or asset.size > (MAX_ATTACHMENT_BYTES if asset.is_attachment else MAX_DOC_BYTES):
            raise InvalidInput("Invalid asset path or size")
        _validate_source(asset.source)
        assets[rel] = asset
    if sum(asset.role == "boundaries" for asset in assets.values()) != 1:
        raise InvalidInput("There must be a single authoritative boundaries asset")
    receipts = manifest["receipts"]
    if not isinstance(receipts, dict):
        raise InvalidInput("Invalid receipt map")
    for receipt_id, row in receipts.items():
        valid_digest(receipt_id, "receipt")
        fields = {"path", "payload_hash", "entry_hash", "source", "created_at"}
        if not isinstance(row, dict) or row.keys() not in (fields, fields | {"principal", "key"}):
            raise InvalidInput("Invalid journal receipt")
        if "key" in row:
            key = checked_text(row["key"], "receipt key", 256)
            principal = valid_id(row["principal"], "receipt principal")
            if principal not in (manifest["owner_id"], manifest["primary_id"]) or receipt_id != digest(canonical_json({
                "relationship": manifest["relationship_id"], "principal": principal, "key": key
            })):
                raise InvalidInput("Invalid journal receipt key binding")
        if row["path"] not in assets or assets[row["path"]].role != "journal":
            raise InvalidInput("Receipt references missing journal")
        valid_digest(row["payload_hash"])
        valid_digest(row["entry_hash"])
        _validate_source(row["source"])
        if not isinstance(row["created_at"], str):
            raise InvalidInput("Invalid receipt timestamp")
    return assets


def check_receipts(documents: dict[str, str], receipts: dict[str, dict[str, Any]]) -> None:
    for receipt_id, row in receipts.items():
        text = documents[row["path"]]
        marker = f"<!-- logos-receipt:{receipt_id} -->"
        end = f"<!-- logos-end:{receipt_id} -->\n"
        if text.count(marker) != 1 or text.count(end) != 1:
            raise IntegrityError("A journal receipt is missing its unique entry markers")
        start = text.index(marker)
        finish = text.find(end, start)
        if finish < 0 or digest(text[start:finish + len(end)].encode("utf-8")) != row["entry_hash"]:
            raise IntegrityError("A journal receipt does not match its committed entry")


def initial_manifest(persona_id: str, relationship_id: str, owner_id: str, primary_id: str,
                     shared_readers: list[str] | tuple[str, ...]) -> dict[str, Any]:
    for value in (persona_id, relationship_id, owner_id, primary_id, *shared_readers):
        valid_id(value)
    return {"schema": SCHEMA, "persona_id": persona_id, "relationship_id": relationship_id,
            "owner_id": owner_id, "primary_id": primary_id, "shared_readers": sorted(set(shared_readers)),
            "lineage": uuid.uuid4().hex, "parent": None, "assets": {}, "receipts": {},
            "revision": {"op": "initialize", "at": utc_now()}}


@dataclass(frozen=True)
class _ColdHistory:
    store: Store
    head: str
    inventory_sha256: str
    versions: frozenset[str]


def _check_version_edge(child: dict[str, Any], parent: dict[str, Any], child_layout: str, parent_layout: str) -> None:
    if parent["schema"] == 2 and child["schema"] != 2:
        raise IntegrityError("Cognition format cannot downgrade")
    if child["schema"] == 2 and parent["schema"] == 1:
        if child["revision"]["op"] == "commit_change" and child["cognition"]["format"] == 2:
            if child_layout != parent_layout:
                raise IntegrityError("Cognition activation cannot change layout")
        elif (child["revision"]["op"] != cog.ENABLE_OP or child_layout != parent_layout
                or any(child[k] != parent[k] for k in ("assets", "receipts", "shared_readers"))
                or child["revision"].get("approved_by") != parent["owner_id"]):
            raise IntegrityError("Invalid cognition format activation edge")
    elif child["revision"]["op"] == cog.ENABLE_OP:
        raise IntegrityError("Cognition can only be enabled once on a schema 1 parent")
    if child_layout != parent_layout:
        if (child_layout, parent_layout) != ("layered", "legacy") or child["revision"]["op"] != MIGRATION_OP:
            raise IntegrityError("Version history changes logical layout without the reviewed migration boundary")
        # A structural migration may set the reviewed Exiform baseline, but it
        # may not manufacture, mutate, or discard real observation provenance.
        # The path component alone changes, to the original day's archive.
        expected = {identifier: {**row, "path": OLD_JOURNAL_DIR + "/" + row["path"].rsplit("/", 1)[1]}
                    for identifier, row in parent["receipts"].items()}
        if child["receipts"] != expected:
            raise IntegrityError("Layered migration must preserve and date-map all original journal receipts")
        return
    if child["revision"]["op"] == MIGRATION_OP:
        raise IntegrityError("A layered baseline migration requires a legacy parent")
    if child_layout == "layered":
        # Immutable historical journals are a property of the lineage, not
        # merely a UI write guard. New appends belong to the new diary subtree.
        def old_diaries(manifest):
            return {p: row for p, row in manifest["assets"].items() if historical_journal(p)}
        def old_receipts(manifest):
            return {i: row for i, row in manifest["receipts"].items() if historical_journal(row["path"])}
        if old_diaries(child) != old_diaries(parent) or old_receipts(child) != old_receipts(parent):
            raise IntegrityError("The historical journal subtree is immutable after migration")


class _Documents(Mapping):
    """Immutable snapshot paths with byte verification deferred until access."""

    def __init__(self, store, assets):
        self.store = store
        self.assets = {path: asset for path, asset in assets.items() if not asset.is_attachment}
        self.loaded = {}

    def __getitem__(self, path):
        if path not in self.loaded:
            try:
                self.loaded[path] = self.store.document_bytes(self.assets[path]).decode()
            except UnicodeError as exc:
                raise IntegrityError("Committed Markdown is not valid UTF-8") from exc
        return self.loaded[path]

    def __iter__(self):
        return iter(self.assets)

    def __len__(self):
        return len(self.assets)


class _LockedChecks:
    """Only successful, byte-dependent checks inside one actual repository lock."""
    def __init__(self):
        self.pid = os.getpid()
        self.cognition_objects: dict = {}
        self.validated_versions: set[str] = set()

    @staticmethod
    def remember(checked, address):
        if len(checked) >= 1024:
            checked.clear()
        checked.add(address)


class Store:
    def __init__(self, root: str | Path, *, schema1_only: bool = False):
        self.schema1_only = schema1_only
        supplied = Path(root).expanduser()
        if supplied.is_symlink():
            raise IntegrityError("Store root must not be a symbolic link")
        self.root = supplied.resolve()
        if self.root.name == "store" and self.root.parent.parent.name == "libraries":
            raise AccessDenied("Managed libraries are not standalone stores")
        self.state = self.root / "state"
        self.objects = self.state / "objects"
        self.versions = self.state / "versions"
        self.proposals = self.state / "proposals"
        self.cold = self.state / "cold"
        self.head = self.state / "HEAD"
        self.maintenance = self.state / "maintenance.json"
        self.rebaseline_marker = self.root.with_name(f".{self.root.name}.rebaseline.json")
        self._lock_state = threading.local()

    def _locked_checks(self):
        checks = getattr(self._lock_state, "checks", None)
        return checks if checks is not None and checks.pid == os.getpid() else None

    def _layout(self) -> None:
        for path in (self.root, self.state, self.objects, self.versions, self.proposals):
            try:
                info = path.lstat()
            except FileNotFoundError as exc:
                raise IntegrityError("Exiform repository layout is missing or invalid") from exc
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise IntegrityError("Exiform repository layout is missing or invalid")

    @classmethod
    def create(cls, root: str | Path) -> Store:
        target = check_empty_destination(root)
        store = cls(target)
        create_private_dir(target)
        # The state directory is the initialization reservation; never overwrite an existing store.
        (target / "state").mkdir(mode=0o700, exist_ok=False)
        for name in _STATE_DIRS:
            (store.state / name).mkdir(mode=0o700)
        fsync_dir(store.state)
        fsync_dir(store.root)
        return store

    @contextmanager
    def lock(self, *, exclusive: bool = False, maintenance: bool = False) -> Iterator[None]:
        key = str(self.state)
        held, _ = lock_held(3, key)
        with track_lock(3, key, exclusive), ExitStack() as locks:
            if os.path.lexists(self.rebaseline_marker) and not maintenance:
                raise MaintenanceRequired("Privacy rebaseline must finish before use")
            self._layout()
            if not held:
                path = self.state / ".lock"
                fd = os.open(path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
                locks.callback(os.close, fd)
                locked = os.fstat(fd)
                if (not stat.S_ISREG(locked.st_mode) or locked.st_nlink != 1
                        or locked.st_uid != os.geteuid() or locked.st_mode & 0o077):
                    raise IntegrityError("Invalid repository lock")
                fcntl.flock(fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
                if not os.path.samestat(locked, path.lstat()):
                    raise MaintenanceRequired("Store changed during lock acquisition; retry")
            if os.path.lexists(self.rebaseline_marker) and not maintenance:
                raise MaintenanceRequired("Privacy rebaseline must finish before use")
            quarantine = self.state / "restore-quarantine"
            if (quarantine.exists() or quarantine.is_symlink()) and not maintenance:
                raise MaintenanceRequired("Restored cognition store awaits independent current governance")
            if (self.maintenance.exists() or self.maintenance.is_symlink()) and not maintenance:
                raise MaintenanceRequired("Repository privacy maintenance must finish before use")
            if self.schema1_only and self._read_manifest_local(self.head_id())["schema"] != 1:
                raise AccessDenied("Cognition format requires a current independently bound authority")
            outer = self._locked_checks()
            self._lock_state.checks = _LockedChecks()
            try:
                yield
            finally:
                self._lock_state.checks = outer

    def head_id(self) -> str:
        try:
            return valid_digest(regular_bytes(self.head, 128).decode("ascii").strip(), "HEAD")
        except (OSError, UnicodeError, InvalidInput) as exc:
            raise IntegrityError("Repository has no valid committed HEAD") from exc

    def object_path(self, sha: str, attachment: bool = False) -> Path:
        return self.objects / f"{valid_digest(sha)}{'.blob' if attachment else '.md'}"

    def cognition_path(self, sha: str) -> Path:
        return self.objects / f"{valid_digest(sha)}.cog"

    def _write_cognition(self, record):
        data = canonical_json(record)
        if not 0 < len(data) <= cog.MAX_COGNITION_BYTES:
            raise InvalidInput("Cognition object exceeds size limit")
        sha = digest(data)
        atomic_bytes(self.cognition_path(sha), data, immutable=True)
        return {"format": record["schema"], "bytes": len(data), "sha256": sha}

    def _put_cognition(self, root, counts=None):
        if root["schema"] == 1:
            return self._write_cognition(root)
        addresses = {}
        for name in cog.MAPS:
            mapping = root[name]
            if isinstance(mapping, cog.ShardMap):
                shards = mapping.addresses.copy()
                buckets = {prefix: mapping.bucket(prefix) for prefix in mapping.dirty}
            else:
                shards, buckets = {}, {}
                for key, row in mapping.items():
                    buckets.setdefault(key[:2], {})[key] = row
            for prefix, items in buckets.items():
                if items:
                    ref = self._write_cognition({"schema": 2, "kind": "shard", "bucket": f"{name}:{prefix}",
                                                 "items": items})
                    shards[prefix] = ref["sha256"]
                else:
                    shards.pop(prefix, None)
            addresses[name] = shards
        return self._write_cognition({"schema": 2, "kind": "root", "runtime_binding": root["runtime_binding"],
                                      "counts": counts if counts is not None else cog.bucket_counts(root), **addresses})

    def _read_cognition(self, address, size=None):
        try:
            checks = self._locked_checks()
            if checks is not None and address in checks.cognition_objects:
                record, actual = checks.cognition_objects[address]
                if size is not None and size != actual:
                    raise IntegrityError("Cognition object size differs")
                return record
            data = regular_bytes(self.cognition_path(address), cog.MAX_COGNITION_BYTES)
            if (size is not None and len(data) != size) or digest(data) != address:
                raise IntegrityError("Cognition object digest or size differs")
            record = decode_json(data)
            if canonical_json(record) != data:
                raise IntegrityError("Cognition object must use canonical JSON")
            if checks is not None:
                if len(checks.cognition_objects) >= 1024:
                    checks.cognition_objects.clear()
                checks.cognition_objects[address] = (record, len(data))
            return record
        except (OSError, ValueError, RecursionError) as exc:
            raise IntegrityError("Invalid or missing cognition object") from exc

    def _get_cognition(self, manifest):
        ref = manifest["cognition"]
        root = self._read_cognition(ref["sha256"], ref["bytes"])
        if not isinstance(root, dict) or root.get("schema") != ref["format"]:
            raise IntegrityError("Cognition schema differs from its reference")
        try:
            return cog.decode_root(root, self._read_cognition) if ref["format"] == 2 else copy.deepcopy(root)
        except (InvalidInput, TypeError, KeyError) as exc:
            raise IntegrityError("Invalid cognition root") from exc

    def head_snapshot(self, version=None):
        """Verify the active manifest and its root without reading asset bodies."""
        version = self.head_id() if version is None else version
        manifest = self._read_manifest_local(version)
        root = self._get_cognition(manifest) if manifest["schema"] == 2 else None
        return manifest, self._make_snapshot(version, manifest, validate_manifest(manifest), {}, root)

    @staticmethod
    def _make_snapshot(version, manifest, assets, documents, cognition):
        return Snapshot(version, manifest["persona_id"], manifest["relationship_id"],
                        manifest["owner_id"], manifest["primary_id"], tuple(manifest["shared_readers"]),
                        assets, documents, copy.deepcopy(manifest["receipts"]), manifest["schema"], cognition)

    def _activation(self, actor: Actor, expected_version: str, runtime_binding: str):
        manifest, snap = self.current()
        require_binding(snap, actor)
        if actor.role != "owner":
            raise AccessDenied("Format activation requires the independent owner")
        if valid_digest(expected_version) != snap.version or snap.schema != 1:
            raise Conflict("Format activation requires the reviewed schema 1 HEAD")
        if self.cold.exists() and layout_for_paths(snap.assets) == "legacy":
            raise Conflict("Resolve the pending layout migration before format activation")
        root = cog.empty_root(runtime_binding)
        # Pre-existing reserved syntax cannot be silently promoted or rewritten.
        cog.validate_anchors(root, snap.assets, snap.documents)
        body = {"op": cog.ENABLE_OP, "base_version": snap.version, "runtime_binding": runtime_binding,
                "lineage": manifest["lineage"], "owner": snap.owner_id, "store": str(self.root)}
        return manifest, root, {**body, "confirmation": digest(canonical_json(body))}

    def cognition_plan(self, actor: Actor, *, expected_version: str, runtime_binding: str) -> dict:
        with self.lock(exclusive=False):
            self.history()
            return self._activation(actor, expected_version, runtime_binding)[2]

    def enable_cognition(self, actor: Actor, *, expected_version: str, runtime_binding: str, confirmation: str) -> str:
        with self.lock(exclusive=True):
            return self._enable_cognition_locked(actor, expected_version, runtime_binding, confirmation)

    def _enable_cognition_locked(self, actor, expected_version, runtime_binding, confirmation):
        """Caller holds the authorized destination's exclusive Store lock."""
        self.history()
        manifest, root, plan = self._activation(actor, expected_version, runtime_binding)
        if plan["confirmation"] != confirmation:
            raise ApprovalRequired("Confirm the exact cognition format activation")
        upgraded = {**manifest, "schema": 2, "parent": expected_version, "cognition": self._put_cognition(root),
                    "revision": {"op": cog.ENABLE_OP, "approved_by": actor.principal_id,
                                 "confirmation": confirmation, "at": utc_now()}}
        return self.publish(self.stage_manifest(upgraded))

    def version_path(self, version: str) -> Path:
        return self.versions / f"{valid_digest(version)}.json"

    def proposal_path(self, proposal: str) -> Path:
        return self.proposals / f"{valid_digest(proposal)}.json"

    def document_bytes(self, asset: Asset) -> bytes:
        """Trusted raw access to the active object namespace, including attachments.

        Only an explicit version lookup can select the cold object namespace.
        A missing active object never silently borrows bytes from the backup.
        """
        try:
            data = regular_bytes(self.object_path(asset.sha256, asset.is_attachment),
                                 MAX_ATTACHMENT_BYTES if asset.is_attachment else MAX_DOC_BYTES)
        except OSError as exc:
            raise IntegrityError("Committed asset object is missing or unreadable") from exc
        if len(data) != asset.size or digest(data) != asset.sha256:
            raise IntegrityError("Committed asset object does not match its manifest")
        return data

    def _open_cold(self) -> Store | None:
        if not self.cold.exists() and not self.cold.is_symlink():
            return None
        if self.cold.is_symlink() or not self.cold.is_dir() or {p.name for p in self.cold.iterdir()} != {"inventory.json", "store"}:
            raise IntegrityError("Cold history must be a complete standard backup")
        nested = Store(self.cold / "store")
        nested._layout()
        if nested.cold.exists() or nested.cold.is_symlink():
            raise IntegrityError("Nested cold generations are not supported")
        return nested

    def _read_cold_history(self, *, verify_documents: bool) -> _ColdHistory | None:
        try:
            nested = self._open_cold()
            if nested is None:
                return None
            # The cold backup is immutable under the outer repository lock.
            # Avoid mutating it or creating a generation while reading history.
            from .backup import _files, _read_inventory
            raw, inventory = _read_inventory(self.cold)
            head = nested.head_id()
            if (inventory["head"] != head
                    or layout_for_paths(nested._read_manifest_local(head)["assets"]) != "legacy"):
                raise IntegrityError("Cold backup does not retain a legacy HEAD")
            versions, _ = nested._history_from(head, verify_documents=verify_documents)
            if verify_documents:
                if _files(nested, allow_cold=False) != inventory["files"]:
                    raise IntegrityError("Cold backup inventory has missing, changed, or additional assets")
            else:
                # The manifest-only diagnostic follows verified manifest links;
                # full history verification additionally checks every body and
                # the complete immutable inventory, as before for active history.
                head_bytes = regular_bytes(nested.head, 128)
                if inventory["files"].get("state/HEAD") != {"sha256": digest(head_bytes), "bytes": len(head_bytes)}:
                    raise IntegrityError("Cold backup HEAD differs from its inventory")
                for version in versions:
                    entry = inventory["files"].get(f"state/versions/{version}.json")
                    if entry != {"sha256": version, "bytes": nested.version_path(version).lstat().st_size}:
                        raise IntegrityError("Cold version differs from its inventory")
            return _ColdHistory(nested, head, digest(raw), frozenset(versions))
        except (OSError, InvalidInput, TypeError, KeyError) as exc:
            raise IntegrityError("Cold history backup is missing or invalid") from exc

    def _read_manifest_local(self, version: str) -> dict[str, Any]:
        try:
            version = valid_digest(version)
            data = regular_bytes(self.version_path(version), MAX_MANIFEST_BYTES)
            if digest(data) != version:
                raise IntegrityError("Version manifest digest mismatch")
            value = decode_json(data)
            validate_manifest(value)
            return value
        except (OSError, InvalidInput, TypeError, KeyError) as exc:
            raise IntegrityError("A committed version manifest is missing or invalid") from exc

    def _storage_for_version(self, version: str) -> Store:
        try:
            path = self.version_path(version)
        except InvalidInput as exc:
            raise IntegrityError("A committed version manifest is missing or invalid") from exc
        if path.exists() or path.is_symlink():
            return self
        # Explicit lookup of a missing historical version may use the cold
        # backup only if it belongs to today's verified committed ancestry.
        # In particular, HEAD must exist in active versions even before cutover.
        head = self.head_id()
        if version == head:
            raise IntegrityError("Current HEAD manifest is missing from active history")
        versions, cold = self._history_from(head, verify_documents=False)
        if cold is None or version not in versions or version not in cold.versions:
            raise IntegrityError("A committed version manifest is missing or invalid")
        return cold.store

    def read_manifest(self, version: str) -> dict[str, Any]:
        return self._storage_for_version(version)._read_manifest_local(version)

    def _load_local(self, version: str, *, verified_objects=None, history_walk=False) -> tuple[dict[str, Any], Snapshot]:
        manifest = self._read_manifest_local(version)
        assets = validate_manifest(manifest)
        documents: dict[str, str] = {}
        for path, asset in assets.items():
            try:
                # An identical digest is not an identical storage location:
                # distinguish cold/active and .md/.blob even when bytes match.
                key = (self.root, asset.sha256, asset.is_attachment)
                cached = verified_objects.get(key) if verified_objects is not None else None
                if cached is not None:
                    if cached[0] != asset.size:
                        raise IntegrityError("Historical object metadata disagrees about its byte length")
                    text = cached[1]
                else:
                    data = self.document_bytes(asset)
                    text = None if asset.is_attachment else data.decode("utf-8")
                    if verified_objects is not None:
                        verified_objects[key] = (len(data), text)
                        # Keep a small text-body cache as before. Binary bytes
                        # are never retained; a separate bounded metadata cache
                        # avoids rehashing the same large immutable media for
                        # every journal revision in a full-history walk.
                        matching = [k for k, value in verified_objects.items() if (value[1] is None) == asset.is_attachment]
                        if asset.is_attachment:
                            for oldest in matching[:-4096]:
                                verified_objects.pop(oldest)
                        else:
                            total = sum(verified_objects[k][0] for k in matching)
                            remaining = len(matching)
                            for oldest in matching:
                                if remaining <= 64 and total <= 32 * 1024 * 1024:
                                    break
                                total -= verified_objects.pop(oldest)[0]
                                remaining -= 1
                if not asset.is_attachment:
                    documents[path] = text
            except UnicodeError as exc:
                raise IntegrityError("Committed Markdown is not valid UTF-8") from exc
        check_receipts(documents, manifest["receipts"])
        cognition = None
        if manifest["schema"] == 2:
            cognition = self._get_cognition(manifest)
            # A caller-owned object map cannot establish or reuse a check for
            # this lock. Full walks supply their own private, verified body map.
            checks = self._locked_checks() if verified_objects is None or history_walk else None
            if checks is None or version not in checks.validated_versions:
                try:
                    cog.validate_anchors(cognition, assets, documents)
                    cog.validate_cognition(cognition, assets, None, manifest["receipts"])
                    if cognition["schema"] == 2:
                        if manifest["parent"] is None:
                            if (manifest["revision"].get("approved_by") != manifest["owner_id"]
                                    or len(cognition["operations"]) or any(row["rev"] != 1 or
                                    (row["status"] == "answered" and not cog.has_pinned_answer(
                                        cognition, {"id": identifier, "rev": 1}))
                                    for identifier, row in cognition["entries"].items())):
                                raise IntegrityError("Invalid privacy cognition baseline")
                        ref = manifest["cognition"]
                        if cog.bucket_counts(cognition) != self._read_cognition(ref["sha256"])["counts"]:
                            raise IntegrityError("Cognition counts disagree with its shards")
                except (InvalidInput, TypeError, KeyError, ValueError) as exc:
                    raise IntegrityError("Invalid managed cognition record") from exc
                if checks is not None:
                    checks.remember(checks.validated_versions, version)
        return manifest, self._make_snapshot(version, manifest, assets, documents, cognition)

    def load(self, version: str, *, verified_objects=None) -> tuple[dict[str, Any], Snapshot]:
        return self._storage_for_version(version)._load_local(version, verified_objects=verified_objects)

    def current(self) -> tuple[dict[str, Any], Snapshot]:
        """Caller holds the repository lock. Older formats retain their diagnostic checks."""
        version = self.head_id()
        manifest = self._read_manifest_local(version)
        if manifest.get("cognition", {}).get("format") == 2:
            assets = validate_manifest(manifest)
            return manifest, self._make_snapshot(version, manifest, assets, _Documents(self, assets),
                                                 self._get_cognition(manifest))
        manifest, snapshot = self._load_local(version)
        self.history(verify_documents=False)
        return manifest, snapshot

    def snapshot(self) -> Snapshot:
        with self.lock():
            return self.current()[1]

    def put_document(self, path: str, text: str, *, scope: str | None = None,
                     source: dict[str, Any]) -> Asset:
        _, role = classify_path(path)
        if role == "attachment" or not isinstance(text, str):
            raise InvalidInput("Managed Markdown must be text at a Markdown path")
        try:
            data = text.encode("utf-8")
        except UnicodeError as exc:
            raise InvalidInput("Markdown body must be valid UTF-8") from exc
        return self.put_asset(path, data, scope=scope, source=source)

    def put_asset(self, path: str, data: bytes, *, scope: str | None = None,
                  source: dict[str, Any]) -> Asset:
        """Stage an owner/host-reviewed logical asset without publishing a HEAD."""
        path, role = classify_path(path)
        if not isinstance(data, bytes):
            raise InvalidInput("Managed asset body must be bytes")
        if role == "attachment":
            if len(data) > MAX_ATTACHMENT_BYTES:
                raise InvalidInput("Attachment exceeds supported size")
        else:
            if (not data.strip() and role not in EMPTY_TEXT_ROLES) or len(data) > MAX_DOC_BYTES or b"\x00" in data:
                raise InvalidInput("Markdown body must be bounded UTF-8; required content cannot be empty")
            try:
                data.decode("utf-8")
            except UnicodeError as exc:
                raise InvalidInput("Markdown body must be valid UTF-8") from exc
        policy = scope or ("private" if role in NON_PASSIVE else "primary")
        asset = Asset(path, digest(data), len(data), role, policy, copy.deepcopy(source))
        Asset.from_dict(asset.to_dict())
        _validate_source(asset.source)
        atomic_bytes(self.object_path(asset.sha256, asset.is_attachment), data, immutable=True)
        return asset

    def stage_manifest(self, manifest: dict[str, Any], *, paths=None) -> str:
        assets = validate_manifest(manifest)
        # A HEAD can only reference durable, verified content.
        for path in assets if paths is None else paths:
            if path in assets:
                self.document_bytes(assets[path])
        data = canonical_json(manifest)
        if len(data) > MAX_MANIFEST_BYTES:
            raise InvalidInput("Version manifest exceeds supported size")
        version = digest(data)
        atomic_bytes(self.version_path(version), data, immutable=True)
        return version

    def publish(self, version: str, *, before_publish: Callable[[], None] | None = None,
                around_publish: _PublishGuard | None = None) -> str:
        manifest, snapshot = self._load_local(version)
        current = None
        if self.head.exists():
            current = self.head_id()
            old_schema = self._read_manifest_local(current)["schema"]
            if (old_schema == 2 or manifest["schema"] == 2) and version != current:
                if manifest["schema"] != 2 or manifest["parent"] != current:
                    raise Conflict("Schema 2 publication must extend the current HEAD")
        migration = manifest["revision"]["op"] == MIGRATION_OP
        if migration and self.head_id() not in {version, manifest["parent"]}:
            raise IntegrityError("Layered migration base is not the current legacy HEAD")
        # Validate the proposed chain before HEAD changes, including the exact
        # cold inventory and mapped receipts at the one-time boundary.
        self._history_from(version, verify_documents=migration or manifest["schema"] == 2)
        if version != current and manifest["schema"] == 2 and manifest["revision"]["op"] == "commit_change":
            cog.validate_new_answers(snapshot.cognition, manifest["revision"]["operation"])
        pointer = (version + "\n").encode("ascii")
        atomic_bytes(self.head, pointer, before_replace=before_publish, around_replace=around_publish)
        return version

    def commit(self, base: dict[str, Any], base_version: str, *, assets: dict[str, Asset],
               receipts: dict[str, dict[str, Any]], revision: dict[str, Any], cognition: dict | None = None,
               before_publish: Callable[[], None] | None = None, around_publish: _PublishGuard | None = None,
               fast: bool | None = None) -> str:
        if fast is None:
            fast = base.get("cognition", {}).get("format") == 2
        if self.head_id() != base_version:
            from .models import Conflict
            raise Conflict("HEAD changed; review the new committed version")
        if fast and base != self._read_manifest_local(base_version):
            raise IntegrityError("Commit base does not match HEAD")
        manifest = copy.deepcopy(base)
        if cognition is not None:
            if manifest["schema"] != 2:
                if not (fast and revision["op"] == "commit_change" and cognition["schema"] == 2):
                    raise InvalidInput("Cognition metadata requires explicit format activation")
                manifest["schema"] = 2
            counts = None
            if base.get("cognition", {}).get("format") == cognition["schema"] == 2:
                previous = self._get_cognition(base)
                counts = dict(self._read_cognition(base["cognition"]["sha256"])["counts"])
                for name in cog.MAPS:
                    old, new = cog.changed(previous[name], cognition[name])
                    counts[name] += len(new) - len(old)
                    if name == "entries":
                        counts["active"] += (sum(row["status"] not in cog.INACTIVE for row in new.values())
                                             - sum(row["status"] not in cog.INACTIVE for row in old.values()))
            manifest["cognition"] = self._put_cognition(cognition, counts)
        manifest["parent"] = base_version
        manifest["assets"] = {p: asset.to_dict() for p, asset in sorted(assets.items())}
        manifest["receipts"] = copy.deepcopy(receipts)
        manifest["revision"] = {**revision, "at": utc_now()}
        if fast:
            paths = self.check_increment(manifest, base, base_version)
            staged = self.stage_manifest(manifest, paths=paths)
            atomic_bytes(self.head, (staged + "\n").encode("ascii"),
                         before_replace=before_publish, around_replace=around_publish)
            return staged
        staged = self.stage_manifest(manifest)
        return self.publish(staged, before_publish=before_publish, around_publish=around_publish)

    def _check_cognition_edge(self, child: dict, parent: dict, parent_version: str, *, documents=True) -> list[dict]:
        current = self._get_cognition(child)
        if parent["schema"] == 1 and child["revision"]["op"] == cog.ENABLE_OP:
            if current != cog.empty_root(current["runtime_binding"]):
                raise IntegrityError("Format activation cannot manufacture entries or receipts")
            return []
        previous = (self._get_cognition(parent) if parent["schema"] == 2
                    else cog.empty_root(cog.initial_binding(parent["lineage"])))
        if child["revision"]["op"] == "transfer_runtime":
            revision = child["revision"]
            if previous["schema"] == current["schema"] == 2:
                old_root = self._read_cognition(parent["cognition"]["sha256"])
                new_root = self._read_cognition(child["cognition"]["sha256"])
                unchanged = new_root == {**old_root, "runtime_binding": revision.get("to")}
            else:
                unchanged = current == {**previous, "runtime_binding": revision.get("to")}
            if (set(revision) != {"op", "at", "approved_by", "handoff", "governance", "from", "to"}
                    or revision["approved_by"] != parent["owner_id"]
                    or revision["from"] != previous["runtime_binding"]
                    or revision["to"] != current["runtime_binding"] or revision["from"] == revision["to"]
                    or not unchanged
                    or any(child[k] != parent[k] for k in ("assets", "receipts", "shared_readers"))):
                raise IntegrityError("Custody transfer changed governed content or identity")
            valid_digest(revision["handoff"], "independent handoff")
            valid_digest(revision["governance"], "transferred governance")
            return []
        if parent.get("cognition") == child["cognition"]:
            if child["revision"]["op"] == "commit_change":
                raise IntegrityError("Operation missing from committed metadata")
            if current["schema"] == 1:
                for row in current["entries"].values():
                    path = row["path"]
                    if child["assets"].get(path) != parent["assets"].get(path):
                        raise IntegrityError("Legacy operation cannot alter a managed asset")
            elif documents:
                self._check_document_delta(child, parent, {}, set())
            return []
        try:
            op = cog.validate_edge(previous, current, child["revision"], parent_version)
            # Ordinary cognition commits have no grant, journal, or protected-content authority.
            actor = child["revision"]["actor"]
            actors = {"owner": child["owner_id"], "primary": child["primary_id"]}
            if actor.get("role") not in actors or op["principal"] != actors[actor["role"]]:
                raise IntegrityError("Invalid cognition transaction author")
            edits = [current["entries"][row["id"]] for row in op["targets"]]
            permitted = {edit["path"] for edit in edits} | set(op.get("notes", ()))
            if current["schema"] == 2:
                assets = {p: Asset.from_dict(child["assets"][p]) for p in permitted}
                previous_ref = parent.get("cognition", {})
                counts = (dict(self._read_cognition(previous_ref["sha256"])["counts"])
                          if previous_ref.get("format") == 2 else cog.bucket_counts(previous))
                for name, validate in (("entries", cog.validate_entry), ("links", cog.validate_link),
                                       ("operations", cog.validate_operation)):
                    removed, added = cog.changed(previous[name], current[name])
                    counts[name] += len(added) - len(removed)
                    if name == "entries":
                        counts["active"] += (sum(r["status"] not in cog.INACTIVE for r in added.values())
                                             - sum(r["status"] not in cog.INACTIVE for r in removed.values()))
                    for key, row in added.items():
                        if name == "entries":
                            validate(key, row, assets, current["entries"])
                        else:
                            validate(key, row, current["entries"])
                stored_counts = self._read_cognition(child["cognition"]["sha256"])["counts"]
                if stored_counts != counts:
                    raise IntegrityError("Cognition edge counters differ from its shard delta")
                if "key" in op and child["revision"]["operation"] != cog.operation_id(
                        child["lineage"], child["relationship_id"], op["principal"], op["key"]):
                    raise IntegrityError("Cognition operation key does not match its address")
                for path in op.get("notes", ()):
                    if assets[path].role not in cog.NOTE_ROLES:
                        raise IntegrityError("Note targets a protected asset")
                if documents:
                    self._check_document_delta(child, parent, {p["id"]: e for p, e in zip(op["targets"], edits)},
                                               set(op.get("notes", ())), previous["entries"])
            if (child["shared_readers"] != parent["shared_readers"] or child["receipts"] != parent["receipts"]
                    or not parent["assets"].keys() <= child["assets"].keys()):
                raise IntegrityError("Ordinary cognition commit altered governed state")
            for path, new in child["assets"].items():
                old = parent["assets"].get(path)
                if new != old and (path not in permitted or (old and old["scope"] != new["scope"])):
                    raise IntegrityError("Ordinary cognition commit altered an unrelated asset or scope")
            return [ref for edit in edits for ref in edit["materials"] if ref["kind"] != "host"]
        except (TypeError, KeyError, ValueError) as exc:
            raise IntegrityError("Invalid cognition parent edge") from exc

    def _check_document_delta(self, child, parent, edits, notes, previous=None):
        from .cognition import anchor_fingerprints, fast_entry_body
        for path in parent["assets"].keys() | child["assets"].keys():
            old, new = parent["assets"].get(path), child["assets"].get(path)
            if old == new:
                continue
            if (old and Asset.from_dict(old).is_attachment) or (new and Asset.from_dict(new).is_attachment):
                continue
            before = self.document_bytes(Asset.from_dict(old)).decode() if old else ""
            after = self.document_bytes(Asset.from_dict(new)).decode() if new else ""
            targets = {key: row for key, row in edits.items() if row["path"] == path}
            if not targets or path in notes:
                old_spans, new_spans = anchor_fingerprints(before), anchor_fingerprints(after)
                a, b = dict(old_spans), dict(new_spans)
                if len(a) != len(old_spans) or len(b) != len(new_spans):
                    raise IntegrityError("Duplicate managed entry anchor")
                for key, row in targets.items():
                    a.pop(key, None)
                    if b.pop(key, None) != row["body_sha256"]:
                        raise IntegrityError("Entry body differs from its committed digest")
                if ([pair for pair in old_spans if pair[0] not in targets]
                        != [pair for pair in new_spans if pair[0] not in targets]
                        or (a and not targets and path not in notes)):
                    raise IntegrityError("A document edit altered a managed entry")
            else:
                # The entry API constructs a document from exact span replacements.
                # Compare the entire unchanged remainder without parsing every sibling.
                candidate, appended = before, []
                for key, row in targets.items():
                    body = fast_entry_body(after, key)
                    if digest(body.encode()) != row["body_sha256"]:
                        raise IntegrityError("Entry body differs from its committed digest")
                    block = cog.wrap_entry(key, body)
                    prior = previous.get(key)
                    if prior is None:
                        appended.append(block)
                    else:
                        old_body = fast_entry_body(before, key)
                        if digest(old_body.encode()) != prior["body_sha256"]:
                            raise IntegrityError("Previous entry body differs from its digest")
                        candidate = candidate.replace(cog.wrap_entry(key, old_body), block, 1)
                if appended:
                    candidate += cog.append_separator(candidate) + "\n\n".join(appended) + "\n"
                if candidate != after:
                    raise IntegrityError("Entry transaction altered unrelated Markdown")

    def check_increment(self, child, parent, parent_version, *, ancestor=None):
        """Validate one edge and directly check the Markdown it changes."""
        _check_version_edge(child, parent, layout_for_paths(child["assets"]), layout_for_paths(parent["assets"]))
        if any(child[k] != parent[k] for k in ("lineage", "persona_id", "relationship_id", "owner_id", "primary_id")):
            raise IntegrityError("Version edge changes identity or lineage")
        if child["schema"] == 2:
            refs = self._check_cognition_edge(child, parent, parent_version)
            for version in {ref["version"] for ref in refs}:
                if ancestor is not None and not ancestor(version):
                    raise IntegrityError("Fixed material is outside the retained ancestry")
                cog.verify_fixed_materials([ref for ref in refs if ref["version"] == version], self.load(version)[1])
        paths = {p for p in child["assets"].keys() | parent["assets"].keys()
                 if child["assets"].get(p) != parent["assets"].get(p)}
        for p in paths:
            if p in parent["assets"]:
                self.document_bytes(Asset.from_dict(parent["assets"][p]))
            if p in child["assets"]:
                asset = Asset.from_dict(child["assets"][p])
                data = self.document_bytes(asset)
                if asset.role == "journal":
                    check_receipts({p: data.decode()}, {i: r for i, r in child["receipts"].items() if r["path"] == p})
        return paths

    def _history_from(self, version: str, *, verify_documents: bool) -> tuple[list[str], _ColdHistory | None]:
        checks = self._locked_checks()
        if checks is not None and verify_documents:
            checks.cognition_objects.clear()
            checks.validated_versions.clear()
        # Always start from the active namespace, even if a copy of the same
        # legacy HEAD is waiting in cold. Cold is not a repair mechanism.
        current = self._read_manifest_local(version)
        current_layout = layout_for_paths(current["assets"])
        cold = self._read_cold_history(verify_documents=verify_documents or current_layout == "legacy")
        if cold is not None and current_layout == "legacy" and cold.head != version:
            raise IntegrityError("Prepared cold backup must match the current frozen legacy HEAD")
        lineage = current["lineage"]
        identities = tuple(current[k] for k in ("persona_id", "relationship_id", "owner_id", "primary_id"))
        seen: list[str] = []
        visited: set[str] = set()
        verified_objects: dict[tuple[Path, str, bool], tuple[int, str | None]] = {}
        crossed = False
        child: dict[str, Any] | None = None
        child_layout = current_layout
        tip = version
        fixed_materials: dict[str, list] = {}
        while tip is not None:
            if tip in visited:
                raise IntegrityError("Version history contains a cycle")
            visited.add(tip)
            seen.append(tip)
            path = self.version_path(tip)
            storage = self
            if not path.exists() and not path.is_symlink() and crossed and cold is not None and tip in cold.versions:
                storage = cold.store
            # The complete cold backup has already been checked for this walk
            # if verify_documents is true. Active versions are still verified
            # independently, including any old manifests not yet isolated.
            manifest = (storage._load_local(tip, verified_objects=verified_objects, history_walk=True)[0]
                        if verify_documents and storage is self else storage._read_manifest_local(tip))
            if manifest["lineage"] != lineage or tuple(manifest[k] for k in ("persona_id", "relationship_id", "owner_id", "primary_id")) != identities:
                raise IntegrityError("Version history has incompatible identity or lineage")
            layout = layout_for_paths(manifest["assets"])
            if child is not None:
                _check_version_edge(child, manifest, child_layout, layout)
                if child["schema"] == 2:
                    for ref in self._check_cognition_edge(child, manifest, tip, documents=verify_documents):
                        fixed_materials.setdefault(ref["version"], []).append(ref)
            if tip in fixed_materials:
                _, source = storage._load_local(tip, verified_objects=verified_objects, history_walk=True)
                cog.verify_fixed_materials(fixed_materials.pop(tip), source)
            revision = manifest["revision"]
            if revision["op"] == MIGRATION_OP:
                if (crossed or cold is None or current_layout != "layered"
                        or revision["legacy_head"] != cold.head or revision["cold_inventory_sha256"] != cold.inventory_sha256):
                    raise IntegrityError("Layered migration does not match its bound legacy backup inventory")
                crossed = True
            child, child_layout = manifest, layout
            tip = manifest["parent"]
        if fixed_materials:
            raise IntegrityError("Cognition material points outside its retained ancestor history")
        if child["revision"]["op"] == "privacy_rebaseline":
            retained = child["revision"].get("cold_inventory_sha256")
            if (cold.inventory_sha256 if cold is not None else None) != retained or crossed:
                raise IntegrityError("Privacy baseline does not bind its retained cold inventory")
        elif cold is not None and current_layout == "layered" and not crossed:
            raise IntegrityError("Cold history is not bound to a layered migration boundary")
        return seen, cold

    def history(self, *, verify_documents: bool = True) -> list[str]:
        """Caller holds lock; an external baseline is still required for anti-tamper assurance."""
        return self._history_from(self.head_id(), verify_documents=verify_documents)[0]

    def verify(self, *, include_history: bool = True, full: bool | None = None) -> dict[str, Any]:
        if full is not None:
            include_history = full
        with self.lock():
            _, snap = self.current()
            history = self.history() if include_history else [snap.version]
            if full is True:
                from .backup import _files
                _files(self)
            return {"ok": True, "version": snap.version, "assets": len(snap.assets),
                    "versions": len(history), "receipts": len(snap.receipts),
                    "history_checked": include_history}

    @classmethod
    def initialize(cls, root: str | Path, *, persona_id: str, relationship_id: str,
                   owner_id: str, primary_id: str, templates: str | Path,
                   shared_readers: tuple[str, ...] = (), shared_topics: tuple[str, ...] = ()) -> Store:
        docs = read_asset_tree(templates)
        manifest = initial_manifest(persona_id, relationship_id, owner_id, primary_id, shared_readers)
        if not set(shared_topics).issubset(docs):
            raise InvalidInput("A requested shared topic does not exist in template")
        # Check scope choices prior to creating the target store.
        for path in shared_topics:
            if classify_path(path)[1] not in {"topic", "error_taxonomy"}:
                raise InvalidInput("Only ordinary topics can be explicitly shared")
        store = cls.create(root)
        with store.lock(exclusive=True):
            assets = {p: store.put_asset(p, data, scope="shared" if p in shared_topics else None,
                                             source={"kind": "template"}).to_dict()
                      for p, data in docs.items()}
            manifest["assets"] = assets
            store.publish(store.stage_manifest(manifest))
        return store

    def export(self, destination: str | Path) -> dict[str, Any]:
        target = check_empty_destination(destination)
        if target == self.root or self.root in target.parents or target in self.root.parents:
            raise InvalidInput("Export destination must be separate from the live store")
        with self.lock():
            manifest, snap = self.current()
            if snap.schema == 1:
                create_private_dir(target)
                for rel, asset in snap.assets.items():
                    dest = target / rel
                    create_private_dir(dest.parent)
                    atomic_bytes(dest, self.document_bytes(asset))
                atomic_bytes(target / "logos-export.json", canonical_json({"version": snap.version, "manifest": manifest}))
                return verify_export(target, expected_version=snap.version)
        # An export of cognition includes the exact pinned history.
        from .backup import backup
        report = backup(self, target)
        return verify_export(target, expected_version=report["head"])

    @classmethod
    def import_export(cls, root: str | Path, exported: str | Path, *, expected_version: str | None = None) -> Store:
        source = Path(exported).resolve()
        report = verify_export(source, expected_version=expected_version)
        if "inventory_sha256" in report:
            from .backup import restore
            return restore(root, source, expected_inventory=report["inventory_sha256"])
        envelope = decode_json(regular_bytes(source / "logos-export.json", MAX_MANIFEST_BYTES + 4096, managed=False))
        manifest = envelope["manifest"]
        if envelope["version"] != report["version"] or digest(canonical_json(manifest)) != report["version"]:
            raise IntegrityError("Export manifest changed while preparing import")
        docs = read_asset_tree(source)
        if set(docs) != set(manifest["assets"]):
            raise IntegrityError("Export paths changed while preparing import")
        target = check_empty_destination(root)
        if target == source or source in target.parents or target in source.parents:
            raise InvalidInput("Import destination must be separate from the export")
        store = cls.create(target)
        with store.lock(exclusive=True):
            assets = {}
            for path, row in manifest["assets"].items():
                old = Asset.from_dict(row)
                new = store.put_asset(path, docs[path], scope=old.scope, source=old.source)
                if new.sha256 != old.sha256 or new.size != old.size:
                    raise IntegrityError("Export content changed during import")
                assets[path] = new.to_dict()
            new_manifest = copy.deepcopy(manifest)
            new_manifest["assets"] = assets
            new_manifest["parent"] = None
            new_manifest["lineage"] = uuid.uuid4().hex
            new_manifest["revision"] = {"op": "portable_import", "at": utc_now(), "source_version": report["version"]}
            store.publish(store.stage_manifest(new_manifest))
        return store


def verify_export(root: str | Path, *, expected_version: str | None = None) -> dict[str, Any]:
    source = Path(root).resolve()
    if (source / "inventory.json").exists() and not (source / "logos-export.json").exists():
        from .backup import verify_backup
        report = verify_backup(source)
        if expected_version is not None and valid_digest(expected_version) != report["head"]:
            raise IntegrityError("Export differs from its reviewed version")
        store = Store(source / "store")
        with store.lock():
            manifest, _ = store.head_snapshot(report["head"])
        return {**report, "version": report["head"], "assets": len(manifest["assets"]),
                "external_baseline_checked": expected_version is not None}
    envelope = decode_json(regular_bytes(source / "logos-export.json", MAX_MANIFEST_BYTES + 4096, managed=False))
    if not isinstance(envelope, dict) or set(envelope) != {"version", "manifest"}:
        raise IntegrityError("Invalid portable export envelope")
    manifest = envelope["manifest"]
    version = digest(canonical_json(manifest))
    if envelope["version"] != version or (expected_version is not None and valid_digest(expected_version) != version):
        raise IntegrityError("Export differs from its expected version")
    assets = validate_manifest(manifest)
    if manifest["schema"] == 2:
        raise InvalidInput("Portable cognition import cannot preserve pinned history; use full-history backup")
    files = read_asset_tree(source)
    if set(files) != set(assets):
        raise IntegrityError("Export has missing or extra managed assets")
    docs = {}
    for path, asset in assets.items():
        data = files[path]
        if len(data) != asset.size or digest(data) != asset.sha256:
            raise IntegrityError("Export asset does not match its manifest")
        if not asset.is_attachment:
            docs[path] = data.decode("utf-8")
    check_receipts(docs, manifest["receipts"])
    return {"ok": True, "version": version, "assets": len(assets),
            "bytes": sum(asset.size for asset in assets.values()), "external_baseline_checked": expected_version is not None}
