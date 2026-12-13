# SPDX-License-Identifier: MPL-2.0
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Offline full-lineage backup and independent inventory verification."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from .cognition import MAX_COGNITION_BYTES
from .models import AccessDenied, DIGEST_RE, IntegrityError, InvalidInput, valid_digest
from .store import (MAX_ATTACHMENT_BYTES, MAX_DOC_BYTES, MAX_MANIFEST_BYTES, Store, atomic_bytes,
                    canonical_json, check_empty_destination, create_private_dir,
                    decode_json, digest, regular_bytes)


def _backup_root(directory: str | Path) -> Path:
    supplied = Path(directory).expanduser()
    if supplied.is_symlink():
        raise IntegrityError("Backup root must be a real directory")
    return supplied.resolve()


def _read_inventory(root: Path) -> tuple[bytes, dict[str, Any]]:
    try:
        raw = regular_bytes(root / "inventory.json", MAX_MANIFEST_BYTES)
        manifest = decode_json(raw)
        if (not isinstance(manifest, dict) or set(manifest) != {"schema", "head", "files"}
                or type(manifest["schema"]) is not int or manifest["schema"] != 1 or not isinstance(manifest["files"], dict)):
            raise IntegrityError("Invalid backup inventory")
        valid_digest(manifest["head"], "backup head")
        for rel, row in manifest["files"].items():
            if (not isinstance(rel, str) or not isinstance(row, dict) or set(row) != {"sha256", "bytes"}
                    or type(row["bytes"]) is not int or row["bytes"] < 0):
                raise IntegrityError("Invalid backup file inventory")
            valid_digest(row["sha256"])
        return raw, manifest
    except (OSError, InvalidInput, TypeError, KeyError) as exc:
        raise IntegrityError("Backup inventory is missing or invalid") from exc


def _files(store: Store, *, allow_cold: bool = True, quarantined: bool = False) -> dict[str, dict[str, Any]]:
    store._layout()
    files: dict[str, dict[str, Any]] = {}
    head = regular_bytes(store.head, 128)
    files["state/HEAD"] = {"sha256": digest(head), "bytes": len(head)}
    for directory, limits in ((store.objects, {".md": MAX_DOC_BYTES, ".blob": MAX_ATTACHMENT_BYTES, ".cog": MAX_COGNITION_BYTES}),
                              (store.versions, {".json": MAX_MANIFEST_BYTES}),
                              (store.proposals, {".json": MAX_MANIFEST_BYTES})):
        for path in sorted(directory.iterdir()):
            if path.name.startswith(".stage-"):
                if path.is_symlink() or not path.is_file():
                    raise IntegrityError("Unexpected temporary repository asset")
                continue
            if path.suffix not in limits or not DIGEST_RE.fullmatch(path.stem):
                raise IntegrityError("Unexpected unmanaged asset; review before backup")
            data = regular_bytes(path, limits[path.suffix])
            sha = digest(data)
            if sha != path.stem:
                raise IntegrityError("An immutable repository asset does not match its filename")
            files[path.relative_to(store.root).as_posix()] = {"sha256": sha, "bytes": len(data)}
    known = {"HEAD", ".lock", "objects", "versions", "proposals"}
    if quarantined:
        # The caller validated this local fence independently of the backup.
        known.add("restore-quarantine")
    if store.cold.exists() or store.cold.is_symlink():
        if not allow_cold:
            raise IntegrityError("Nested cold generations are not supported")
        nested = store._open_cold()
        raw, inventory = _read_inventory(store.cold)
        nested_files = _files(nested, allow_cold=False)
        if inventory["head"] != nested.head_id() or inventory["files"] != nested_files:
            raise IntegrityError("Cold backup inventory differs from its retained assets")
        files["state/cold/inventory.json"] = {"sha256": digest(raw), "bytes": len(raw)}
        files.update({"state/cold/store/" + rel: row for rel, row in nested_files.items()})
        known.add("cold")
    for path in store.state.iterdir():
        if path.is_symlink():
            raise IntegrityError("Unexpected symbolic link in repository state")
        if path.name in known:
            continue
        if path.name.startswith(".stage-") and path.is_file():
            continue
        raise IntegrityError("Unexpected repository state; finish maintenance before backup")
    if any(p.name != "state" for p in store.root.iterdir()):
        raise IntegrityError("Unexpected unmanaged file outside repository state")
    return files


def _copy_files(source: Store, target: Store, files: dict[str, dict[str, Any]]) -> None:
    # The inventory contains regular files only, so create standard nested
    # directories even when the cold proposal/object namespace is empty.
    if "state/cold/inventory.json" in files:
        Store.create(target.cold / "store")
    for rel in sorted(files, key=lambda rel: rel == "state/HEAD"):
        item = files[rel]
        src = source.root / rel
        dst = target.root / rel
        data = regular_bytes(src, max(MAX_MANIFEST_BYTES, MAX_ATTACHMENT_BYTES))
        if digest(data) != item["sha256"] or len(data) != item["bytes"]:
            raise IntegrityError("Source changed while copying the frozen inventory")
        create_private_dir(dst.parent)
        atomic_bytes(dst, data)


def backup(store: Store, destination: str | Path, *, isolated: bool = False) -> dict[str, Any]:
    target = check_empty_destination(destination)
    if target == store.root or store.root in target.parents or target in store.root.parents:
        raise InvalidInput("Backup destination must be separate from the live store")
    with store.lock():
        history = store.history()
        files = _files(store)
        manifest = {"schema": 1, "head": history[0], "files": files}
        raw = canonical_json(manifest)
        create_private_dir(target)
        copied = Store.create(target / "store")
        _copy_files(store, copied, files)
        atomic_bytes(target / "inventory.json", raw)
    return verify_backup(target, expected_inventory=digest(raw))


def verify_backup(directory: str | Path, *, expected_inventory: str | None = None) -> dict[str, Any]:
    root = _backup_root(directory)
    raw, manifest = _read_inventory(root)
    inventory_id = digest(raw)
    if expected_inventory is not None and valid_digest(expected_inventory) != inventory_id:
        raise IntegrityError("Backup inventory differs from the independently retained digest")
    source = Store(root / "store")
    with source.lock():
        history = source.history()
        actual = _files(source)
        if history[0] != manifest["head"] or actual != manifest["files"]:
            raise IntegrityError("Backup has missing, changed, or additional managed assets")
    return {"ok": True, "head": history[0], "versions": len(history), "files": len(actual),
            "bytes": sum(item["bytes"] for item in actual.values()), "inventory_sha256": inventory_id,
            "external_inventory_checked": expected_inventory is not None}


def verify_quarantined(store: Store) -> dict[str, Any]:
    """Offline integrity check without making a restored store available to normal callers."""
    with store.lock(maintenance=True):
        marker = regular_bytes(store.state / "restore-quarantine", 1024)
        value = decode_json(marker)
        if (not isinstance(value, dict) or set(value) != {"schema", "head", "inventory_sha256"}
                or type(value["schema"]) is not int or value["schema"] != 1):
            raise IntegrityError("Unrecognized restore quarantine")
        valid_digest(value["inventory_sha256"])
        history = store.history()
        if value["head"] != history[0] or store.read_manifest(history[0])["schema"] != 2:
            raise IntegrityError("Quarantined lineage does not match restore receipt")
        inventory = {"schema": 1, "head": history[0], "files": _files(store, quarantined=True)}
        if digest(canonical_json(inventory)) != value["inventory_sha256"]:
            raise IntegrityError("Quarantined repository differs from its complete backup inventory")
        return {"ok": True, "version": history[0], "versions": len(history), "quarantined": True}


def restore(root: str | Path, backup_dir: str | Path, *, expected_inventory: str | None = None,
            quarantine: bool = False) -> Store:
    backup_root = _backup_root(backup_dir)
    source = Store(backup_root / "store")
    target = check_empty_destination(root)
    if target == backup_root or backup_root in target.parents or target in backup_root.parents:
        raise InvalidInput("Restore destination must be separate from the backup")
    report = verify_backup(backup_dir, expected_inventory=expected_inventory)
    raw = regular_bytes(backup_root / "inventory.json", MAX_MANIFEST_BYTES)
    if digest(raw) != report["inventory_sha256"]:
        raise IntegrityError("Backup inventory changed during restore")
    manifest = decode_json(raw)
    with source.lock():
        actual = _files(source)
        if actual != manifest["files"] or source.head_id() != report["head"]:
            raise IntegrityError("Backup changed before restore")
        cognition = source.read_manifest(report["head"])["schema"] == 2
        if cognition and quarantine and expected_inventory is None:
            raise AccessDenied("Quarantined restore requires a detached inventory digest")
        dest = Store.create(target)
        # Publish the access fence before any HEAD, object or proposal is copied.
        if cognition and quarantine:
            marker = {"schema": 1, "head": report["head"], "inventory_sha256": report["inventory_sha256"]}
            atomic_bytes(dest.state / "restore-quarantine", canonical_json(marker), immutable=True)
        _copy_files(source, dest, actual)
    checked = verify_quarantined(dest) if cognition and quarantine else dest.verify(full=True)
    if checked["version"] != report["head"] or checked["versions"] != report["versions"]:
        raise IntegrityError("Restored lineage differs from backup")
    return dest
