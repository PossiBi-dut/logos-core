# SPDX-License-Identifier: MPL-2.0
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Governed Exiform operations over immutable Markdown snapshots."""
from __future__ import annotations

import copy
import difflib
import json
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import cache, catalog, cognition as cog
from .cognition import append_separator
from .models import (AccessDenied, Actor, ApprovalRequired, Asset, Conflict,
                     DIGEST_RE, IntegrityError, InvalidInput, LEGACY_JOURNAL_DIR,
                     NEW_JOURNAL_DIR, NON_MATERIAL_ROLES, NON_PASSIVE, NON_RECALL,
                     REFERENCE_ROLES,
                     canonical_day, checked_text, classify_path, layout_for_paths,
                     path_layout, require_binding, require_read, utc_now, valid_digest,
                     valid_id, visible_assets)
from .store import (Store, atomic_bytes,
                    canonical_json, decode_json, digest, regular_bytes)

_MAX_PROPOSAL = 16 * 1024 * 1024
_DIRECT_ROLES = {"core", "topic", "lexicon", "judgment", "error_taxonomy", "void", "drafts"}
_RECEIPT_MARKER_RE = re.compile(r"<!--\s*logos-(?:receipt|end):", re.IGNORECASE)


def _source(actor: Actor) -> dict[str, Any]:
    for label, value in (("session", actor.session_id), ("event", actor.event_id), ("model", actor.model_id)):
        if value is not None:
            checked_text(value, label, 1000)
    return actor.source()


def _audit_actor(actor: Actor) -> dict[str, Any]:
    return {"role": actor.role, "principal_id": actor.principal_id, "source": _source(actor)}


def _entry_cited_refs(row, snap_or_db) -> list[dict]:
    if "materials" in row.keys():
        materials = row["materials"]
    elif "meta_json" in row.keys():
        materials = decode_json(row["meta_json"].encode()).get("materials", ())
    else:
        return []
    citations = {}
    for material in materials:
        if material["kind"] == "host":
            ref = material["ref"]
            citations[ref] = {"ref": ref, "subject": material.get("origin", {}).get("subject")}
        elif material["kind"] == "receipt":
            if isinstance(snap_or_db, sqlite3.Connection):
                receipt = snap_or_db.execute("SELECT json_extract(record_json, '$.source.archive_ref') "
                                             "FROM receipts WHERE id=?", (material["id"],)).fetchone()
                ref = receipt[0] if receipt else None
            else:
                receipt = snap_or_db.receipts.get(material["id"])
                ref = receipt["source"].get("archive_ref") if receipt else None
            if ref:
                citations.setdefault(ref, {"ref": ref})
    return list(citations.values())


def receipt_block(text: str, receipt_id: str) -> str:
    """Exact immutable Markdown block represented by a trusted receipt."""
    begin = f"<!-- logos-receipt:{receipt_id} -->"
    end = f"<!-- logos-end:{receipt_id} -->\n"
    if text.count(begin) != 1 or text.count(end) != 1:
        raise IntegrityError("Journal receipt markers are incomplete or duplicated")
    start = text.index(begin)
    finish = text.index(end, start) + len(end)
    return text[start:finish]


def _declared_conflicts(snap, actor):
    """Report competing active declarations in ordinary legacy Markdown."""
    groups = {}
    for asset in visible_assets(snap, actor).values():
        if asset.role in NON_RECALL or asset.role == "journal":
            continue
        text = cog.prose(snap.documents[asset.path])
        sections = re.split(r"(?m)(?=^#{1,6} )", text)
        fence = None
        for section in sections:
            heading, _, _ = section.partition("\n")
            entry = re.match(r"^#{1,6} \[entry:([A-Za-z0-9][A-Za-z0-9_.-]{0,95})\]", heading)
            fields = {"status": [], "value": []}
            for line in section.splitlines():
                marker = re.match(r"^ {0,3}(`{3,}|~{3,})(.*)$", line)
                if marker:
                    token, rest = marker.groups()
                    if fence is None:
                        fence = token
                    elif token.startswith(fence) and not rest.strip():
                        fence = None
                elif fence is None and (field := re.match(r"^- +\*\*(status|value)\*\* *[:：] *(.*)$", line, re.I)):
                    key, value = field.groups()
                    fields[key.lower()].append(" ".join(value.split()))
            if entry and set(fields["status"]) == {"active"}:
                values = set(fields["value"])
                value = next(iter(values)) if len(values) == 1 and "" not in values else None
                groups.setdefault(entry[1], []).append((value, {"path": asset.path, "text": section.rstrip()}))
    result = []
    for id_, group in sorted(groups.items()):
        values = {value for value, _ in group}
        if len(group) >= 2 and (len(values) > 1 or None in values):
            reason = "different_values" if len(values - {None}) > 1 else "missing_or_ambiguous_value"
            result.append({"kind": "same_id_conflict", "id": id_, "entry_id": id_,
                           "reason": reason, "entries": [row for _, row in group]})
    return result


class Engine:
    def __init__(self, root: str | Path | Store, actor: Actor, *, cache_path: Path | None = None):
        self.store = root if isinstance(root, Store) else Store(root)
        self.actor = actor
        self.cache = cache.ReadCache(self.store, cache_path)
        self._read_binding = None
        self._turn_projection = None
        self.authorize = None

    def _bound(self, snap, db=None) -> None:
        require_binding(snap, self.actor)
        if self.authorize is not None:
            self.authorize(db, snap)

    def snapshot(self):
        snap = self.store.snapshot()
        # A raw snapshot includes non-shared documents and historical metadata.
        self._owner(snap)
        return snap

    def _owner(self, snap) -> None:
        self._bound(snap)
        if self.actor.role != "owner":
            raise AccessDenied("This operation requires the independent owner control endpoint")

    def _writer(self, snap) -> None:
        self._bound(snap)
        if self.actor.role not in {"primary", "owner"}:
            raise AccessDenied("This caller is read-only")

    def _legacy_writer(self, snap) -> None:
        self._writer(snap)

    @staticmethod
    def _managed(snap, path):
        return snap.schema == 2 and cog.RESERVED.search(snap.documents.get(path, "")) is not None

    def _legacy_target(self, snap, path):
        if self._managed(snap, path):
            raise ApprovalRequired("Use the governed entry transaction for this asset")

    def verify(self, *, include_history: bool = True, full: bool | None = None) -> dict[str, Any]:
        if full is not None:
            include_history = full
        with self.store.lock():
            _, snap = self.store.current()
            self._bound(snap)
            if include_history:
                versions = self.store.history()
            else:
                versions = [snap.version]
            if full is True:
                from .backup import _files
                _files(self.store)
            # Runtime diagnostics never disclose paths or counts from non-visible assets.
            result = {"ok": True, "version": snap.version, "readable": True,
                      "history_checked": include_history}
            if self.actor.role == "owner":
                result.update(assets=len(snap.assets), versions=len(versions), receipts=len(snap.receipts))
            return result

    def _cached_locked(self, action):
        def authorized(db, head):
            stamp = (self.cache.state, head)
            if self._read_binding is None or self._read_binding[0] != stamp:
                _, snap = self.store.head_snapshot(head)
                self._read_binding = (stamp, snap)
            snap = self._read_binding[1]
            self._bound(snap, db)
            return action(db, snap)
        return self.cache.run(self.store, authorized)

    def _cached(self, action):
        with self.store.lock():
            return self._cached_locked(action)

    def read(self, path=None, *, entry_id=None, view="current", version=None):
        if (path is None) == (entry_id is None) or view not in ("current", "historical"):
            raise InvalidInput("Choose one path or entry ID and a supported view")
        if path is not None and version is None and view == "current" and self.authorize is None:
            # Exact reads also serve as diagnostics when older bodies are damaged.
            with self.store.lock():
                _, snap = self.store.head_snapshot()
                self._bound(snap)
                asset = require_read(snap, self.actor, path)
                if snap.cognition and snap.cognition["schema"] == 2:
                    return self._cached_locked(lambda db, _: self._read_asset(asset, snap.version,
                        db.execute("SELECT body FROM assets WHERE path=?", (asset.path,)).fetchone()[0]))
                return self._read_asset(asset, snap.version, None if asset.is_attachment
                                        else self.store.document_bytes(asset).decode())
        if version is not None:
            valid_digest(version)
            if view != "historical":
                raise InvalidInput("Historical version requires the historical view")

        def read_at(db, snap):
            if version is not None and version != snap.version:
                if not cache.ancestor(db, version):
                    raise AccessDenied(cog.UNAVAILABLE)
                return self._historical_read(snap, path, entry_id, version, db)
            if path is not None:
                asset = require_read(snap, self.actor, path)
                body = db.execute("SELECT body FROM assets WHERE path=?", (asset.path,)).fetchone()[0]
                return self._read_asset(asset, snap.version, body)
            if self.actor.role == "worker":
                raise AccessDenied(cog.UNAVAILABLE)
            identifier = cache.resolve_id(db, entry_id)
            return self._entry_bundle(db, snap, identifier, view)
        return self._cached(read_at)

    @staticmethod
    def _read_asset(asset, version, text):
        return {"version": version, "path": asset.path, "sha256": asset.sha256,
                "role": asset.role, "scope": asset.scope, "authority": asset.authority,
                "source": asset.source, "text": text,
                **({"size": asset.size} if asset.is_attachment else {})}

    def _historical_read(self, now, path, entry_id, version, db):
        _, snap = self.store.load(version)
        if path is not None:
            require_read(now, self.actor, path)
            asset = require_read(snap, self.actor, path)
            return self._read_asset(asset, version, snap.documents.get(path))
        if self.actor.role == "worker":
            raise AccessDenied(cog.UNAVAILABLE)
        identifier = cache.resolve_id(db, entry_id)
        entries = (snap.cognition or {}).get("entries", {})
        links = (snap.cognition or {}).get("links", {})
        def historical(id_):
            row = entries.get(id_)
            if row is None:
                return None
            require_read(now, self.actor, row["path"])
            require_read(snap, self.actor, row["path"])
            return {**row, "id": id_, "short_id": id_[:8], "body": cog.fast_entry_body(snap.documents[row["path"]], id_)}
        return self._bundle(snap, identifier, "historical", historical,
                            [row for row in links.values() if row["source"]["id"] == identifier])

    def _entry_bundle(self, db, snap, identifier, view):
        def get(id_):
            row = db.execute("SELECT * FROM entries WHERE id=?", (id_,)).fetchone()
            return dict(row) if row is not None else None
        links = [{"id": row["id"], "source": {"id": row["source_id"], "rev": row["source_rev"]},
                  "target": {"id": row["target_id"], "rev": row["target_rev"]}, "kind": row["kind"]}
                 for row in db.execute("SELECT * FROM links WHERE source_id=? ORDER BY id", (identifier,))]
        return self._bundle(snap, identifier, view, get, links)

    def _bundle(self, snap, identifier, view, get, edges):
        if self.actor.role == "worker":
            raise AccessDenied(cog.UNAVAILABLE)
        row = get(identifier)
        if row is None or (view == "current" and row["status"] in cog.INACTIVE):
            raise AccessDenied(cog.UNAVAILABLE)
        require_read(snap, self.actor, row["path"])
        fields = ("id", "short_id", "path", "rev", "status", "title", "cue", "pinned", "body_sha256")
        def project(item, body=True):
            return {**{key: item.get(key) for key in fields},
                    **({"text": item["body"]} if body else {})}
        result = {**project(row), "version": snap.version, "view": view, "links": [], "omitted_links": 0}
        cited_refs = _entry_cited_refs(row, snap)
        if cited_refs:
            evidence = {"evidence_status": "authority_unavailable", "needs_reassessment": True,
                        "revoked_evidence": [], "pending_reassessment_revocations": []}
            result.update(evidence)
        visited = {identifier}
        if len(canonical_json(result)) > 65520:
            text = result["text"]
            low, high = 0, len(text)
            result["text_truncated"] = True
            while low < high:
                middle = (low + high + 1) // 2
                result["text"] = text[:middle]
                if len(canonical_json(result)) <= 65520:
                    low = middle
                else:
                    high = middle - 1
            result["text"] = text[:low]
        budget = 65536 - len(canonical_json(result))
        priorities = {"counterexample": 0, "qualifies": 1, "alternative": 2}
        for edge in sorted(edges, key=lambda edge: (priorities.get(edge["kind"], 3), edge["target"]["id"])):
            key = edge["target"]["id"]
            if key in visited or len(visited) >= 16:
                result["omitted_links"] += 1
                continue
            try:
                target = get(key)
                if target is None or target["status"] in cog.INACTIVE:
                    result["omitted_links"] += 1
                    continue
                require_read(snap, self.actor, target["path"])
            except AccessDenied:
                result["omitted_links"] += 1
                continue
            link = {"kind": edge["kind"], "target": edge["target"],
                    "entry": project(target, edge["kind"] in priorities)}
            size = len(canonical_json(link)) + 1
            if size > budget - 16:
                result["omitted_links"] += 1
                continue
            visited.add(key)
            result["links"].append(link)
            budget -= size
        if self.actor.role == "owner" and result.pop("text_truncated", False):
            result["text"] = row["body"]
        return result

    def search(self, query, *, scope="all", path_prefix=None, include_inactive=False, limit=10):
        checked_text(query, "query", 4000, allow_empty=True)
        if scope not in ("all", "entries", "prose") or type(include_inactive) is not bool or type(limit) is not int or not 1 <= limit <= 100:
            raise InvalidInput("Unsupported search options")
        if path_prefix is not None:
            checked_text(path_prefix, "path prefix", 4096)
        return self._cached(lambda db, snap: cache.search(
            db, self.actor, query, scope, path_prefix or "", include_inactive, limit, snap.version))

    def catalog(self, *, limit=120, include_inactive=False, offset=0):
        if type(limit) is not int or not 1 <= limit <= 1000 or type(include_inactive) is not bool or type(offset) is not int or not 0 <= offset <= 2**31 - 1:
            raise InvalidInput("Invalid catalog limit")
        def project(db, snap):
            if self.actor.role == "worker":
                return []
            return [dict(row) for row in db.execute("""
                SELECT id, short_id, path, rev, status, title, cue, pinned, created_order, created_at, updated_at
                FROM entries WHERE (? OR status NOT IN ('closed', 'suspended'))
                ORDER BY pinned DESC, updated_at DESC, created_order, id LIMIT ? OFFSET ?
                """, (include_inactive, limit, offset))]
        return self._cached(project)

    def health(self):
        return self._cached(lambda db, snap: {"ok": True, "version": snap.version, "readable": True})

    def lookup(self, key):
        checked_text(key, "idempotency key", 256)
        return self._cached(lambda db, snap: self._lookup(db, snap, key))

    def _lookup(self, db, snap, key):
        root = snap.cognition
        if self.actor.role == "worker":
            return {"state": "not_observed"}
        receipt = self._receipt_id(key)
        observation = db.execute("SELECT path, record_json FROM receipts WHERE id=?", (receipt,)).fetchone()
        if root is not None and len(key) <= 128:
            from .changes import operation_address
            lineage = db.execute("SELECT value FROM meta WHERE key='lineage'").fetchone()[0]
            legacy_id = operation_address({"lineage": lineage}, snap, self.actor, key)
            record = db.execute("""SELECT id, parent, record_json FROM operations
                                    WHERE principal=? AND key IN (?, ?)
                                    ORDER BY key=? DESC LIMIT 1""",
                                (self.actor.principal_id, key, legacy_id, key)).fetchone()
            if record is not None:
                if observation is not None:
                    raise Conflict("The key matches both a commit and a journal receipt")
                identifier = record["id"]
                row = decode_json(record["record_json"].encode())
                version = db.execute("SELECT version FROM ancestors WHERE parent=? AND op='commit_change'",
                                     (record["parent"],)).fetchone()[0]
                return {"state": "committed", "receipt": identifier, "version": version,
                        "targets": row["targets"], "notes": row.get("notes", [])}
        if observation is not None:
            asset = require_read(snap, self.actor, observation["path"])
            return {"state": "committed", "id": receipt, "version": snap.version, "path": asset.path,
                    "sha256": asset.sha256, "source": decode_json(observation["record_json"].encode())["source"]}
        return {"state": "not_observed"}

    def _receipt_id(self, key):
        return digest(canonical_json({"relationship": self.actor.relationship_id,
                                     "principal": self.actor.principal_id, "key": key}))

    def commit(self, key, items, *, on_commit=None):
        checked_text(key, "operation key", 128)
        if not isinstance(items, list) or not 1 <= len(items) <= 16:
            raise InvalidInput("Commit requires one to sixteen items")
        for item in items:
            cog.unified_item(item)
        payload = digest(canonical_json(items))
        with self.store.lock(exclusive=True):
            manifest, snap = self.store.head_snapshot()
            self._writer(snap)
            if self._receipt_id(key) in snap.receipts:
                raise Conflict("Operation key already belongs to a journal receipt")
            base = snap.cognition or cog.empty_root(cog.initial_binding(manifest["lineage"]))
            address = cog.operation_id(manifest["lineage"], self.actor.relationship_id, self.actor.principal_id, key)
            prior = base["operations"].get(address)
            reassessing = any(item.get("reassessed_revocations") for item in items)
            if prior is not None:
                if prior["payload_sha256"] != payload:
                    raise Conflict("Operation key has a different payload")
                committed = self._cached_locked(lambda db, latest: self._lookup(db, latest, key))
                return committed
            if reassessing:
                raise InvalidInput("Standalone stores cannot reassess external evidence")
            root = {"schema": 2, "runtime_binding": base["runtime_binding"],
                    **{name: self._editable_map(base[name]) for name in cog.MAPS}}
            now = utc_now()
            docs, targets, notes, pending, versions = {}, [], set(), {}, {}
            order = (self.store._read_cognition(manifest["cognition"]["sha256"])["counts"]["entries"]
                     if base["schema"] == 2 else len(base["entries"]))
            for item in items:
                if item["kind"] == "note":
                    self._note_item(snap, docs, notes, item)
            for index, item in enumerate(items):
                if item["kind"] == "entry":
                    identifier = (cog.allocate_entry(address, index) if item["op"] == "create"
                                  else self._write_id(item["entry_id"]))
                    target = self._entry_item(snap, base, root, docs, pending, item, identifier, now, order + 1,
                                              versions)
                    targets.append(target)
                    order += item["op"] == "create"
            if len({p["id"] for p in targets}) != len(targets):
                raise InvalidInput("An entry may be changed only once per commit")
            edited = {p["id"] for p in targets}
            for pin in targets:
                if any(dep["id"] in edited for dep in root["entries"][pin["id"]]["dependencies"]):
                    raise InvalidInput("A commit cannot change one of its own pinned dependencies")
            for path, blocks in pending.items():
                # Notes use the original file CAS. Apply each checked append
                # after the prose and entry revisions in the same transaction.
                docs[path] += append_separator(docs[path]) + "\n\n".join(blocks) + "\n"
            root["operations"][address] = {"parent": snap.version, "principal": self.actor.principal_id,
                                           "key": key, "payload_sha256": payload, "targets": targets,
                                           "notes": sorted(notes), "at": now}
            assets = dict(snap.assets)
            for path, text in docs.items():
                old = assets.get(path)
                assets[path] = self.store.put_document(path, text, scope=old.scope if old else None,
                                                       source=_source(self.actor))
            version = self.store.commit(manifest, snap.version, assets=assets, receipts=snap.receipts,
                revision={"op": "commit_change", "operation": address, "actor": _audit_actor(self.actor)},
                cognition=root, fast=True)
            if on_commit is not None:
                on_commit(version)
            return {"state": "committed", "receipt": address, "version": version,
                    "targets": targets, "notes": sorted(notes)}

    @staticmethod
    def _editable_map(mapping):
        if isinstance(mapping, cog.ShardMap):
            return cog.ShardMap(mapping.name, mapping.addresses, mapping.loader)
        return dict(mapping)

    def _write_id(self, prefix):
        if isinstance(prefix, str) and DIGEST_RE.fullmatch(prefix):
            return prefix
        return self._cached_locked(lambda db, latest: cache.resolve_id(db, prefix))

    def _mutable_doc(self, snap, docs, path, roles, *, allow_shared=False):
        path, role = classify_path(path)
        if role not in roles or path_layout(path) != layout_for_paths(snap.assets):
            raise ApprovalRequired("This asset is protected or outside the writable layout")
        asset = snap.assets.get(path)
        if asset is not None:
            require_read(snap, self.actor, path)
            if asset.scope == "shared" and not allow_shared:
                raise AccessDenied(cog.UNAVAILABLE)
        if path not in docs:
            docs[path] = self.store.document_bytes(asset).decode() if asset is not None else None
        return docs[path]

    def _note_item(self, snap, docs, notes, item):
        path, op = item["path"], item["op"]
        if path in notes:
            raise InvalidInput("A note may be changed only once per commit")
        before = self._mutable_doc(snap, docs, path, cog.NOTE_ROLES, allow_shared=self.actor.role == "owner")
        if op == "create_note":
            text = cog.create_note(before, item["text"])
        elif op == "append_note":
            text = cog.append_note(before, item["text"], item["expected_hash"])
        else:
            text = cog.patch_note(before, item["old_text"], item["new_text"], item["expected_hash"])
        notes.add(path)
        docs[path] = text

    def _entry_item(self, snap, base, root, docs, pending, item, identifier, now, order, versions):
        old = base["entries"].get(identifier)
        creating = item["op"] == "create"
        if creating and old is not None:
            raise IntegrityError("Entry allocation collision")
        if not creating and old is None:
            raise AccessDenied(cog.UNAVAILABLE)
        path = item["path"] if creating else old["path"]
        if item.get("path", path) != path:
            raise InvalidInput("Managed entries cannot move")
        before = self._mutable_doc(snap, docs, path, cog.MANAGED_ROLES)
        if old is not None and old["rev"] != item["base_rev"]:
            raise Conflict("Entry revision changed; read before revising")
        materials = list(old["materials"]) if old else []
        for ref in item.get("materials", []):
            if ref["kind"] == "host":
                raise InvalidInput("External host evidence is not available in standalone stores")
            self._check_material(snap, ref, versions)
            if ref not in materials:
                materials.append(ref)
        links = item.get("links", [])
        dependencies = list(old["dependencies"]) if old else []
        for pin in item.get("dependencies", []) + [link["target"] for link in links]:
            target = base["entries"].get(pin["id"])
            if target is None:
                raise AccessDenied(cog.UNAVAILABLE)
            require_read(snap, self.actor, target["path"])
            if target["rev"] != pin["rev"]:
                raise Conflict("Pinned dependency revision changed")
            if pin not in dependencies:
                dependencies.append(pin)
        rev = 1 if creating else old["rev"] + 1
        status = item.get("status", old["status"] if old else "tentative")
        if status == "answered" and not any(link["kind"] == "answer" for link in links):
            raise InvalidInput("An answered revision needs a fixed answer link")
        fields = {field: value for field in ("title", "cue", "pinned")
                  if (value := item.get(field, (old or {}).get(field)))}
        fields["origin"] = (old or {}).get("origin", "import" if old else
                                          "owner" if self.actor.role == "owner" else "conversation")
        if old:
            fields["created_at"] = old.get("created_at", old["at"])
        if not old or "created_order" in old:
            fields["created_order"] = (old or {}).get("created_order", order)
        body = item["body"]
        root["entries"][identifier] = {**fields, "path": path, "rev": rev, "status": status,
            "body_sha256": digest(body.encode()), "change": item.get("change", "create" if creating else "correction"),
            "reason": item["reason"], "at": now, "materials": materials, "dependencies": dependencies}
        pin = {"id": identifier, "rev": rev}
        for link in links:
            if link["target"]["id"] == identifier:
                raise InvalidInput("An entry cannot link to itself")
            edge = {**link, "source": pin, "at": now}
            root["links"][digest(canonical_json(edge))] = edge
        block = cog.wrap_entry(identifier, body)
        if old is not None:
            old_body = cog.fast_entry_body(before, identifier)
            if digest(old_body.encode()) != old["body_sha256"]:
                raise IntegrityError("Existing anchor differs from the entry")
            docs[path] = before.replace(cog.wrap_entry(identifier, old_body), block, 1)
        else:
            docs[path] = before or ""
            pending.setdefault(path, []).append(block)
        return pin

    def _check_material(self, snap, ref, versions=None):
        version = ref["version"]
        historical = versions.get(version) if versions is not None else None
        if historical is None:
            if not self._cached_locked(lambda db, latest: cache.ancestor(db, version)):
                raise AccessDenied(cog.UNAVAILABLE)
            _, historical = self.store.load(version)
            if versions is not None:
                versions[version] = historical
        if ref["kind"] == "asset":
            path = ref["path"]
        elif ref["kind"] == "entry":
            row = (historical.cognition or {}).get("entries", {}).get(ref["id"])
            if row is None or row["rev"] != ref["rev"]:
                raise AccessDenied(cog.UNAVAILABLE)
            path = row["path"]
        else:
            row = historical.receipts.get(ref["id"])
            if row is None:
                raise AccessDenied(cog.UNAVAILABLE)
            path = row["path"]
        for source in (snap, historical):
            if require_read(source, self.actor, path).role in NON_MATERIAL_ROLES:
                raise AccessDenied(cog.UNAVAILABLE)
        cog.verify_fixed_materials([ref], historical)

    def compile_turn(self, *, config=None, lineage, bound_version, local_date):
        config = catalog.CatalogConfig() if config is None else config
        valid_id(lineage, "lineage")
        valid_digest(bound_version, "bound version")
        binding = lineage, bound_version

        def dated(layers):
            return {**layers, "layer_c": f"{local_date} · HEAD {layers['head'][:8]} · 存格已绑定 · 会话活跃"}

        def compile_layers(db, snap):
            current = db.execute("SELECT value FROM meta WHERE key='lineage'").fetchone()[0]
            result = {"head": snap.version, "lineage": current, "layer_a": "", "layer_b": "",
                      "layer_c": "", "catalog_stats": {}, "binding_ok": False}
            if lineage != current or not cache.ancestor(db, bound_version):
                return result
            stamp = self.cache.state, snap.version, self.actor.role, config
            projection = self._turn_projection
            if projection is None or projection[0] != stamp:
                layer_a = catalog.foundation(snap, self.actor, lambda path: db.execute(
                    "SELECT body FROM assets WHERE path=?", (path,)).fetchone()[0])
                layer_b, stats = catalog.render_catalog(db, self.actor, config)
                sources = [{"path": asset.path, "sha256": asset.sha256, "source": asset.source,
                            "part": "static", "version": snap.version}
                           for asset in catalog.foundation_assets(snap, self.actor)]
                result.update(layer_a=layer_a, layer_b=layer_b, catalog_stats=stats, binding_ok=True, sources=sources)
            else:
                result = projection[3]
            self._turn_projection = stamp, binding, snap, result
            return dated(result)

        with self.store.lock():
            return self._cached_locked(compile_layers)

    def compile(self, query: str = "", *, mode: str = "full", explicit_paths=(), runtime=None,
                static_budget: int = 12000, dynamic_budget: int = 8000,
                presentation: str = "audit") -> dict[str, Any]:
        with self.store.lock():
            _, snap = self.store.current()
            self._bound(snap)
            self.store.history()
            return catalog.compile_context(snap, self.actor, query, mode=mode, explicit_paths=explicit_paths,
                                           runtime=runtime, static_budget=static_budget,
                                           dynamic_budget=dynamic_budget, presentation=presentation)

    def write_topic(self, path: str, text: str, *, expected_hash: str, why: str) -> dict[str, Any]:
        path, role = classify_path(path)
        if role not in _DIRECT_ROLES:
            raise ApprovalRequired("This asset is protected, identity-governed, or append-only")
        if expected_hash != "NEW":
            valid_digest(expected_hash, "expected_hash")
        checked_text(why, "why", 2000, allow_empty=role in NON_PASSIVE)
        with self.store.lock(exclusive=True):
            manifest, snap = self.store.current()
            self._writer(snap)
            if manifest.get("cognition", {}).get("format") != 2:
                self.store.history()
            if path_layout(path) != layout_for_paths(snap.assets):
                raise InvalidInput("Ordinary writes must use the current logical layout")
            layout_for_paths(snap.assets.keys() | {path})
            old = snap.assets.get(path)
            if self._managed(snap, path):
                if not old or text != snap.documents[path]:
                    self._legacy_target(snap, path)
            if (old.sha256 if old else "NEW") != expected_hash:
                raise Conflict("The asset changed or already exists; read before writing")
            if old:
                require_read(snap, self.actor, path)
                if old.scope == "shared" and self.actor.role != "owner":
                    raise AccessDenied("Shared topics require an owner-controlled revision")
                if text == snap.documents[path]:
                    return {"changed": False, "version": snap.version, "path": path, "sha256": old.sha256}
            self._legacy_writer(snap)
            new = self.store.put_document(path, text, scope=old.scope if old else None,
                                          source=_source(self.actor))
            if old and old.sha256 == new.sha256:
                return {"changed": False, "version": snap.version, "path": path, "sha256": old.sha256}
            assets = dict(snap.assets)
            assets[path] = new
            version = self.store.commit(manifest, snap.version, assets=assets, receipts=snap.receipts,
                revision={"op": "write_topic", "asset": path, "why": why, "actor": _audit_actor(self.actor)})
            return {"changed": True, "version": version, "path": path, "sha256": new.sha256}

    def remember(self, text: str, why: str, key: str, *, date: str | None = None) -> dict[str, Any]:
        text = checked_text(text, "observation", 30000)
        why = checked_text(why, "why", 2000)
        key = checked_text(key, "idempotency key", 256)
        if _RECEIPT_MARKER_RE.search(text) or _RECEIPT_MARKER_RE.search(why):
            raise InvalidInput("Observation contains a reserved journal marker")
        requested_day = canonical_day(date) if date is not None else None
        receipt_id = self._receipt_id(key)
        # Retries may occur in a later actual tool event after a lost response.
        # Bind the key to content, retain the first committed provenance, and do
        # not count a retry as a new independent observation.
        payload_hash = digest(canonical_json({"text": text, "why": why}))
        with self.store.lock(exclusive=True):
            manifest, snap = self.store.head_snapshot()
            self._legacy_writer(snap)
            source = _source(self.actor)
            if manifest.get("cognition", {}).get("format") != 2:
                self.store.history()
            prior = snap.receipts.get(receipt_id)
            if prior:
                require_read(snap, self.actor, prior["path"])
                # The receipt retains its original day after owner-reviewed
                # path migration, so compare the committed journal basename.
                if (prior["payload_hash"] != payload_hash
                        or requested_day and prior["path"].rsplit("/", 1)[1] != f"{requested_day}.md"):
                    raise Conflict("The idempotency key already belongs to a different observation")
                return {"id": receipt_id, "version": snap.version, "path": prior["path"],
                        "sha256": snap.assets[prior["path"]].sha256, "appended": False, "source": prior["source"]}
            if snap.cognition is not None and len(key) <= 128:
                from .changes import operation_address
                legacy_id = operation_address(manifest, snap, self.actor, key)
                unified_id = cog.operation_id(manifest["lineage"], snap.relationship_id, self.actor.principal_id, key)
                if unified_id in snap.cognition["operations"] or legacy_id in snap.cognition["operations"]:
                    raise Conflict("Journal key already belongs to a cognition or note commit")
            day = requested_day or datetime.now(timezone.utc).date().isoformat()
            journal_dir = LEGACY_JOURNAL_DIR if layout_for_paths(snap.assets) == "legacy" else NEW_JOURNAL_DIR
            path = f"{journal_dir}/{day}.md"
            old = snap.assets.get(path)
            if old:
                require_read(snap, self.actor, path)
            created = utc_now()
            # The marker is machine-generated. A user/agent may record interpretation, not manufacture provenance.
            block = (f"<!-- logos-receipt:{receipt_id} -->\n\n## {created}\n\n"
                     f"- **来源**: {json.dumps(source, ensure_ascii=False, sort_keys=True)}\n"
                     f"- **为何保留**: {json.dumps(why, ensure_ascii=False)}\n\n"
                     f"{text}\n\n<!-- logos-end:{receipt_id} -->\n")
            original = (self.store.document_bytes(old).decode() if old else f"# 日记 · {day}\n")
            # Preserve prior text byte-for-byte, including original line endings/trailing whitespace.
            combined = original + ("\n" if original.endswith("\n") else "\n\n") + block
            asset = self.store.put_document(path, combined, scope=old.scope if old else None, source=source)
            assets = dict(snap.assets)
            assets[path] = asset
            receipts = copy.deepcopy(snap.receipts)
            receipts[receipt_id] = {"path": path, "payload_hash": payload_hash, "entry_hash": digest(block.encode("utf-8")),
                                    "source": source, "created_at": created}
            if manifest.get("cognition", {}).get("format") == 2:
                receipts[receipt_id].update(principal=self.actor.principal_id, key=key)

            version = self.store.commit(manifest, snap.version, assets=assets, receipts=receipts,
                fast=True,
                revision={"op": "journal_append", "asset": path, "receipt_id": receipt_id,
                          "actor": _audit_actor(self.actor)})
            return {"id": receipt_id, "version": version, "path": path,
                    "sha256": asset.sha256, "appended": True, "source": source}

    def digest(self) -> dict[str, Any]:
        with self.store.lock():
            _, snap = self.store.current()
            self._bound(snap)
            active_conflicts = _declared_conflicts(snap, self.actor)
            allowed = visible_assets(snap, self.actor)
            receipts = []
            for identifier, row in sorted(snap.receipts.items(), key=lambda item: item[1]["created_at"], reverse=True):
                asset = allowed.get(row["path"])
                source = row["source"]
                if (not asset or not asset.auto_digest or source.get("kind") != "host_event"
                        or source.get("producer") == "review_execution"):
                    continue
                if source.get("archive_ref"):
                    continue
                receipts.append({"id": identifier, "path": row["path"], "source": source, "created_at": row["created_at"]})
        sessions = {(r["source"].get("host_kind", ""), r["source"]["session_id"]) for r in receipts}
        return {"version": snap.version, "candidate_receipts": receipts[:40],
                "omitted_receipts": max(0, len(receipts) - 40), "distinct_host_sessions": len(sessions),
                "conflicts": active_conflicts,
                "note": "候选回执只是可回查来源。阅读具体经历及反例，判断是否为真实跨情境变化；不同会话数量不是人格成长证明。不会自动修改人格。"}

    def _evidence(self, snap, evidence_refs: list[str], *, require_identity: bool) -> list[str]:
        if not isinstance(evidence_refs, list) or len(evidence_refs) > 64:
            raise InvalidInput("Evidence references must be a bounded list")
        allowed = visible_assets(snap, self.actor)
        result: list[str] = []
        archive_refs: list[str] = []
        sessions: set[tuple[str, str]] = set()
        events: set[str] = set()
        for identifier in evidence_refs:
            identifier = valid_digest(identifier, "evidence receipt")
            if identifier in result:
                continue
            row = snap.receipts.get(identifier)
            if row is None or row["path"] not in allowed:
                raise InvalidInput("Evidence receipt is not available in the current relationship")
            source = row["source"]
            if source.get("producer") == "review_execution":
                raise InvalidInput("Review execution logs cannot be used as primary experience evidence")
            if source["kind"] != "host_event" or not source.get("session_id") or not source.get("event_id"):
                raise InvalidInput("Identity evidence requires host-linked observation receipts")
            if ref := source.get("archive_ref"):
                archive_refs.append(ref)
            sessions.add((source.get("host_kind", ""), source["session_id"]))
            events.add(source["event_id"])
            result.append(identifier)
        if archive_refs:
            raise InvalidInput("Cannot validate external evidence in a standalone store")
        if require_identity and (len(sessions) < 3 or len(events) < 3):
            raise ApprovalRequired("Identity evolution needs observations from at least three distinct host sessions and events")
        return result

    def _proposal_file(self, identifier: str) -> dict[str, Any]:
        try:
            identifier = valid_digest(identifier, "proposal")
            raw = regular_bytes(self.store.proposal_path(identifier), _MAX_PROPOSAL)
        except OSError as exc:
            raise InvalidInput("Proposal is not available") from exc
        if digest(raw) != identifier:
            raise IntegrityError("Proposal content no longer matches its approval identifier")
        data = decode_json(raw)
        required = {"schema", "base_version", "relationship", "kind", "created_at", "proposer", "reason",
                    "evidence_refs", "counterexamples", "changes", "shared_readers", "rollback_source"}
        if not isinstance(data, dict) or set(data) != required or data["schema"] != 1:
            raise IntegrityError("Invalid proposal record")
        valid_digest(data["base_version"])
        if data["kind"] not in {"revision", "rollback", "sharing"} or not isinstance(data["changes"], list):
            raise IntegrityError("Invalid proposal kind or changes")
        return data

    def _make_proposal(self, snap, *, base_version: str, changes: list[dict[str, Any]], reason: str,
                       evidence_refs: list[str], counterexamples: list[str], kind: str = "revision",
                       shared_readers: list[str] | None = None, rollback_source: str | None = None) -> str:
        self._legacy_writer(snap)
        self.store.history()
        if base_version != snap.version:
            raise Conflict("Proposal base is not the current committed version")
        valid_digest(base_version)
        checked_text(reason, "revision reason", 2000)
        if not isinstance(changes, list) or len(changes) > 20 or (not changes and shared_readers is None):
            raise InvalidInput("A proposal must contain a bounded, non-empty change set")
        if not isinstance(counterexamples, list) or len(counterexamples) > 32:
            raise InvalidInput("Counterexamples must be a bounded list")
        counterexamples = [checked_text(v, "counterexample", 1500) for v in counterexamples]
        allowed = visible_assets(snap, self.actor)
        layout = layout_for_paths(snap.assets)
        normalized: list[dict[str, Any]] = []
        paths: set[str] = set()
        needs_identity = False
        for change in changes:
            if not isinstance(change, dict) or not {"path", "text"}.issubset(change) or set(change) - {"path", "text", "scope"}:
                raise InvalidInput("Proposal changes must contain a path and Markdown text")
            path, role = classify_path(change["path"])
            if path_layout(path) != layout:
                raise InvalidInput("Proposal changes must use the current logical layout")
            if path in paths or role == "journal" or role in REFERENCE_ROLES:
                raise InvalidInput("Proposal contains a duplicate, read-only, or append-only asset")
            paths.add(path)
            old = snap.assets.get(path)
            if old and path not in allowed:
                raise AccessDenied("Asset is not available to this caller")
            scope = old.scope if old else ("private" if role in NON_PASSIVE else "primary")
            if "scope" in change:
                self._owner(snap)
                scope = change["scope"]
            text = change["text"]
            if not isinstance(text, str):
                raise InvalidInput("Proposed Markdown must be text")
            new_hash = digest(text.encode("utf-8"))
            if old and old.sha256 == new_hash and old.scope == scope:
                continue
            self._legacy_target(snap, path)
            if role == "identity" and kind != "rollback":
                needs_identity = True
            # Persist proposed material only after scope and evidence requirements are checked below.
            normalized.append({"path": path, "text": text, "scope": scope, "base_hash": old.sha256 if old else "NEW"})
        layout_for_paths(snap.assets.keys() | paths)
        if not normalized and shared_readers is None:
            raise InvalidInput("Proposal contains no changes")
        refs = self._evidence(snap, evidence_refs, require_identity=needs_identity)
        if needs_identity and not counterexamples:
            raise ApprovalRequired("Identity changes require explicit counterexample review")
        if shared_readers is not None:
            self._owner(snap)
            if not isinstance(shared_readers, list) or len(shared_readers) > 128:
                raise InvalidInput("Invalid shared-reader list")
            shared_readers = sorted(set(valid_id(v, "shared reader") for v in shared_readers))
            if shared_readers == sorted(snap.shared_readers) and not normalized:
                raise InvalidInput("Shared reader grants are unchanged")
        stored = []
        for row in normalized:
            asset = self.store.put_document(row["path"], row["text"], scope=row["scope"], source=_source(self.actor))
            stored.append({"asset": asset.to_dict(), "base_hash": row["base_hash"]})
        data = {"schema": 1, "base_version": base_version, "relationship": snap.relationship_id,
                "kind": kind, "created_at": utc_now(), "proposer": _audit_actor(self.actor),
                "reason": reason, "evidence_refs": refs, "counterexamples": counterexamples,
                "changes": stored, "shared_readers": shared_readers, "rollback_source": rollback_source}
        raw = canonical_json(data)
        if len(raw) > _MAX_PROPOSAL:
            raise InvalidInput("Proposal exceeds the supported size")
        identifier = digest(raw)
        self._legacy_writer(snap)
        atomic_bytes(self.store.proposal_path(identifier), raw, immutable=True)
        return identifier

    def propose(self, *, base_version: str, changes: list[dict[str, Any]], reason: str,
                evidence_refs: list[str] | None = None, counterexamples: list[str] | None = None) -> dict[str, Any]:
        with self.store.lock(exclusive=True):
            _, snap = self.store.current()
            identifier = self._make_proposal(snap, base_version=base_version, changes=changes,
                reason=reason, evidence_refs=[] if evidence_refs is None else evidence_refs,
                counterexamples=[] if counterexamples is None else counterexamples)
        return self.review(identifier)

    def propose_sharing(self, *, base_version: str, readers: list[str], reason: str,
                        changes: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        with self.store.lock(exclusive=True):
            _, snap = self.store.current()
            self._owner(snap)
            identifier = self._make_proposal(snap, base_version=base_version,
                changes=changes or [], reason=reason, evidence_refs=[], counterexamples=[],
                kind="sharing", shared_readers=readers)
        return self.review(identifier)

    def propose_rollback(self, *, base_version: str, target_version: str, paths: list[str], reason: str) -> dict[str, Any]:
        with self.store.lock(exclusive=True):
            _, snap = self.store.current()
            self._owner(snap)
            target_version = valid_digest(target_version, "rollback target")
            if target_version not in self.store.history():
                raise InvalidInput("Rollback target is not part of the retained committed lineage")
            _, old = self.store.load(target_version)
            if layout_for_paths(old.assets) != layout_for_paths(snap.assets):
                raise InvalidInput("Selective rollback cannot cross a logical layout migration")
            if not isinstance(paths, list) or not paths:
                raise InvalidInput("Choose individual assets to restore; rollback never rewrites a whole relationship")
            changes = []
            for path in paths:
                path, role = classify_path(path)
                if role == "journal" or role in REFERENCE_ROLES or path not in old.assets or path not in snap.assets:
                    raise InvalidInput("Rollback may only restore an existing editable non-journal asset")
                changes.append({"path": path, "text": old.documents[path], "scope": old.assets[path].scope})
            identifier = self._make_proposal(snap, base_version=base_version, changes=changes,
                reason=reason, evidence_refs=[], counterexamples=[], kind="rollback", rollback_source=target_version)
        return self.review(identifier)

    def review(self, identifier: str) -> dict[str, Any]:
        with self.store.lock():
            manifest, current = self.store.current()
            self._bound(current)
            proposal = self._proposal_file(identifier)
            if proposal["relationship"] != current.relationship_id or (self.actor.role != "owner" and
                (self.actor.role != "primary" or proposal["proposer"]["principal_id"] != self.actor.principal_id)):
                raise AccessDenied("Proposal is not available to this caller")
            if current.schema == 2 and current.version != proposal["base_version"]:
                raise Conflict("Stale proposal requires independent review on a current base")
            _, original = self.store.load(proposal["base_version"])
            diffs = []
            allowed = visible_assets(current, self.actor)
            for change in proposal["changes"]:
                asset = Asset.from_dict(change["asset"])
                if asset.role in REFERENCE_ROLES or asset.append_only:
                    raise IntegrityError("Proposal references an asset not eligible for text revision")
                if asset.path in current.assets and asset.path not in allowed:
                    raise AccessDenied("Proposal is not available to this caller")
                self._legacy_target(current, asset.path)
                body = self.store.document_bytes(asset).decode("utf-8")
                before = original.documents.get(asset.path, "")
                diff = "".join(difflib.unified_diff(before.splitlines(keepends=True), body.splitlines(keepends=True),
                                fromfile=f"base/{asset.path}", tofile=f"proposal/{asset.path}"))
                diffs.append({"path": asset.path, "base_hash": change["base_hash"], "new_hash": asset.sha256,
                              "old_scope": original.assets[asset.path].scope if asset.path in original.assets else None,
                              "new_scope": asset.scope, "diff": diff})
            status = "pending" if current.version == proposal["base_version"] else "stale"
            committed_version = self._applied_version(identifier)
            if committed_version:
                status = "committed"
            return {"proposal_id": identifier, "base_version": proposal["base_version"], "current_version": current.version,
                    "status": status, "committed_version": committed_version, "kind": proposal["kind"], "reason": proposal["reason"],
                    "evidence_refs": proposal["evidence_refs"], "counterexamples": proposal["counterexamples"],
                    "changes": diffs, "shared_readers": proposal["shared_readers"], "rollback_source": proposal["rollback_source"],
                    "requires_owner_confirmation": True}

    def _applied_version(self, identifier: str) -> str | None:
        # Caller holds the lock. Older committed proposals remain committed, not stale.
        for version in self.store.history(verify_documents=False):
            if self.store.read_manifest(version)["revision"].get("proposal_id") == identifier:
                return version
        return None

    def apply(self, identifier: str, *, confirmation: str) -> dict[str, Any]:
        identifier = valid_digest(identifier, "proposal")
        if confirmation != identifier:
            raise ApprovalRequired("Confirm the exact reviewed proposal digest")
        with self.store.lock(exclusive=True):
            manifest, snap = self.store.current()
            self._owner(snap)
            self._legacy_writer(snap)
            proposal = self._proposal_file(identifier)
            committed_version = self._applied_version(identifier)
            if committed_version:
                return {"version": snap.version, "committed_version": committed_version,
                        "proposal_id": identifier, "changed": False}
            if proposal["base_version"] != snap.version or proposal["relationship"] != snap.relationship_id:
                raise Conflict("Proposal base changed; prepare a fresh proposal")
            self.store.history()
            assets = dict(snap.assets)
            layout = layout_for_paths(assets)
            requires_identity = False
            for change in proposal["changes"]:
                asset = Asset.from_dict(change["asset"])
                self._legacy_target(snap, asset.path)
                existing = assets.get(asset.path)
                if (path_layout(asset.path) != layout or asset.role in REFERENCE_ROLES or asset.append_only
                        or (existing.sha256 if existing else "NEW") != change["base_hash"]):
                    raise Conflict("Proposal no longer matches an eligible target asset")
                self.store.document_bytes(asset)
                if asset.role == "identity" and proposal["kind"] != "rollback":
                    requires_identity = True
                assets[asset.path] = asset
            self._evidence(snap, proposal["evidence_refs"], require_identity=requires_identity)
            if requires_identity and not proposal["counterexamples"]:
                raise ApprovalRequired("Counterexample review is required")
            if proposal["shared_readers"] is not None:
                manifest = copy.deepcopy(manifest)
                manifest["shared_readers"] = proposal["shared_readers"]
            # Approval and publication are one operator-controlled transaction, not a mutable approval flag.
            def recheck_approval():
                self._legacy_writer(snap)
                self._evidence(snap, proposal["evidence_refs"], require_identity=requires_identity)

            version = self.store.commit(manifest, snap.version, assets=assets, receipts=snap.receipts,
                before_publish=recheck_approval if snap.schema == 2 else None, fast=False,
                revision={"op": "owner_approved_revision", "proposal_id": identifier,
                          "approved_by": self.actor.principal_id, "approval_base": snap.version,
                          "reason": proposal["reason"], "proposer": proposal["proposer"],
                          "evidence_refs": proposal["evidence_refs"], "rollback_source": proposal["rollback_source"]})
            return {"version": version, "committed_version": version, "proposal_id": identifier, "changed": True}
