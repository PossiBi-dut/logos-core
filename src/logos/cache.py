# SPDX-License-Identifier: MPL-2.0
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Disposable SQLite projection of the verified, content-addressed store."""
from __future__ import annotations

import fcntl
import os
import re
import sqlite3
import stat
import tempfile
import threading
from contextlib import contextmanager, nullcontext
from pathlib import Path

from . import cognition
from .models import Conflict, IntegrityError, InvalidInput, NON_RECALL
from .store import canonical_json, fsync_dir

SCHEMA = "2"
_SCHEMA = """
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE ancestors(version TEXT PRIMARY KEY, parent TEXT, op TEXT, seq INTEGER);
CREATE INDEX ancestor_parent ON ancestors(parent);
CREATE TABLE assets(path TEXT PRIMARY KEY, role TEXT, scope TEXT, sha256 TEXT,
                    size INTEGER, is_attachment INTEGER, body TEXT);
CREATE TABLE entries(id TEXT PRIMARY KEY, short_id TEXT NOT NULL, path TEXT NOT NULL,
    rev INTEGER NOT NULL, status TEXT NOT NULL, title TEXT NOT NULL, cue TEXT NOT NULL, body TEXT NOT NULL,
    body_sha256 TEXT NOT NULL, pinned INTEGER NOT NULL, created_order INTEGER NOT NULL,
    created_at TEXT NOT NULL, updated_at TEXT NOT NULL, meta_json TEXT NOT NULL);
CREATE INDEX entry_order ON entries(status, pinned DESC, updated_at DESC, created_order ASC, id ASC);
CREATE INDEX entry_short ON entries(short_id);
CREATE INDEX entry_path ON entries(path);
CREATE TABLE links(id TEXT PRIMARY KEY, source_id TEXT NOT NULL, source_rev INTEGER NOT NULL,
    target_id TEXT NOT NULL, target_rev INTEGER NOT NULL, kind TEXT NOT NULL);
CREATE INDEX link_source ON links(source_id, kind);
CREATE INDEX link_target ON links(target_id, kind);
CREATE TABLE relation_counts(source_id TEXT PRIMARY KEY, counterexample INTEGER, qualifies INTEGER, alternative INTEGER);
CREATE TABLE operations(id TEXT PRIMARY KEY, principal TEXT NOT NULL, key TEXT NOT NULL,
    parent TEXT NOT NULL, created_at TEXT NOT NULL, record_json TEXT NOT NULL, UNIQUE(principal, key));
CREATE TABLE receipts(id TEXT PRIMARY KEY, principal TEXT, key TEXT, path TEXT NOT NULL,
    day TEXT, session_id TEXT, event_id TEXT, record_json TEXT NOT NULL);
CREATE INDEX receipt_key ON receipts(principal, key);
CREATE VIRTUAL TABLE search_fts USING fts5(tokens, kind UNINDEXED, ref UNINDEXED, tokenize='unicode61');
CREATE TABLE matches(kind TEXT, ref TEXT, rowid INTEGER, excerpt TEXT, PRIMARY KEY(kind, ref, rowid));
CREATE UNIQUE INDEX match_rowid ON matches(rowid);
"""
_WORDS = re.compile(r"[a-zA-Z0-9]+|[\u3400-\u9fff\U00020000-\U000323af]+")
_PREFIX = re.compile(r"[0-9a-f]{8,64}")


def _tokens(text, *, query=False):
    for word in _WORDS.findall(text):
        if word.isascii():
            yield word.lower()
        elif query and len(word) > 1:
            yield from (word[i:i+2] for i in range(len(word) - 1))
        else:
            yield from word
            yield from (word[i:i+2] for i in range(len(word) - 1))


def _label(body, limit, *, sentence=False):
    for line in body.splitlines():
        label = line.strip().lstrip("#").strip()
        if sentence:
            label = re.split(r"[。！？!?]|\.\s", label, maxsplit=1)[0]
        if label:
            label = cognition.UNSAFE_LABEL.split(label, maxsplit=1)[0].strip()[:limit]
            if label:
                return label
    return ""


def _json(row):
    return canonical_json(row).decode().rstrip("\n")


def ancestor(db, version):
    return db.execute("SELECT 1 FROM ancestors WHERE version=?", (version,)).fetchone() is not None


class AmbiguousEntryId(Conflict):
    code = "ambiguous_entry_id"

    def __init__(self, candidates):
        super().__init__("ambiguous_entry_id")
        self.candidates = candidates


def resolve_id(db, prefix):
    if not isinstance(prefix, str) or not _PREFIX.fullmatch(prefix):
        raise InvalidInput("Use an entry ID or hexadecimal prefix of at least eight characters")
    if len(prefix) == 64:
        return prefix
    rows = db.execute("SELECT id FROM entries WHERE id BETWEEN ? AND ? ORDER BY id",
                      (prefix, prefix + "f" * (64 - len(prefix)))).fetchall()
    if len(rows) > 1:
        raise AmbiguousEntryId([row[0] for row in rows])
    return rows[0][0] if rows else prefix


class ReadCache:
    def __init__(self, store, path=None):
        path = Path(path).expanduser().absolute() if path is not None else None
        if path is not None:
            actual = path.resolve()
            if actual == store.root or store.root in actual.parents or store.root in path.parents:
                raise InvalidInput("Read cache must be outside the store")
        self.path = path
        self.state = None
        self.database = None
        self.file = None
        self.lock = threading.RLock()

    def __del__(self):
        if getattr(self, "database", None) is not None:
            self.close()

    def close(self):
        if self.database is not None:
            self.database.close()
            self.database = None

    @staticmethod
    def _identity(path):
        st = path.stat()
        return st.st_dev, st.st_ino

    @contextmanager
    def _disk_lock(self):
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if (self.path.parent.resolve() != self.path.parent
                or self.path.parent.stat().st_uid != os.getuid()
                or self.path.parent.stat().st_mode & 0o077):
            raise IntegrityError("Cache directory must be private and local")
        lock = self.path.with_suffix(self.path.suffix + ".lock")
        fd = os.open(lock, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid():
                raise IntegrityError("Invalid cache lock")
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)

    @staticmethod
    def _connect(path):
        db = sqlite3.connect(path if path is not None else ":memory:", check_same_thread=False)
        try:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=NORMAL")
            db.execute("PRAGMA foreign_keys=ON")
        except sqlite3.DatabaseError:
            db.close()
            raise
        return db

    def _validate_files(self):
        for suffix in ("", "-wal", "-shm"):
            path = Path(str(self.path) + suffix)
            try:
                info = path.lstat()
            except FileNotFoundError:
                continue
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid()
                    or info.st_mode & 0o077):
                raise IntegrityError("Cache files must be private regular files")

    def _unlink(self):
        self.close()
        if self.path is not None:
            self._validate_files()
            for suffix in ("-wal", "-shm", ""):
                Path(str(self.path) + suffix).unlink(missing_ok=True)
            fsync_dir(self.path.parent)

    def discard(self):
        with self.lock:
            if self.path is None or not self.path.parent.exists():
                self.close()
            else:
                with self._disk_lock():
                    self._unlink()

    def run(self, store, action):
        """Caller holds a store lock through synchronization and the query."""
        with self.lock, self._disk_lock() if self.path is not None else nullcontext():
            identity = self._identity(store.state)
            reset = self.state is not None and identity != self.state
            self.state = identity
            if reset:
                self._unlink()
            head = store.head_id()
            try:
                db = self._open(store, head)
                db = self._sync(db, store, head)
                return action(db, head)
            except sqlite3.DatabaseError:
                self._unlink()
                db = self._rebuild(store, head)
                return action(db, head)

    def _open(self, store, head):
        if self.path is not None:
            self._validate_files()
            if not self.path.exists():
                self._unlink()
            elif self.path.stat().st_size < 100:
                raise sqlite3.DatabaseError("Read cache file was truncated")
            elif self.database is not None and self.file != self._identity(self.path):
                self.close()
        if self.database is None:
            if self.path is None or not self.path.exists():
                return self._rebuild(store, head)
            self.database = self._connect(self.path)
            self.file = self._identity(self.path)
            if self.database.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                raise sqlite3.DatabaseError("Read cache integrity check failed")
        return self.database

    def _sync(self, db, store, head):
        meta = dict(db.execute("SELECT key, value FROM meta"))
        if meta.get("cache_schema") != SCHEMA:
            raise sqlite3.DatabaseError("Unsupported read cache schema")
        cached = meta.get("head_sha")
        if cached == head:
            return db
        tip, edges = head, []
        for _ in range(32):
            child = store._read_manifest_local(tip)
            parent = child["parent"]
            if parent is None or child["lineage"] != meta.get("lineage") or child["revision"]["op"] in {
                "enable_cognition", "layered_baseline_migration", "privacy_rebaseline"
            }:
                break
            edges.append((tip, child))
            if parent == cached:
                with db:
                    previous = store._read_manifest_local(cached)
                    for version, current in reversed(edges):
                        self._delta(db, store, version, previous, current)
                        previous = current
                return db
            tip = parent
        self._unlink()
        return self._rebuild(store, head)

    def _rebuild(self, store, head):
        from .models import layout_for_paths
        versions = store.history(verify_documents=False)
        manifest, snap = store._load_local(head)
        temporary = None
        if self.path is not None:
            fd, name = tempfile.mkstemp(prefix=".cache-", dir=self.path.parent)
            os.close(fd)
            temporary = Path(name)
        db = self._connect(temporary)
        try:
            db.executescript(_SCHEMA)
            with db:
                for seq, version in enumerate(reversed(versions)):
                    m = store.read_manifest(version)
                    db.execute("INSERT INTO ancestors VALUES (?, ?, ?, ?)",
                               (version, m["parent"], m["revision"]["op"], seq))
                for path, asset in snap.assets.items():
                    self._asset(db, path, asset, snap.documents.get(path))
                if snap.cognition is not None:
                    bodies = {identifier: body for path, text in snap.documents.items()
                              if snap.assets[path].role not in NON_RECALL for identifier, body in cognition._spans(text)}
                    for identifier, row in snap.cognition["entries"].items():
                        self._entry(db, identifier, row, bodies.get(identifier), snap.assets[row["path"]])
                    self._short_ids(db, {identifier[:8] for identifier in bodies})
                    for identifier, row in snap.cognition["links"].items():
                        self._link(db, identifier, row)
                    self._relation_counts(db, (row[0] for row in db.execute(
                        "SELECT DISTINCT source_id FROM links")))
                    for identifier, row in snap.cognition["operations"].items():
                        self._operation(db, identifier, row)
                for identifier, row in snap.receipts.items():
                    self._receipt(db, identifier, row)
                self._meta(db, head, manifest, layout_for_paths(manifest["assets"]))
            if temporary is not None:
                db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                db.close()
                os.replace(temporary, self.path)
                fsync_dir(self.path.parent)
                db = self._connect(self.path)
                self.file = self._identity(self.path)
            self.database = db
            return db
        except BaseException:
            db.close()
            raise
        finally:
            if temporary is not None:
                for suffix in ("", "-wal", "-shm"):
                    Path(str(temporary) + suffix).unlink(missing_ok=True)

    @staticmethod
    def _meta(db, version, manifest, layout):
        values = {"cache_schema": SCHEMA, "head_sha": version, "lineage": manifest["lineage"],
                  "store_schema": manifest["schema"], "cognition_schema": manifest.get("cognition", {}).get("format", 0),
                  "layout": layout}
        db.executemany("INSERT OR REPLACE INTO meta VALUES (?, ?)", values.items())

    def _delta(self, db, store, version, parent, child):
        from .models import Asset, layout_for_paths
        parent_version = child["parent"]
        paths = store.check_increment(child, parent, parent_version, ancestor=lambda v: ancestor(db, v))
        docs = {}
        current = previous = None
        if child["schema"] == 2 and child["cognition"] != parent.get("cognition"):
            current = store._get_cognition(child)
            previous = (store._get_cognition(parent) if parent["schema"] == 2
                        else cognition.empty_root(current["runtime_binding"]))
        keep_prose = set()
        prefixes = set()
        if current is not None:
            _, entries = cognition.changed(previous["entries"], current["entries"])
            _, links = cognition.changed(previous["links"], current["links"])
            _, operations = cognition.changed(previous["operations"], current["operations"])
            notes = {path for row in operations.values() for path in row.get("notes", ())}
            keep_prose = {r["path"] for r in entries.values()} - notes
            for key, row in entries.items():
                path = row["path"]
                asset = Asset.from_dict(child["assets"][path])
                if path not in docs:
                    docs[path] = store.document_bytes(asset).decode()
                self._entry(db, key, row, cognition.fast_entry_body(docs[path], key), asset)
                prefixes.add(key[:8])
            affected = {row["source"]["id"] for row in links.values()}
            for target, row in entries.items():
                old = previous["entries"].get(target)
                if old is None or (old["status"] in cognition.INACTIVE) != (row["status"] in cognition.INACTIVE):
                    affected.update(source for source, in db.execute(
                        "SELECT DISTINCT source_id FROM links WHERE target_id=?", (target,)))
            for key, row in links.items():
                self._link(db, key, row)
            self._relation_counts(db, affected)
            for key, row in operations.items():
                self._operation(db, key, row)
            self._short_ids(db, prefixes)
        for path in paths:
            row = child["assets"].get(path)
            asset = Asset.from_dict(row) if row else None
            if asset is not None and not asset.is_attachment and path not in docs:
                docs[path] = store.document_bytes(asset).decode()
            self._asset(db, path, asset, docs.get(path), keep_prose=path in keep_prose)
        for key in parent["receipts"].keys() - child["receipts"].keys():
            db.execute("DELETE FROM receipts WHERE id=?", (key,))
        for key, row in child["receipts"].items():
            if row != parent["receipts"].get(key):
                self._receipt(db, key, row)
        db.execute("INSERT INTO ancestors VALUES (?, ?, ?, (SELECT seq+1 FROM ancestors WHERE version=?))",
                   (version, parent_version, child["revision"]["op"], parent_version))
        self._meta(db, version, child, layout_for_paths(child["assets"]))

    @staticmethod
    def _remove_matches(db, kind, ref):
        db.execute("DELETE FROM search_fts WHERE rowid IN (SELECT rowid FROM matches WHERE kind=? AND ref=?)",
                   (kind, ref))
        db.execute("DELETE FROM matches WHERE kind=? AND ref=?", (kind, ref))

    @staticmethod
    def _match(db, kind, ref, text, excerpt):
        tokens = " ".join(_tokens(text))
        if tokens:
            cursor = db.execute("INSERT INTO search_fts VALUES (?, ?, ?)", (tokens, kind, ref))
            db.execute("INSERT INTO matches VALUES (?, ?, ?, ?)", (kind, ref, cursor.lastrowid, excerpt[:600]))

    def _asset(self, db, path, asset, body, *, keep_prose=False):
        if not keep_prose:
            self._remove_matches(db, "prose", path)
        if asset is None:
            db.execute("DELETE FROM assets WHERE path=?", (path,))
            return
        db.execute("INSERT OR REPLACE INTO assets VALUES (?, ?, ?, ?, ?, ?, ?)",
                   (path, asset.role, asset.scope, asset.sha256, asset.size, asset.is_attachment, body))
        if not keep_prose and body and asset.role not in NON_RECALL:
            for section in re.split(r"(?m)(?=^#{1,6} )", cognition.prose(body)):
                if section.strip():
                    self._match(db, "prose", path, path + " " + section, section.strip())

    def _entry(self, db, identifier, row, body, asset):
        self._remove_matches(db, "entry", identifier)
        if asset.role in NON_RECALL:
            db.execute("DELETE FROM entries WHERE id=?", (identifier,))
            return
        if body is None:
            raise IntegrityError("Missing entry body during cache indexing")
        title = row.get("title") or _label(body, 48)
        cue = row.get("cue") or _label(body, 96, sentence=True)
        db.execute("INSERT OR REPLACE INTO entries VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                   (identifier, identifier[:8], row["path"], row["rev"], row["status"], title, cue, body,
                    row["body_sha256"], row.get("pinned", False), row.get("created_order", 0),
                    row.get("created_at", row["at"]), row.get("updated_at", row["at"]), _json(row)))
        self._match(db, "entry", identifier, f"{title} {cue} {body}", body)

    @staticmethod
    def _short_ids(db, prefixes):
        for prefix in prefixes:
            ids = [row[0] for row in db.execute("SELECT id FROM entries WHERE id BETWEEN ? AND ? ORDER BY id",
                                                (prefix, prefix + "f" * 56))]
            if len(ids) < 2:
                continue
            for i, identifier in enumerate(ids):
                neighbours = ids[max(0, i-1):i] + ids[i+1:i+2]
                size = max(10, 1 + max(len(os.path.commonprefix([identifier, other])) for other in neighbours))
                db.execute("UPDATE entries SET short_id=? WHERE id=?", (identifier[:size], identifier))

    @staticmethod
    def _link(db, identifier, row):
        db.execute("INSERT INTO links VALUES (?, ?, ?, ?, ?, ?)",
                   (identifier, row["source"]["id"], row["source"]["rev"], row["target"]["id"],
                    row["target"]["rev"], row["kind"]))

    @staticmethod
    def _relation_counts(db, sources):
        db.executemany("""
            INSERT OR REPLACE INTO relation_counts
            SELECT ?, count(*) FILTER (WHERE l.kind='counterexample'),
                      count(*) FILTER (WHERE l.kind='qualifies'),
                      count(*) FILTER (WHERE l.kind='alternative')
            FROM links l JOIN entries e ON e.id=l.target_id
            WHERE l.source_id=? AND e.status NOT IN ('closed', 'suspended')
            """, ((source, source) for source in sources))

    @staticmethod
    def _operation(db, identifier, row):
        db.execute("INSERT INTO operations VALUES (?, ?, ?, ?, ?, ?)",
                   (identifier, row["principal"], row.get("key", identifier), row["parent"], row["at"], _json(row)))

    @staticmethod
    def _receipt(db, identifier, row):
        source = row["source"]
        db.execute("INSERT OR REPLACE INTO receipts VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                   (identifier, row.get("principal"), row.get("key"), row["path"], Path(row["path"]).stem,
                    source.get("session_id"), source.get("event_id"), _json(row)))


def search(db, actor, query, scope, path_prefix, include_inactive, limit, version):
    tokens = list(dict.fromkeys(_tokens(query, query=True)))
    if not tokens:
        return []
    match = " AND ".join(f'"{token}"' for token in tokens)
    cursor = db.execute("""
        SELECT f.kind, f.ref, a.path, a.sha256, a.role, a.scope, m.excerpt, e.title, e.cue,
               e.status, e.rev, e.short_id, bm25(search_fts) AS rank
        FROM search_fts f JOIN matches m ON m.rowid=f.rowid
        LEFT JOIN entries e ON f.kind='entry' AND e.id=f.ref
        JOIN assets a ON a.path=coalesce(e.path, f.ref)
        WHERE search_fts MATCH ? AND (? OR a.scope='shared')
              AND (?='all' OR f.kind=?)
              AND (? OR e.status IS NULL OR e.status NOT IN ('closed', 'suspended'))
              AND substr(a.path, 1, length(?))=?
        ORDER BY rank, a.path, f.ref, f.rowid LIMIT ?
        """, (match, actor.role != "worker", scope, "entry" if scope == "entries" else "prose",
                include_inactive, path_prefix, path_prefix, limit))
    return [{**dict(row), "version": version} for row in cursor]
