# SPDX-License-Identifier: MPL-2.0
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""LOGOS domain types. Caller identity and asset policy belong to the trusted host."""
from __future__ import annotations

import os
import re
import threading
import unicodedata
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from pathlib import PurePosixPath
from typing import Any, Mapping


class LogosError(Exception):
    code = "logos_error"


class InvalidInput(LogosError):
    code = "invalid_input"


class AccessDenied(LogosError):
    code = "access_denied"


class IntegrityError(LogosError):
    code = "integrity_error"


class Conflict(LogosError):
    code = "version_conflict"


class MaintenanceRequired(IntegrityError):
    code = "maintenance_required"


class ApprovalRequired(LogosError):
    code = "approval_required"


_LOCK_STATE = threading.local()
os.register_at_fork(after_in_child=lambda: _LOCK_STATE.__dict__.clear())


def lock_held(level: int, key: str) -> tuple[bool, bool]:
    held = False
    for hl, hk, exclusive in getattr(_LOCK_STATE, "stack", ()):
        if (hl, hk) == (level, key):
            if exclusive:
                return True, True
            held = True
    return held, False


@contextmanager
def track_lock(level: int, key: str, exclusive: bool):
    stack = getattr(_LOCK_STATE, "stack", None)
    if stack is None:
        stack = _LOCK_STATE.stack = []
    for hl, hk, held_ex in reversed(stack):
        if hl > level:
            raise IntegrityError(f"Global lock order violation: L{hl} -> L{level}")
        if (hl, hk) == (level, key) and exclusive and not held_ex:
            raise IntegrityError("Lock upgrade from shared to exclusive is forbidden")
    stack.append((level, key, exclusive))
    try:
        yield
    finally:
        stack.pop()


DIGEST_RE = re.compile(r"[0-9a-f]{64}\Z")
ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}\Z")
ROLES = frozenset({"anchor", "identity", "agreements", "core", "boundaries", "lexicon",
                   "judgment", "error_taxonomy", "topic", "journal", "void", "drafts",
                   "reference", "slot", "runtime", "attachment"})
SCOPES = frozenset({"primary", "private", "shared"})
PROTECTED = frozenset({"anchor", "agreements", "boundaries"})
# Keep the original private/leave-blank contract distinct from other assets
# that simply cannot participate in automatic recall or evolution.
NON_PASSIVE = frozenset({"void", "drafts"})
REFERENCE_ROLES = frozenset({"reference", "slot", "runtime", "attachment"})
NON_RECALL = NON_PASSIVE | REFERENCE_ROLES
# Explicitly read `reference` Markdown stays outside passive recall/digest, but
# may be cited as fixed provenance material. Private leave-blank, placeholder
# slots, runtime placeholders, and non-Markdown attachments remain excluded.
NON_MATERIAL_ROLES = NON_PASSIVE | {"slot", "runtime", "attachment"}
EMPTY_TEXT_ROLES = NON_PASSIVE | {"reference", "slot", "runtime"}
REQUIRED_PATHS = ("anchor.md", "identity.md", "agreements.md", "memory/core.md",
                  "memory/topics/禁区.md")
_LAYERED_FIXED = {
    "L0-存在/存在公理.md": "anchor",
    "L1-价值/核心原则.md": "anchor",
    "L1-价值/禁区.md": "boundaries",
    "L2-身份/身份卡.md": "identity",
    "L2-身份/个性倾向.md": "identity",
    "L2-身份/表达风格.md": "identity",
    "L3-认知与关系/共同约定.md": "agreements",
    "L3-认知与关系/常驻导览.md": "core",
}
LAYERED_REQUIRED_PATHS = tuple(_LAYERED_FIXED)
_LAYERED_FIXED.update({
    "L3-认知与关系/共同语汇.md": "lexicon",
    "L3-认知与关系/判断簿.md": "judgment",
    "L3-认知与关系/错因分类.md": "error_taxonomy",
    "L6-运行/当前状态.md": "runtime",
    "独立留白/无用角.md": "void",
    "独立留白/意图草稿箱.md": "drafts",
})
_LAYER_ROOTS = ("L0-存在", "L1-价值", "L2-身份", "L3-认知与关系", "L4-知识与能力",
                "L5-经历与证据", "L6-运行", "独立留白")
LEGACY_JOURNAL_DIR = "memory/journal"
OLD_JOURNAL_DIR = "L5-经历与证据/历史回顾/原有日记"
NEW_JOURNAL_DIR = "L5-经历与证据/新一代日记"
_MAX_LAYERED_PARTS = 8


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def valid_id(value: str, label: str = "id") -> str:
    if not isinstance(value, str) or not ID_RE.fullmatch(value):
        raise InvalidInput(f"{label} is not a supported stable identifier")
    return value


def valid_digest(value: str, label: str = "digest") -> str:
    if not isinstance(value, str) or not DIGEST_RE.fullmatch(value):
        raise InvalidInput(f"{label} must be a full SHA-256 digest")
    return value


def checked_text(value: Any, label: str, max_chars: int, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str) or len(value) > max_chars or (not allow_empty and not value.strip()):
        raise InvalidInput(f"{label} must be text within {max_chars} characters")
    if "\x00" in value:
        raise InvalidInput(f"{label} contains invalid characters")
    return value


def canonical_day(value: str) -> str:
    try:
        parsed = date.fromisoformat(value)
    except (ValueError, TypeError) as exc:
        raise InvalidInput("Date must be YYYY-MM-DD") from exc
    if parsed.isoformat() != value:
        raise InvalidInput("Date must be YYYY-MM-DD")
    return value


def _classify_layered(path: PurePosixPath) -> str:
    value, parts = path.as_posix(), path.parts
    if (len(parts) < 2 or len(parts) > _MAX_LAYERED_PARTS
            or any(p != p.strip() or p.endswith(".") or not p.isprintable() for p in parts)):
        raise InvalidInput("Unsupported layered asset path")
    if value in _LAYERED_FIXED:
        return _LAYERED_FIXED[value]
    root, suffix = parts[0], path.suffix
    if root == "L2-身份" and len(parts) >= 3:
        if suffix == ".md":
            return "slot" if path.name in {"配乐曲目.md", "新版文稿.md"} else "reference"
        if parts[1] in {"形象声线", "表达资料"} and suffix in {".mp3", ".jpg"}:
            return "attachment"
    elif root == "L3-认知与关系" and len(parts) == 2 and suffix == ".md":
        return "topic"
    elif root == "L4-知识与能力" and len(parts) >= 3 and suffix == ".md":
        if path.name in {"理论原案.md", "工程手册.md", "报告规范.md", "记忆模板.md", "项目档案.md", "工程沿革.md"}:
            return "reference"
        return "slot" if path.name in {"蒸馏原件.md", "蒸馏程序.md", "独特技能.md"} else "topic"
    elif root == "L5-经历与证据":
        # The journal subtrees are closed: a malformed date or another depth
        # cannot turn a day into an ordinary writable topic or reference.
        if parts[1] == "新一代日记":
            if len(parts) == 3 and suffix == ".md":
                if path.name == "日记簿.md":
                    return "slot"
                canonical_day(path.stem)
                return "journal"
        elif parts[:3] == ("L5-经历与证据", "历史回顾", "原有日记"):
            if len(parts) == 4 and suffix == ".md":
                canonical_day(path.stem)
                return "journal"
        elif suffix == ".md":
            return "reference"
        elif len(parts) >= 3 and parts[1] == "观察与证据" and suffix == ".jsonl":
            return "attachment"
    raise InvalidInput("Path is not a supported layered LOGOS asset")


def _classify_path(value: str) -> tuple[str, str]:
    """Return layout and a path-derived role. No caller-supplied classification."""
    if not isinstance(value, str) or not value or len(value) > 300 or "\\" in value or "\x00" in value:
        raise InvalidInput("Unsupported managed asset path")
    path = PurePosixPath(value)
    parts = path.parts
    if not parts or path.is_absolute() or path.as_posix() != value or any(p in {".", ".."} or p.startswith(".") for p in parts):
        raise InvalidInput("Unsupported managed asset path")
    if parts[0] in _LAYER_ROOTS:
        return "layered", _classify_layered(path)
    if value in {"anchor.md", "identity.md", "agreements.md"}:
        return "legacy", path.stem
    if value == "memory/core.md":
        return "legacy", "core"
    if len(parts) == 3 and parts[:2] == ("memory", "journal") and path.suffix == ".md":
        canonical_day(path.stem)
        return "legacy", "journal"
    if len(parts) == 3 and parts[:2] == ("memory", "topics") and path.suffix == ".md":
        if not path.stem or any(ord(c) < 32 for c in path.name):
            raise InvalidInput("Unsupported managed Markdown filename")
        special = {
            "禁区": "boundaries", "boundaries": "boundaries",
            "共同语汇表": "lexicon", "shared_lexicon": "lexicon",
            "判断簿": "judgment", "judgment_book": "judgment",
            "错因分类学": "error_taxonomy", "error_taxonomy": "error_taxonomy",
            "无用角": "void", "the_void": "void", "void": "void",
            "意图草稿箱": "drafts", "intent_drafts": "drafts",
        }
        return "legacy", special.get(path.stem, "topic")
    raise InvalidInput("Path is not a supported LOGOS asset")


def classify_path(value: str) -> tuple[str, str]:
    """Return canonical logical path and its fixed role in either layout."""
    return value, _classify_path(value)[1]


def path_layout(path: str) -> str:
    """Validate a single asset path, returning legacy or layered."""
    return _classify_path(path)[0]


def layout_for_paths(paths) -> str:
    """Validate the complete logical tree and its required paths; never mix layouts."""
    if isinstance(paths, (str, bytes)):
        raise InvalidInput("Asset paths must be a collection of logical paths")
    try:
        paths = list(paths)
    except TypeError as exc:
        raise InvalidInput("Asset paths must be a collection of logical paths") from exc
    names: set[str] = set()
    layouts: set[str] = set()
    portable_components: dict[str, str] = {}
    directories: set[str] = set()
    for path in paths:
        layouts.add(path_layout(path))
        if path in names:
            raise InvalidInput("Duplicate logical asset path")
        names.add(path)
        parts = PurePosixPath(path).parts
        # Check each prefix, not just full filenames: nested paths must also
        # survive export onto common case-insensitive Unicode filesystems.
        for i in range(1, len(parts) + 1):
            prefix = "/".join(parts[:i])
            key = unicodedata.normalize("NFC", prefix).casefold()
            if key in portable_components and portable_components[key] != prefix:
                raise InvalidInput("Asset paths collide on common case-insensitive Unicode filesystems")
            portable_components[key] = prefix
            if i < len(parts):
                directories.add(prefix)
    if names & directories:
        raise InvalidInput("An asset path also names a logical directory")
    if len(layouts) != 1:
        raise InvalidInput("An Exiform version must use exactly one logical layout")
    layout = layouts.pop()
    required = REQUIRED_PATHS if layout == "legacy" else LAYERED_REQUIRED_PATHS
    if not set(required).issubset(names):
        raise InvalidInput("Required Exiform assets are missing")
    return layout


def historical_journal(path: str) -> bool:
    return path.startswith(OLD_JOURNAL_DIR + "/") and classify_path(path)[1] == "journal"


@dataclass(frozen=True)
class Actor:
    """Trusted caller binding; no model-facing operation accepts these fields."""
    role: str
    principal_id: str
    relationship_id: str
    session_id: str | None = None
    event_id: str | None = None
    model_id: str | None = None
    host_verified: bool = False

    def source(self) -> dict[str, Any]:
        # A host event is evidence of provenance, not of the truth of the model's interpretation.
        return {
            "kind": ("host_event" if self.host_verified and self.session_id and self.event_id
                     else "operator" if self.role == "owner" else "unverified"),
            "session_id": self.session_id,
            "event_id": self.event_id,
            "model_id": self.model_id,
        }


@dataclass(frozen=True)
class Asset:
    path: str
    sha256: str
    size: int
    role: str
    scope: str = "primary"
    source: dict[str, Any] = field(default_factory=dict)

    @property
    def is_attachment(self) -> bool:
        return self.role == "attachment"

    @property
    def tier(self) -> str:
        root = self.path.split("/", 1)[0]
        if root in _LAYER_ROOTS:
            return root if root == "独立留白" else root[:2]
        if self.role in {"anchor", "boundaries"}:
            return "L1"
        if self.role == "identity":
            return "L2"
        return "L3"

    @property
    def protected(self) -> bool:
        return self.role in PROTECTED

    @property
    def append_only(self) -> bool:
        return self.role == "journal"

    @property
    def auto_recall(self) -> bool:
        return self.role not in NON_RECALL

    @property
    def auto_digest(self) -> bool:
        return self.role not in NON_RECALL | {"anchor", "boundaries", "identity", "core", "agreements"}

    @property
    def authority(self) -> str:
        return {"anchor": "persona_anchor", "boundaries": "persona_anchor",
                "identity": "identity", "agreements": "shared_commitment",
                "judgment": "judgment", "drafts": "draft"}.get(self.role, "historical_context")

    def to_dict(self) -> dict[str, Any]:
        return {"path": self.path, "sha256": self.sha256, "size": self.size,
                "role": self.role, "scope": self.scope, "source": self.source}

    @classmethod
    def from_dict(cls, item: dict[str, Any]) -> Asset:
        if not isinstance(item, dict) or set(item) != {"path", "sha256", "size", "role", "scope", "source"}:
            raise InvalidInput("Invalid asset metadata")
        path, role = classify_path(item["path"])
        if item["role"] != role or item["scope"] not in SCOPES:
            raise InvalidInput("Invalid asset classification")
        if item["scope"] == "shared" and role not in {"topic", "error_taxonomy"}:
            raise InvalidInput("Only explicitly shared ordinary topics may have shared scope")
        if role in NON_PASSIVE and item["scope"] != "private":
            raise InvalidInput("Non-passive assets must remain private")
        if type(item["size"]) is not int or item["size"] < 0 or not isinstance(item["source"], dict):
            raise InvalidInput("Invalid asset size or source")
        return cls(path, valid_digest(item["sha256"]), item["size"], role, item["scope"], item["source"])


@dataclass(frozen=True)
class Snapshot:
    version: str
    persona_id: str
    relationship_id: str
    owner_id: str
    primary_id: str
    shared_readers: tuple[str, ...]
    assets: dict[str, Asset]
    documents: Mapping[str, str]
    receipts: dict[str, dict[str, Any]] = field(default_factory=dict)
    schema: int = 1
    cognition: dict[str, Any] | None = None
    # In-memory lexical projection only. Mixed assets quote an earlier immutable object.
    lexical_versions: dict[str, str] | None = None


def require_binding(snapshot: Snapshot, actor: Actor) -> None:
    if actor.relationship_id != snapshot.relationship_id:
        raise AccessDenied("Caller is not bound to this relationship")
    if actor.role == "owner" and actor.principal_id == snapshot.owner_id:
        return
    if actor.role == "primary" and actor.principal_id == snapshot.primary_id:
        return
    if actor.role == "worker" and actor.principal_id in snapshot.shared_readers:
        return
    raise AccessDenied("Caller has no grant for this relationship")


def visible_assets(snapshot: Snapshot, actor: Actor) -> dict[str, Asset]:
    require_binding(snapshot, actor)
    if actor.role in {"owner", "primary"}:
        return dict(snapshot.assets)
    return {p: a for p, a in snapshot.assets.items() if a.scope == "shared"}


def require_read(snapshot: Snapshot, actor: Actor, path: str) -> Asset:
    path, _ = classify_path(path)
    visible = visible_assets(snapshot, actor)
    if path not in visible:
        # Same error for unknown and inaccessible paths.
        raise AccessDenied("Asset is not available to this caller")
    return visible[path]
