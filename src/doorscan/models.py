"""UI-agnostic data models for DoorScan audits, diffs, and history storage."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        return {
            Severity.INFO: 0,
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }[self]

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank < other.rank

    def __le__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank <= other.rank

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank > other.rank

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank >= other.rank


class RepoClass(str, Enum):
    OFFICIAL = "official"
    THIRD_PARTY = "third_party"
    LOCAL = "local"
    UNKNOWN = "unknown"


@dataclass
class Finding:
    rule_id: str
    severity: str  # Severity.value
    score: int
    title: str
    detail: str
    category: str = "general"
    path: str | None = None
    line: int | None = None
    evidence: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Finding":
        return cls(**data)


@dataclass
class PackageMetadata:
    name: str
    version: str = "unknown"
    archive_format: str = "unknown"
    archive_path: str = ""
    sha256: str = ""
    archive_size: int = 0
    unpacked_size: int = 0
    architecture: str = ""
    maintainer: str = ""
    homepage: str = ""
    section: str = ""
    description: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PackageMetadata":
        return cls(**data)


@dataclass
class Provenance:
    classification: str = RepoClass.LOCAL.value
    repo_uri: str = ""
    origin: str = ""
    suite: str = ""
    source_file: str = ""
    keyring: str = ""
    installed_version: str = ""
    candidate_version: str = ""
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Provenance":
        return cls(**data)


@dataclass
class FileEntry:
    path: str
    entry_type: str = "file"  # file, dir, symlink, other
    mode: int = 0
    size: int = 0
    link_target: str = ""
    is_elf: bool = False
    is_native_binary: bool = False
    is_executable: bool = False
    is_suid: bool = False
    is_sgid: bool = False
    persistence_tags: list[str] = field(default_factory=list)
    is_unsafe_path: bool = False
    entropy: float | None = None
    has_benign_magic: bool = False
    magic_label: str = ""
    suspicious_symbols: list[str] = field(default_factory=list)
    in_asar_unpacked: bool = False
    in_resources: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "FileEntry":
        return cls(**data)


@dataclass
class ScriptInfo:
    name: str
    content: str
    sha256: str
    line_count: int
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["findings"] = [f.to_dict() for f in self.findings]
        return d

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ScriptInfo":
        return cls(
            name=data["name"],
            content=data["content"],
            sha256=data["sha256"],
            line_count=data["line_count"],
            findings=[Finding.from_dict(f) for f in data.get("findings", [])],
        )


@dataclass
class AsarEntry:
    path: str
    size: int
    offset: int | None = None
    unpacked: bool = False
    executable: bool = False
    has_integrity: bool = False
    integrity_hash: str = ""
    is_hashed_chunk: bool = False
    category: str = "other"  # entrypoint, native, wasm, opaque_blob, hashed_chunk, js, asset, other
    entropy: float | None = None
    has_benign_magic: bool = False
    magic_label: str = ""
    js_text: str | None = None
    suspicious_symbols: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AsarEntry":
        return cls(**data)


@dataclass
class AsarManifest:
    archive_path: str
    total_size: int = 0
    header_size: int = 0
    has_integrity_blocks: bool = False
    entries_with_integrity: int = 0
    entries_without_integrity: int = 0
    entrypoint_main: str = ""
    entries: dict[str, AsarEntry] = field(default_factory=dict)
    unpacked_paths: list[str] = field(default_factory=list)
    parse_error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "archive_path": self.archive_path,
            "total_size": self.total_size,
            "header_size": self.header_size,
            "has_integrity_blocks": self.has_integrity_blocks,
            "entries_with_integrity": self.entries_with_integrity,
            "entries_without_integrity": self.entries_without_integrity,
            "entrypoint_main": self.entrypoint_main,
            "entries": {k: v.to_dict() for k, v in self.entries.items()},
            "unpacked_paths": list(self.unpacked_paths),
            "parse_error": self.parse_error,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AsarManifest":
        return cls(
            archive_path=data["archive_path"],
            total_size=data.get("total_size", 0),
            header_size=data.get("header_size", 0),
            has_integrity_blocks=data.get("has_integrity_blocks", False),
            entries_with_integrity=data.get("entries_with_integrity", 0),
            entries_without_integrity=data.get("entries_without_integrity", 0),
            entrypoint_main=data.get("entrypoint_main", ""),
            entries={k: AsarEntry.from_dict(v) for k, v in data.get("entries", {}).items()},
            unpacked_paths=list(data.get("unpacked_paths", [])),
            parse_error=data.get("parse_error"),
        )


@dataclass
class AsarChunkRollup:
    group: str
    added_count: int
    removed_count: int
    net_bytes: int
    added_files: list[str] = field(default_factory=list)
    removed_files: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AsarChunkRollup":
        return cls(**data)


@dataclass
class AsarEntryChange:
    path: str
    old_size: int
    new_size: int
    size_delta: int
    pct_delta: float
    new_symbols: list[str] = field(default_factory=list)
    entropy_old: float | None = None
    entropy_new: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AsarEntryChange":
        return cls(**data)


@dataclass
class AsarDiff:
    archive_path: str
    added_entries: list[str] = field(default_factory=list)
    removed_entries: list[str] = field(default_factory=list)
    modified_entries: list[AsarEntryChange] = field(default_factory=list)
    chunk_rollups: list[AsarChunkRollup] = field(default_factory=list)
    integrity_removed: bool = False
    new_entries_missing_integrity: list[str] = field(default_factory=list)
    new_native_entries: list[str] = field(default_factory=list)
    grown_native_entries: list[AsarEntryChange] = field(default_factory=list)
    new_wasm_entries: list[str] = field(default_factory=list)
    new_or_modified_high_entropy: list[str] = field(default_factory=list)
    js_added_lines: dict[str, list[str]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "archive_path": self.archive_path,
            "added_entries": list(self.added_entries),
            "removed_entries": list(self.removed_entries),
            "modified_entries": [m.to_dict() for m in self.modified_entries],
            "chunk_rollups": [c.to_dict() for c in self.chunk_rollups],
            "integrity_removed": self.integrity_removed,
            "new_entries_missing_integrity": list(self.new_entries_missing_integrity),
            "new_native_entries": list(self.new_native_entries),
            "grown_native_entries": [g.to_dict() for g in self.grown_native_entries],
            "new_wasm_entries": list(self.new_wasm_entries),
            "new_or_modified_high_entropy": list(self.new_or_modified_high_entropy),
            "js_added_lines": {k: list(v) for k, v in self.js_added_lines.items()},
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AsarDiff":
        return cls(
            archive_path=data["archive_path"],
            added_entries=list(data.get("added_entries", [])),
            removed_entries=list(data.get("removed_entries", [])),
            modified_entries=[AsarEntryChange.from_dict(m) for m in data.get("modified_entries", [])],
            chunk_rollups=[AsarChunkRollup.from_dict(c) for c in data.get("chunk_rollups", [])],
            integrity_removed=data.get("integrity_removed", False),
            new_entries_missing_integrity=list(data.get("new_entries_missing_integrity", [])),
            new_native_entries=list(data.get("new_native_entries", [])),
            grown_native_entries=[AsarEntryChange.from_dict(g) for g in data.get("grown_native_entries", [])],
            new_wasm_entries=list(data.get("new_wasm_entries", [])),
            new_or_modified_high_entropy=list(data.get("new_or_modified_high_entropy", [])),
            js_added_lines={k: list(v) for k, v in data.get("js_added_lines", {}).items()},
        )


@dataclass
class ScriptDiff:
    name: str
    status: str  # added, removed, modified, unchanged
    unified_diff: str = ""
    added_lines: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ScriptDiff":
        return cls(**data)


@dataclass
class FileChange:
    path: str
    old_size: int
    new_size: int
    size_delta: int
    pct_delta: float
    new_symbols: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "FileChange":
        return cls(**data)


@dataclass
class DiffReport:
    previous_version: str
    current_version: str
    previous_sha256: str
    current_sha256: str
    is_major_bump: bool = False
    archive_size_delta: int = 0
    unpacked_size_delta: int = 0
    unpacked_size_pct: float = 0.0
    added_files: list[str] = field(default_factory=list)
    removed_files: list[str] = field(default_factory=list)
    modified_files: list[FileChange] = field(default_factory=list)
    new_persistence_files: list[str] = field(default_factory=list)
    new_native_binaries: list[str] = field(default_factory=list)
    grown_native_binaries: list[FileChange] = field(default_factory=list)
    new_resource_files: list[str] = field(default_factory=list)
    new_wasm_files: list[str] = field(default_factory=list)
    new_or_modified_high_entropy_files: list[str] = field(default_factory=list)
    script_diffs: list[ScriptDiff] = field(default_factory=list)
    asar_diffs: list[AsarDiff] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "previous_version": self.previous_version,
            "current_version": self.current_version,
            "previous_sha256": self.previous_sha256,
            "current_sha256": self.current_sha256,
            "is_major_bump": self.is_major_bump,
            "archive_size_delta": self.archive_size_delta,
            "unpacked_size_delta": self.unpacked_size_delta,
            "unpacked_size_pct": self.unpacked_size_pct,
            "added_files": list(self.added_files),
            "removed_files": list(self.removed_files),
            "modified_files": [m.to_dict() for m in self.modified_files],
            "new_persistence_files": list(self.new_persistence_files),
            "new_native_binaries": list(self.new_native_binaries),
            "grown_native_binaries": [g.to_dict() for g in self.grown_native_binaries],
            "new_resource_files": list(self.new_resource_files),
            "new_wasm_files": list(self.new_wasm_files),
            "new_or_modified_high_entropy_files": list(self.new_or_modified_high_entropy_files),
            "script_diffs": [s.to_dict() for s in self.script_diffs],
            "asar_diffs": [a.to_dict() for a in self.asar_diffs],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "DiffReport":
        return cls(
            previous_version=data["previous_version"],
            current_version=data["current_version"],
            previous_sha256=data["previous_sha256"],
            current_sha256=data["current_sha256"],
            is_major_bump=data.get("is_major_bump", False),
            archive_size_delta=data.get("archive_size_delta", 0),
            unpacked_size_delta=data.get("unpacked_size_delta", 0),
            unpacked_size_pct=data.get("unpacked_size_pct", 0.0),
            added_files=list(data.get("added_files", [])),
            removed_files=list(data.get("removed_files", [])),
            modified_files=[FileChange.from_dict(m) for m in data.get("modified_files", [])],
            new_persistence_files=list(data.get("new_persistence_files", [])),
            new_native_binaries=list(data.get("new_native_binaries", [])),
            grown_native_binaries=[FileChange.from_dict(g) for g in data.get("grown_native_binaries", [])],
            new_resource_files=list(data.get("new_resource_files", [])),
            new_wasm_files=list(data.get("new_wasm_files", [])),
            new_or_modified_high_entropy_files=list(data.get("new_or_modified_high_entropy_files", [])),
            script_diffs=[ScriptDiff.from_dict(s) for s in data.get("script_diffs", [])],
            asar_diffs=[AsarDiff.from_dict(a) for a in data.get("asar_diffs", [])],
        )


@dataclass
class AuditReport:
    schema_version: int = 1
    inspected_at: str = ""
    metadata: PackageMetadata = field(default_factory=lambda: PackageMetadata(name="unknown"))
    provenance: Provenance = field(default_factory=Provenance)
    files: list[FileEntry] = field(default_factory=list)
    scripts: dict[str, ScriptInfo] = field(default_factory=dict)
    asar_manifests: list[AsarManifest] = field(default_factory=list)
    undeclared_resource_files: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    score: int = 0
    risk_level: str = Severity.LOW.value
    diff: DiffReport | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "inspected_at": self.inspected_at,
            "metadata": self.metadata.to_dict(),
            "provenance": self.provenance.to_dict(),
            "files": [f.to_dict() for f in self.files],
            "scripts": {k: v.to_dict() for k, v in self.scripts.items()},
            "asar_manifests": [a.to_dict() for a in self.asar_manifests],
            "undeclared_resource_files": list(self.undeclared_resource_files),
            "findings": [f.to_dict() for f in self.findings],
            "score": self.score,
            "risk_level": self.risk_level,
            "diff": self.diff.to_dict() if self.diff else None,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AuditReport":
        return cls(
            schema_version=data.get("schema_version", 1),
            inspected_at=data.get("inspected_at", ""),
            metadata=PackageMetadata.from_dict(data["metadata"]),
            provenance=Provenance.from_dict(data.get("provenance", {})),
            files=[FileEntry.from_dict(f) for f in data.get("files", [])],
            scripts={k: ScriptInfo.from_dict(v) for k, v in data.get("scripts", {}).items()},
            asar_manifests=[AsarManifest.from_dict(a) for a in data.get("asar_manifests", [])],
            undeclared_resource_files=list(data.get("undeclared_resource_files", [])),
            findings=[Finding.from_dict(f) for f in data.get("findings", [])],
            score=data.get("score", 0),
            risk_level=data.get("risk_level", Severity.LOW.value),
            diff=DiffReport.from_dict(data["diff"]) if data.get("diff") else None,
        )
