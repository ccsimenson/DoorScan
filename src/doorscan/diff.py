"""Version-to-version diff engine for AuditReports."""

from __future__ import annotations

import re

from doorscan.asar import (
    NATIVE_GROWTH_BYTES_THRESHOLD,
    NATIVE_GROWTH_PCT_THRESHOLD,
    diff_asar_manifests,
)
from doorscan.binary import HIGH_ENTROPY_MIN_SIZE, HIGH_ENTROPY_THRESHOLD, is_opaque_blob_path
from doorscan.inventory import is_benign_resource_file
from doorscan.models import AuditReport, DiffReport, FileChange, FileEntry
from doorscan.scripts import diff_scripts

_EPOCH_RE = re.compile(r"^(?:(\d+):)?v?(\d+)(?:[.\-+~_]|$)")


def is_major_version_bump(old_version: str, new_version: str) -> bool:
    """Return True if new_version represents a major (or epoch) version bump over old_version."""
    if not old_version or not new_version or old_version == new_version:
        return False
    m_old = _EPOCH_RE.match(old_version.strip())
    m_new = _EPOCH_RE.match(new_version.strip())
    if not m_old or not m_new:
        return False
    old_epoch = int(m_old.group(1) or 0)
    new_epoch = int(m_new.group(1) or 0)
    old_major = int(m_old.group(2))
    new_major = int(m_new.group(2))
    if new_epoch > old_epoch:
        return True
    if new_epoch == old_epoch and new_major > old_major:
        return True
    return False


def _is_high_entropy_opaque(entry: FileEntry) -> bool:
    return (
        entry.entry_type == "file"
        and entry.size >= HIGH_ENTROPY_MIN_SIZE
        and not entry.has_benign_magic
        and entry.entropy is not None
        and entry.entropy >= HIGH_ENTROPY_THRESHOLD
        and (is_opaque_blob_path(entry.path) or entry.in_resources or entry.in_asar_unpacked)
    )


def diff_reports(old: AuditReport, new: AuditReport) -> DiffReport:
    """Compute a comprehensive diff between two AuditReports."""
    archive_delta = new.metadata.archive_size - old.metadata.archive_size
    unpacked_delta = new.metadata.unpacked_size - old.metadata.unpacked_size
    unpacked_pct = (
        round((unpacked_delta / old.metadata.unpacked_size) * 100.0, 2)
        if old.metadata.unpacked_size > 0
        else (100.0 if unpacked_delta > 0 else 0.0)
    )

    diff = DiffReport(
        previous_version=old.metadata.version,
        current_version=new.metadata.version,
        previous_sha256=old.metadata.sha256,
        current_sha256=new.metadata.sha256,
        is_major_bump=is_major_version_bump(old.metadata.version, new.metadata.version),
        archive_size_delta=archive_delta,
        unpacked_size_delta=unpacked_delta,
        unpacked_size_pct=unpacked_pct,
    )

    old_files = {f.path: f for f in old.files if f.entry_type == "file"}
    new_files = {f.path: f for f in new.files if f.entry_type == "file"}

    old_keys = set(old_files.keys())
    new_keys = set(new_files.keys())

    for path in sorted(new_keys - old_keys):
        f = new_files[path]
        diff.added_files.append(path)
        if f.persistence_tags:
            diff.new_persistence_files.append(path)
        if f.is_native_binary or f.is_elf:
            diff.new_native_binaries.append(path)
        if (f.in_resources or f.in_asar_unpacked) and not is_benign_resource_file(path):
            diff.new_resource_files.append(path)
        if path.lower().endswith(".wasm") and (f.in_resources or f.in_asar_unpacked):
            diff.new_wasm_files.append(path)
        if _is_high_entropy_opaque(f):
            diff.new_or_modified_high_entropy_files.append(path)

    diff.removed_files = sorted(old_keys - new_keys)

    for path in sorted(old_keys & new_keys):
        old_f = old_files[path]
        new_f = new_files[path]
        size_delta = new_f.size - old_f.size
        pct_delta = (
            round((size_delta / old_f.size) * 100.0, 2)
            if old_f.size > 0
            else (100.0 if size_delta > 0 else 0.0)
        )
        new_syms = sorted(set(new_f.suspicious_symbols) - set(old_f.suspicious_symbols))
        if size_delta != 0 or new_syms or old_f.entropy != new_f.entropy:
            change = FileChange(
                path=path,
                old_size=old_f.size,
                new_size=new_f.size,
                size_delta=size_delta,
                pct_delta=pct_delta,
                new_symbols=new_syms,
            )
            diff.modified_files.append(change)
            if path.lower().endswith(".node"):
                if (
                    size_delta >= NATIVE_GROWTH_BYTES_THRESHOLD
                    or pct_delta >= NATIVE_GROWTH_PCT_THRESHOLD
                    or bool(new_syms)
                ):
                    diff.grown_native_binaries.append(change)
            if _is_high_entropy_opaque(new_f):
                diff.new_or_modified_high_entropy_files.append(path)

    diff.script_diffs = diff_scripts(old.scripts, new.scripts)

    # Diff matching ASAR manifests by archive_path (or single-asar fallback if renamed)
    old_asars = {m.archive_path: m for m in old.asar_manifests}
    new_asars = {m.archive_path: m for m in new.asar_manifests}
    for path, new_m in sorted(new_asars.items()):
        old_m = old_asars.get(path)
        if old_m is None and len(old_asars) == 1 and len(new_asars) == 1:
            old_m = next(iter(old_asars.values()))
        if old_m is not None:
            diff.asar_diffs.append(diff_asar_manifests(old_m, new_m))

    return diff
