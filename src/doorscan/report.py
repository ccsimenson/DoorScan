"""Human-readable terminal reporting, JSON serialization, and notification formatting."""

from __future__ import annotations

import json
from typing import Any

from doorscan.asar import _chunk_group_name, is_hashed_chunk_path
from doorscan.binary import HIGH_ENTROPY_MIN_SIZE, HIGH_ENTROPY_THRESHOLD
from doorscan.models import AsarManifest, AuditReport, FileEntry, Severity

MAX_EXPORT_DIFF_ENTRIES = 25


def format_bytes(num: int) -> str:
    sign = "-" if num < 0 else ""
    val = float(abs(num))
    for unit in ("B", "KB", "MB", "GB"):
        if val < 1024.0 or unit == "GB":
            if unit == "B":
                return f"{sign}{int(val)} B"
            return f"{sign}{val:.1f} {unit}"
        val /= 1024.0
    return f"{sign}{val:.1f} GB"


def _summarize_asar_manifest(am: AsarManifest) -> dict[str, Any]:
    """Build a compact, high-signal JSON summary of an .asar archive (no raw JS or hashed chunks)."""
    counts = {
        "total": len(am.entries),
        "hashed_chunks": 0,
        "non_hashed": 0,
        "entrypoints": 0,
        "native": 0,
        "wasm": 0,
        "opaque_blobs": 0,
    }
    high_entropy_blobs: list[dict[str, Any]] = []
    native_modules: list[dict[str, Any]] = []
    wasm_modules: list[dict[str, Any]] = []
    entrypoints: list[dict[str, Any]] = []

    for path, e in sorted(am.entries.items()):
        if e.is_hashed_chunk:
            counts["hashed_chunks"] += 1
            continue
        counts["non_hashed"] += 1
        if e.category == "entrypoint":
            counts["entrypoints"] += 1
            entrypoints.append(
                {
                    "path": path,
                    "size": e.size,
                    "unpacked": e.unpacked,
                    "has_integrity": e.has_integrity,
                }
            )
        elif e.category == "native":
            counts["native"] += 1
            native_modules.append(
                {
                    "path": path,
                    "size": e.size,
                    "unpacked": e.unpacked,
                    "suspicious_symbols": list(e.suspicious_symbols),
                }
            )
        elif e.category == "wasm":
            counts["wasm"] += 1
            wasm_modules.append({"path": path, "size": e.size, "unpacked": e.unpacked})
        elif e.category == "opaque_blob":
            counts["opaque_blobs"] += 1
            if (
                e.size >= HIGH_ENTROPY_MIN_SIZE
                and not e.has_benign_magic
                and e.entropy is not None
                and e.entropy >= HIGH_ENTROPY_THRESHOLD
            ):
                high_entropy_blobs.append(
                    {
                        "path": path,
                        "size": e.size,
                        "entropy": e.entropy,
                        "unpacked": e.unpacked,
                    }
                )

    return {
        "archive_path": am.archive_path,
        "total_size": am.total_size,
        "header_size": am.header_size,
        "has_integrity_blocks": am.has_integrity_blocks,
        "entries_with_integrity": am.entries_with_integrity,
        "entries_without_integrity": am.entries_without_integrity,
        "entrypoint_main": am.entrypoint_main,
        "unpacked_paths": list(am.unpacked_paths),
        "entry_counts": counts,
        "high_entropy_blobs": high_entropy_blobs,
        "native_modules": native_modules,
        "wasm_modules": wasm_modules,
        "entrypoints": entrypoints,
        "parse_error": am.parse_error,
    }


def _is_notable_file(f: FileEntry) -> bool:
    return bool(
        f.is_unsafe_path
        or f.is_suid
        or f.is_sgid
        or f.persistence_tags
        or f.is_native_binary
        or f.is_elf
        or f.suspicious_symbols
        or (f.entropy is not None and f.entropy >= HIGH_ENTROPY_THRESHOLD)
        or f.path.lower().endswith(".asar")
    )


def build_compact_report_dict(report: AuditReport) -> dict[str, Any]:
    """Serialize an AuditReport concisely for export (omitting megabytes of raw JS & hashed chunks)."""
    notable_files = [
        {
            "path": f.path,
            "size": f.size,
            "mode": oct(f.mode),
            "is_elf": f.is_elf,
            "is_suid": f.is_suid,
            "is_sgid": f.is_sgid,
            "persistence_tags": list(f.persistence_tags),
            "is_unsafe_path": f.is_unsafe_path,
            "entropy": f.entropy,
            "suspicious_symbols": list(f.suspicious_symbols),
        }
        for f in report.files
        if f.entry_type == "file" and _is_notable_file(f)
    ]

    scripts_summary = {
        name: {
            "name": s.name,
            "sha256": s.sha256,
            "line_count": s.line_count,
            "findings": [f.to_dict() for f in s.findings],
        }
        for name, s in sorted(report.scripts.items())
    }

    diff_payload: dict[str, Any] | None = None
    if report.diff is not None:
        diff_payload = report.diff.to_dict()

        # Cap archive-level file delta lists with explicit totals
        for key in ("added_files", "removed_files", "modified_files"):
            items = diff_payload.get(key, [])
            diff_payload[f"{key}_count"] = len(items)
            if len(items) > MAX_EXPORT_DIFF_ENTRIES:
                diff_payload[key] = items[:MAX_EXPORT_DIFF_ENTRIES]

        # Roll up any hashed chunks left in added_entries/removed_entries (e.g. legacy history rows),
        # cap entry lists to 25 sample paths + totals, and truncate minified single-line JS diffs.
        max_lines = 20
        max_chars = 300
        for ad in diff_payload.get("asar_diffs", []):
            rollups_by_group: dict[str, dict[str, Any]] = {
                r["group"]: r for r in ad.get("chunk_rollups", [])
            }

            kept_added: list[str] = []
            for p in ad.get("added_entries", []):
                if is_hashed_chunk_path(p):
                    grp = _chunk_group_name(p)
                    r = rollups_by_group.setdefault(
                        grp,
                        {
                            "group": grp,
                            "added_count": 0,
                            "removed_count": 0,
                            "net_bytes": 0,
                            "added_files": [],
                            "removed_files": [],
                        },
                    )
                    r["added_count"] += 1
                    if len(r["added_files"]) < 10:
                        r["added_files"].append(p)
                else:
                    kept_added.append(p)

            kept_removed: list[str] = []
            for p in ad.get("removed_entries", []):
                if is_hashed_chunk_path(p):
                    grp = _chunk_group_name(p)
                    r = rollups_by_group.setdefault(
                        grp,
                        {
                            "group": grp,
                            "added_count": 0,
                            "removed_count": 0,
                            "net_bytes": 0,
                            "added_files": [],
                            "removed_files": [],
                        },
                    )
                    r["removed_count"] += 1
                    if len(r["removed_files"]) < 10:
                        r["removed_files"].append(p)
                else:
                    kept_removed.append(p)

            ad["chunk_rollups"] = [rollups_by_group[g] for g in sorted(rollups_by_group)]
            ad["added_entries_count"] = len(kept_added)
            ad["removed_entries_count"] = len(kept_removed)
            ad["added_entries"] = kept_added[:MAX_EXPORT_DIFF_ENTRIES]
            ad["removed_entries"] = kept_removed[:MAX_EXPORT_DIFF_ENTRIES]

            mod_entries = ad.get("modified_entries", [])
            ad["modified_entries_count"] = len(mod_entries)
            if len(mod_entries) > MAX_EXPORT_DIFF_ENTRIES:
                ad["modified_entries"] = mod_entries[:MAX_EXPORT_DIFF_ENTRIES]

            js_lines = ad.get("js_added_lines", {})
            if js_lines:
                trimmed_map: dict[str, list[str]] = {}
                for k, lines in js_lines.items():
                    clipped = [
                        (ln[:max_chars] + f"... ({len(ln) - max_chars} chars truncated)")
                        if len(ln) > max_chars
                        else ln
                        for ln in lines[:max_lines]
                    ]
                    if len(lines) > max_lines:
                        clipped.append(f"... ({len(lines) - max_lines} more lines omitted)")
                    trimmed_map[k] = clipped
                ad["js_added_lines"] = trimmed_map

    return {
        "schema_version": report.schema_version,
        "inspected_at": report.inspected_at,
        "risk_level": report.risk_level,
        "score": report.score,
        "metadata": report.metadata.to_dict(),
        "provenance": report.provenance.to_dict(),
        "findings": [f.to_dict() for f in report.findings],
        "scripts": scripts_summary,
        "asar_manifests": [_summarize_asar_manifest(am) for am in report.asar_manifests],
        "undeclared_resource_files": list(report.undeclared_resource_files),
        "files_summary": {
            "total_entries": len(report.files),
            "total_files": sum(1 for f in report.files if f.entry_type == "file"),
            "notable_files": notable_files,
        },
        "diff": diff_payload,
    }


def format_report_json(report: AuditReport, *, full: bool = False) -> str:
    """Serialize report to JSON. Defaults to compact high-signal schema (tens of KB, not tens of MB)."""
    payload = report.to_dict() if full else build_compact_report_dict(report)
    return json.dumps(payload, indent=2)


def format_report_text(report: AuditReport) -> str:
    """Render a concise, readable audit & diff summary suitable for terminals and logs."""
    m = report.metadata
    p = report.provenance
    lines: list[str] = []

    lines.append(f"=== DoorScan Audit: {m.name} {m.version} ({m.archive_format}) ===")
    lines.append(f"Risk Level : {report.risk_level} (score: {report.score})")
    lines.append(f"SHA-256    : {m.sha256}")
    lines.append(f"Size       : {format_bytes(m.archive_size)} archive / {format_bytes(m.unpacked_size)} unpacked")
    if m.maintainer:
        lines.append(f"Maintainer : {m.maintainer}")
    prov_extra = f" ({p.repo_uri})" if p.repo_uri else ""
    if p.keyring:
        prov_extra += f" [keyring: {p.keyring}]"
    lines.append(f"Provenance : {p.classification}{prov_extra}")

    # Findings
    if report.findings:
        lines.append("")
        lines.append(f"Findings ({len(report.findings)}):")
        for f in report.findings:
            loc = f" @ {f.path}" if f.path else ""
            if f.line is not None:
                loc += f":{f.line}"
            pts = f"+{f.score}" if f.score else ("floor" if f.category == "compound_escalation" else "0")
            lines.append(f"  [{f.severity}] {f.rule_id} ({pts}): {f.title}{loc}")
            if f.evidence:
                lines.append(f"      Evidence: {f.evidence}")
    else:
        lines.append("")
        lines.append("Findings: None (clean)")

    # Maintainer scripts summary
    if report.scripts:
        script_summary = ", ".join(
            f"{name} ({s.line_count}L, {len(s.findings)} hit)" for name, s in sorted(report.scripts.items())
        )
        lines.append("")
        lines.append(f"Maintainer Scripts: {script_summary}")

    # Electron ASAR summary
    if report.asar_manifests:
        lines.append("")
        lines.append(f"Electron .asar Archives ({len(report.asar_manifests)}):")
        for am in report.asar_manifests:
            integ = "yes" if am.has_integrity_blocks else "no"
            lines.append(
                f"  {am.archive_path}: {len(am.entries)} files, "
                f"{len(am.unpacked_paths)} unpacked, integrity={integ}"
            )
            opaque_blobs = [
                e
                for e in am.entries.values()
                if e.category == "opaque_blob"
                and not e.has_benign_magic
                and e.entropy is not None
                and e.entropy >= 7.8
            ]
            if opaque_blobs:
                blob_str = ", ".join(
                    f"{e.path} (H={e.entropy:.2f}, {format_bytes(e.size)})"
                    for e in sorted(opaque_blobs, key=lambda x: x.path)[:5]
                )
                lines.append(f"    Persistent high-entropy blobs: {blob_str}")

    # Diff section
    if report.diff is not None:
        d = report.diff
        bump_lbl = "major bump" if d.is_major_bump else "minor/patch update"
        lines.append("")
        lines.append(f"Diff vs. {d.previous_version} ({bump_lbl}):")
        lines.append(
            f"  Unpacked delta: {'+' if d.unpacked_size_delta >= 0 else ''}"
            f"{format_bytes(d.unpacked_size_delta)} ({d.unpacked_size_pct:+.1f}%)"
        )
        lines.append(
            f"  Files: +{len(d.added_files)} added, -{len(d.removed_files)} removed, "
            f"~{len(d.modified_files)} modified"
        )
        if d.new_persistence_files:
            lines.append(f"  New persistence paths: {', '.join(d.new_persistence_files[:5])}")
        if d.new_native_binaries:
            lines.append(f"  New native binaries: {', '.join(d.new_native_binaries[:5])}")
        for sd in d.script_diffs:
            if sd.status != "unchanged":
                lines.append(f"  Script {sd.name}: {sd.status}")
                if sd.unified_diff:
                    for uline in sd.unified_diff.splitlines()[:20]:
                        lines.append(f"    {uline}")
        for ad in d.asar_diffs:
            lines.append(f"  ASAR diff ({ad.archive_path}):")
            for rollup in ad.chunk_rollups:
                sign = "+" if rollup.net_bytes >= 0 else ""
                lines.append(
                    f"    {rollup.group}: +{rollup.added_count}/-{rollup.removed_count} rotated "
                    f"(net {sign}{format_bytes(rollup.net_bytes)})"
                )
            if ad.added_entries:
                lines.append(f"    Added non-hashed: {', '.join(ad.added_entries[:8])}")
            if ad.removed_entries:
                lines.append(f"    Removed non-hashed: {', '.join(ad.removed_entries[:8])}")
            if ad.new_native_entries:
                lines.append(f"    New native addons: {', '.join(ad.new_native_entries[:5])}")
            if ad.grown_native_entries:
                for g in ad.grown_native_entries[:5]:
                    lines.append(
                        f"    Grown native addon: {g.path} ({g.size_delta:+d} B / {g.pct_delta:+.1f}%)"
                    )

    return "\n".join(lines)


def format_notification_summary(report: AuditReport) -> tuple[str, str, str]:
    """Build (urgency, title, body) for `notify-send`."""
    sev = Severity(report.risk_level)
    if sev in (Severity.CRITICAL, Severity.HIGH):
        urgency = "critical"
    elif sev == Severity.MEDIUM:
        urgency = "normal"
    else:
        urgency = "low"

    m = report.metadata
    title = f"DoorScan [{report.risk_level}]: {m.name} {m.version}"
    parts: list[str] = [f"Score: {report.score} | Provenance: {report.provenance.classification}"]
    if report.diff is not None:
        parts.append(f"Diff vs {report.diff.previous_version} ({report.diff.unpacked_size_pct:+.1f}%)")
    if report.findings:
        top = ", ".join(f.rule_id for f in report.findings[:4])
        parts.append(f"Findings ({len(report.findings)}): {top}")
    else:
        parts.append("No risk findings detected.")
    return urgency, title, "\n".join(parts)


def format_history_table(rows: list[dict[str, Any]]) -> str:
    if not rows:
        return "No audit history recorded yet."
    lines = [f"{'ID':>4}  {'RISK':<8}  {'SCORE':>5}  {'PACKAGE':<24}  {'VERSION':<18}  {'PROV':<11}  {'INSPECTED AT'}"]
    lines.append("-" * 102)
    for r in rows:
        lines.append(
            f"{r['id']:>4}  {r['risk_level']:<8}  {r['score']:>5}  "
            f"{str(r['package_name'])[:24]:<24}  {str(r['version'])[:18]:<18}  "
            f"{str(r['provenance_class'])[:11]:<11}  {r['inspected_at']}"
        )
    return "\n".join(lines)
