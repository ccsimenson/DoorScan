"""Read-only Inbox / Triage Dashboard data model and snapshot builder."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import subprocess

from doorscan.apt import UpgradablePackage, find_cached_debs, list_upgradable_packages
from doorscan.downloads import DownloadItem, scan_download_directories
from doorscan.models import AuditReport, RepoClass, Severity
from doorscan.store import HistoryStore, TRIAGED_DECISIONS

_PLAIN_REASON_TEMPLATES: dict[str, str] = {
    "ASAR-ENC-002": "Encrypted high-entropy blob paired with JS decryption/WASM loader",
    "ASAR-ENC-001": "High-entropy opaque binary payload inside app archive",
    "COMP-001": "High-entropy opaque payload introduced in a minor/patch update",
    "COMP-002": "Native addon anomaly paired with JS fingerprinting/anti-analysis",
    "PKG-TRAV-001": "Archive contains unsafe path traversal entries",
    "PKG-SUID-001": "Installs a non-standard SUID/SGID privileged binary",
    "SCR-APT-001": "Maintainer script modifies APT repositories or keyrings",
    "SCR-NET-001": "Maintainer script performs network downloads during install",
    "SCR-SUID-001": "Maintainer script sets SUID/SGID permissions or capabilities",
    "SCR-SUDO-001": "Maintainer script modifies sudoers configuration",
    "SCR-EXEC-001": "Maintainer script uses piped shell execution or eval",
    "SCR-PERSIST-001": "Maintainer script enables background services or cron jobs",
    "ASAR-NAT-001": "Adds a new native binary/addon (.node/.so/ELF) between versions",
    "ASAR-NAT-002": "Existing .node native addon grew significantly or exported suspicious symbols",
    "JS-TLS-001": "Disables TLS/certificate verification in app JavaScript",
    "JS-FP-001": "Probes persistent hardware/OS identifiers in app JavaScript",
    "JS-ANTI-001": "Contains anti-debugging or hosts-file tampering checks",
    "JS-ENV-001": "Probes environment variables, sockets, or security posture",
    "JS-INPUT-001": "Combines input activity monitoring with outbound network calls",
    "ASAR-WASM-001": "Bundles WebAssembly (.wasm) module inside app/resources",
    "ASAR-UNP-001": "Places undeclared file in resources/ or app.asar.unpacked/",
    "ASAR-HASH-001": "ASAR header integrity hashes removed or omitted",
    "PKG-PERSIST-001": "Installs persistence hooks (systemd, autostart, cron, polkit, udev)",
    "PKG-SIZE-001": "Large unexpected unpacked size jump vs previous version",
}


def summarize_plain_reason(report: AuditReport) -> str:
    """Return a concise single-line plain-English explanation of the highest-priority finding(s)."""
    if not report.findings:
        return "Clean — no risk findings detected"

    # Prefer concrete findings over floor-only findings when picking the lead reason
    primary = next(
        (f for f in report.findings if f.rule_id not in ("COMP-001", "COMP-002")),
        report.findings[0],
    )
    base = _PLAIN_REASON_TEMPLATES.get(primary.rule_id, primary.title)

    # Enrich opaque-blob reason with the blob filename when available
    if primary.rule_id in ("ASAR-ENC-001", "ASAR-ENC-002"):
        enc_hit = next((f for f in report.findings if f.rule_id == "ASAR-ENC-001"), primary)
        if enc_hit.path and ":" in enc_hit.path:
            rel = enc_hit.path.split(":", 1)[1]
            base = f"{base} ({rel})"

    # Mention secondary high-impact theme if multiple distinct rules fired
    other_rules = [
        f for f in report.findings
        if f.rule_id != primary.rule_id
        and f.rule_id not in ("COMP-001", "COMP-002", "PKG-SUID-002")
        and Severity(f.severity).rank >= Severity.MEDIUM.rank
    ]
    if other_rules:
        return f"{base} (+{len(other_rules)} more finding{'s' if len(other_rules) != 1 else ''})"
    return base


@dataclass
class InboxFlaggedItem:
    package_name: str
    version: str
    risk_level: str
    score: int
    reason: str
    source: str  # "Downloads", "APT", "History"
    history_id: int | None = None
    archive_path: str = ""
    sha256: str = ""
    has_previous_version: bool = False


@dataclass
class InboxQueueItem:
    kind: str  # "download" or "apt"
    source_label: str  # "Downloads", "APT (Official)", "APT (Third-Party)"
    name: str
    version_label: str
    status: str  # "audited" or "new"
    risk_level: str = ""
    score: int | None = None
    summary: str = ""
    archive_path: str = ""
    history_id: int | None = None
    has_previous_version: bool = False
    package_name: str = ""
    install_status: str = ""
    install_label: str = ""
    apt_package: UpgradablePackage | None = None
    download_item: DownloadItem | None = None


@dataclass
class InboxRecentItem:
    history_id: int
    package_name: str
    version: str
    risk_level: str
    score: int
    provenance: str
    decision: str
    reason: str
    inspected_at: str
    sha256: str


@dataclass
class InboxSnapshot:
    watcher_state: str = "unknown"
    pending_apt_count: int = 0
    unscanned_downloads_count: int = 0
    flagged_items: list[InboxFlaggedItem] = field(default_factory=list)
    queue_items: list[InboxQueueItem] = field(default_factory=list)
    recent_items: list[InboxRecentItem] = field(default_factory=list)


def query_watcher_state() -> str:
    """Read-only check of `systemctl --user is-active doorscan-watcher.service`."""
    try:
        proc = subprocess.run(
            ["systemctl", "--user", "is-active", "doorscan-watcher.service"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        out = (proc.stdout or proc.stderr or "").strip()
        if out:
            return out.splitlines()[0]
        return "active" if proc.returncode == 0 else "inactive"
    except (OSError, subprocess.SubprocessError):
        return "unavailable"


def build_inbox_snapshot(
    store: HistoryStore,
    *,
    download_dirs: list[Path] | None = None,
    query_apt: bool = True,
    query_watcher: bool = True,
    recent_limit: int = 10,
) -> InboxSnapshot:
    """Assemble a complete read-only Inbox / Triage snapshot off the UI thread."""
    watcher_state = query_watcher_state() if query_watcher else "unknown"
    downloads = scan_download_directories(download_dirs, store=store)
    apt_updates = list_upgradable_packages(query_provenance=True) if query_apt else []
    cached_debs = find_cached_debs() if query_apt else {}

    history_rows = store.list_history(limit=200)
    by_pkg: dict[str, list[dict]] = {}
    by_sha: dict[str, dict] = {}
    for r in history_rows:
        by_pkg.setdefault(str(r["package_name"]), []).append(r)
        by_sha[str(r["sha256"])] = r

    report_cache: dict[int, AuditReport | None] = {}

    def _reason_for_history_id(entry_id: int | None) -> str:
        if entry_id is None:
            return ""
        if entry_id not in report_cache:
            report_cache[entry_id] = store.get_by_id(entry_id)
        rep = report_cache[entry_id]
        return summarize_plain_reason(rep) if rep is not None else ""

    # 1. Build unified waiting queue (Downloads + pending APT updates)
    queue_items: list[InboxQueueItem] = []
    flagged_items: list[InboxFlaggedItem] = []
    flagged_seen_sha: set[str] = set()

    for dl in downloads:
        reason = _reason_for_history_id(dl.history_id) if dl.status == "audited" else ""
        dl_decision = str((by_sha.get(dl.sha256) or {}).get("decision") or "").lower()

        if dl.status == "audited":
            summary = reason or (f"Diff vs {dl.previous_version}" if dl.has_previous_version else "Audited")
        else:
            summary = (
                f"New download (prior version {dl.previous_version} in history)"
                if dl.has_previous_version and dl.previous_version
                else "New / unscanned archive"
            )
        ver_lbl = dl.version or "unknown"

        # Keep the Inbox Waiting Queue focused on actionable items:
        # include all unscanned archives, plus audited downloads that are NOT already
        # installed/obsolete and NOT yet triaged (reviewed/approved/rejected).
        is_actionable_download = dl.status == "new" or (
            dl_decision not in TRIAGED_DECISIONS
            and dl.install_status not in ("installed_same", "older")
        )
        if is_actionable_download:
            queue_items.append(
                InboxQueueItem(
                    kind="download",
                    source_label="Downloads",
                    name=dl.filename,
                    version_label=ver_lbl,
                    status=dl.status,
                    risk_level=dl.risk_level,
                    score=dl.score,
                    summary=summary,
                    archive_path=dl.path,
                    history_id=dl.history_id,
                    has_previous_version=dl.has_previous_version,
                    package_name=dl.package_name,
                    install_status=dl.install_status,
                    install_label=dl.install_label,
                    download_item=dl,
                )
            )

        if (
            dl.status == "audited"
            and dl.risk_level in (Severity.HIGH.value, Severity.CRITICAL.value)
            and dl_decision not in TRIAGED_DECISIONS
        ):
            flagged_seen_sha.add(dl.sha256)
            flagged_items.append(
                InboxFlaggedItem(
                    package_name=dl.package_name or dl.filename,
                    version=dl.version or "—",
                    risk_level=dl.risk_level,
                    score=int(dl.score or 0),
                    reason=reason or "Flagged high-risk archive",
                    source="Downloads",
                    history_id=dl.history_id,
                    archive_path=dl.path,
                    sha256=dl.sha256,
                    has_previous_version=dl.has_previous_version,
                )
            )

    for pkg in apt_updates:
        deb_path = cached_debs.get(pkg.name)
        if deb_path is not None:
            pkg.cached_deb_path = str(deb_path)
        is_off = pkg.provenance.classification == RepoClass.OFFICIAL.value
        src_lbl = "APT (Official)" if is_off else "APT (Third-Party)"

        # Check if candidate version is already audited in history.db
        pkg_rows = by_pkg.get(pkg.name, [])
        matched_row = next((r for r in pkg_rows if str(r["version"]) == pkg.candidate_version), None)
        has_prev = len(pkg_rows) >= (2 if matched_row else 1)

        if matched_row is not None:
            hid = int(matched_row["id"])
            risk = str(matched_row["risk_level"])
            score = int(matched_row["score"])
            reason = _reason_for_history_id(hid)
            queue_items.append(
                InboxQueueItem(
                    kind="apt",
                    source_label=src_lbl,
                    name=pkg.name,
                    version_label=f"{pkg.current_version} → {pkg.candidate_version}",
                    status="audited",
                    risk_level=risk,
                    score=score,
                    summary=reason or "Audited",
                    archive_path=str(deb_path) if deb_path else str(matched_row["archive_path"]),
                    history_id=hid,
                    has_previous_version=has_prev,
                    package_name=pkg.name,
                    install_status="upgrade",
                    install_label=f"Upgrade (installed {pkg.current_version})",
                    apt_package=pkg,
                )
            )
            apt_decision = str(matched_row.get("decision") or "").lower()
            if (
                risk in (Severity.HIGH.value, Severity.CRITICAL.value)
                and apt_decision not in TRIAGED_DECISIONS
            ):
                sha = str(matched_row["sha256"])
                if sha not in flagged_seen_sha:
                    flagged_seen_sha.add(sha)
                    flagged_items.append(
                        InboxFlaggedItem(
                            package_name=pkg.name,
                            version=pkg.candidate_version,
                            risk_level=risk,
                            score=score,
                            reason=reason or "Flagged pending APT upgrade",
                            source=src_lbl,
                            history_id=hid,
                            archive_path=str(deb_path) if deb_path else "",
                            sha256=sha,
                            has_previous_version=has_prev,
                        )
                    )
        else:
            cached_note = "Cached .deb ready to inspect" if deb_path else "Not downloaded yet"
            queue_items.append(
                InboxQueueItem(
                    kind="apt",
                    source_label=src_lbl,
                    name=pkg.name,
                    version_label=f"{pkg.current_version} → {pkg.candidate_version}",
                    status="new",
                    risk_level="",
                    score=None,
                    summary=cached_note,
                    archive_path=str(deb_path) if deb_path else "",
                    history_id=None,
                    has_previous_version=has_prev,
                    package_name=pkg.name,
                    install_status="upgrade",
                    install_label=f"Upgrade (installed {pkg.current_version})",
                    apt_package=pkg,
                )
            )

    # 2. Pin any untriaged HIGH / CRITICAL entries from recent history (deduplicated by latest per package + sha)
    flagged_pkgs_seen: set[str] = {it.package_name for it in flagged_items}
    for row in history_rows:
        risk = str(row["risk_level"])
        if risk not in (Severity.HIGH.value, Severity.CRITICAL.value):
            continue
        if str(row.get("decision") or "").lower() in TRIAGED_DECISIONS:
            continue
        sha = str(row["sha256"])
        pkg_name = str(row["package_name"])
        if sha in flagged_seen_sha or pkg_name in flagged_pkgs_seen:
            continue
        flagged_seen_sha.add(sha)
        flagged_pkgs_seen.add(pkg_name)
        hid = int(row["id"])
        pkg_rows = by_pkg.get(pkg_name, [])
        has_prev = any(int(r["id"]) < hid for r in pkg_rows)
        flagged_items.append(
            InboxFlaggedItem(
                package_name=pkg_name,
                version=str(row["version"]),
                risk_level=risk,
                score=int(row["score"]),
                reason=_reason_for_history_id(hid) or f"Flagged {risk} audit",
                source="History",
                history_id=hid,
                archive_path=str(row["archive_path"]),
                sha256=sha,
                has_previous_version=has_prev,
            )
        )
        if len(flagged_items) >= 12:
            break

    # Sort flagged items by severity rank desc, score desc
    flagged_items.sort(key=lambda it: (-Severity(it.risk_level).rank, -it.score, it.package_name))

    # Sort waiting queue: flagged first, then unscanned downloads, then third-party APT, then official APT
    def _queue_sort_key(it: InboxQueueItem) -> tuple[int, int, str]:
        if it.risk_level in (Severity.CRITICAL.value, Severity.HIGH.value):
            return (0, -(it.score or 0), it.name)
        if it.status == "new" and it.kind == "download":
            return (1, 0, it.name)
        if it.kind == "apt" and "Third-Party" in it.source_label:
            return (2, 0, it.name)
        if it.status == "new":
            return (3, 0, it.name)
        return (4, -(it.score or 0), it.name)

    queue_items.sort(key=_queue_sort_key)

    # 3. Recent activity (latest N from history.db)
    recent_items: list[InboxRecentItem] = []
    for row in history_rows[:recent_limit]:
        hid = int(row["id"])
        recent_items.append(
            InboxRecentItem(
                history_id=hid,
                package_name=str(row["package_name"]),
                version=str(row["version"]),
                risk_level=str(row["risk_level"]),
                score=int(row["score"]),
                provenance=str(row["provenance_class"]),
                decision=str(row.get("decision") or ""),
                reason=_reason_for_history_id(hid),
                inspected_at=str(row["inspected_at"]),
                sha256=str(row["sha256"]),
            )
        )

    unscanned_dl = sum(1 for dl in downloads if dl.status == "new")
    return InboxSnapshot(
        watcher_state=watcher_state,
        pending_apt_count=len(apt_updates),
        unscanned_downloads_count=unscanned_dl,
        flagged_items=flagged_items,
        queue_items=queue_items,
        recent_items=recent_items,
    )
