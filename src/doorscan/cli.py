"""Command-line interface for DoorScan Stage 1."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Sequence

from doorscan import __version__
from doorscan.apt import check_staged_apt_updates
from doorscan.downloads import scan_download_directories
from doorscan.flatpak import check_flatpak_updates
from doorscan.inspector import inspect_archive
from doorscan.models import RepoClass, Severity
from doorscan.report import format_history_table, format_report_json, format_report_text
from doorscan.store import HistoryStore
from doorscan.watcher import audit_incoming_file, default_watch_dirs, watch_directories


def parse_dpkg_pre_install_stream(lines: list[str]) -> list[Path]:
    """Parse APT DPkg::Pre-Install-Pkgs Version 2 protocol stdin into .deb Paths."""
    idx = 0
    total = len(lines)
    if total == 0:
        return []

    first = lines[0].strip()
    if first.startswith("VERSION "):
        # Skip header and APT configuration block until blank line
        idx = 1
        while idx < total and lines[idx].strip() != "":
            idx += 1
        # Advance past blank separator line(s)
        while idx < total and lines[idx].strip() == "":
            idx += 1
        # In VERSION 2, config lines appear before a blank line, then package filenames.
        # If VERSION 2 had an empty line immediately after VERSION 2, config lines follow.
        # Detect whether remaining lines contain key=value apt config pairs before another blank line.
        if idx < total and "=" in lines[idx] and not lines[idx].strip().endswith(".deb"):
            while idx < total and lines[idx].strip() != "":
                idx += 1
            while idx < total and lines[idx].strip() == "":
                idx += 1

    paths: list[Path] = []
    for raw in lines[idx:]:
        entry = raw.strip()
        if not entry:
            continue
        # Version 3 lines can be space-separated metadata; Version 2 lines are plain paths
        token = entry.split()[0]
        if token.endswith(".deb"):
            paths.append(Path(token))
    return paths


def _cmd_inspect(args: argparse.Namespace) -> int:
    store = HistoryStore(args.db)
    target = Path(args.archive)
    prev = None
    if args.diff_against:
        prev = inspect_archive(args.diff_against, query_apt=not args.no_apt)
    else:
        initial = inspect_archive(target, query_apt=not args.no_apt)
        prev = store.get_latest_previous(
            initial.metadata.name,
            exclude_sha256=initial.metadata.sha256,
            archive_format=initial.metadata.archive_format,
        )
        if prev is None:
            report = initial
        else:
            report = inspect_archive(target, previous_report=prev, query_apt=not args.no_apt)
    if args.diff_against:
        report = inspect_archive(target, previous_report=prev, query_apt=not args.no_apt)

    if not args.no_save:
        store.save_report(report)

    if args.json:
        print(format_report_json(report, full=getattr(args, "full_json", False)))
    else:
        print(format_report_text(report))
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    old_report = inspect_archive(args.old_archive, query_apt=not args.no_apt)
    new_report = inspect_archive(
        args.new_archive,
        previous_report=old_report,
        query_apt=not args.no_apt,
    )
    if args.json:
        print(format_report_json(new_report, full=getattr(args, "full_json", False)))
    else:
        print(format_report_text(new_report))
    return 0


def _cmd_apt_check(args: argparse.Namespace) -> int:
    store = HistoryStore(args.db)
    cache_dir = Path(args.cache_dir) if args.cache_dir else None
    pkgs = check_staged_apt_updates(
        store=store,
        download=args.download,
        cache_dir=cache_dir,
        save=not args.no_save,
    )
    if args.json:
        print(json.dumps([p.to_dict() for p in pkgs], indent=2))
        return 0

    if not pkgs:
        print("No upgradable APT packages found.")
        return 0

    official = [p for p in pkgs if p.provenance.classification == RepoClass.OFFICIAL.value]
    third_party = [p for p in pkgs if p.provenance.classification != RepoClass.OFFICIAL.value]

    def _print_group(title: str, group: list) -> None:
        print(f"\n=== {title} ({len(group)}) ===")
        for p in group:
            status = "not staged"
            if p.audit_report is not None:
                status = f"{p.audit_report.risk_level} (score={p.audit_report.score}, findings={len(p.audit_report.findings)})"
            repo = f" [{p.provenance.origin}]" if p.provenance.origin else ""
            print(f"  {p.name}: {p.current_version} -> {p.candidate_version}{repo} | {status}")
            if p.audit_report and p.audit_report.findings:
                for f in p.audit_report.findings[:3]:
                    print(f"      [{f.severity}] {f.rule_id}: {f.title}")

    _print_group("Official Distro Repositories", official)
    _print_group("Third-Party / Other Repositories", third_party)
    return 0


def _cmd_history(args: argparse.Namespace) -> int:
    store = HistoryStore(args.db)
    rows = store.list_history(package_name=args.package, limit=args.limit)
    if args.json:
        print(json.dumps(rows, indent=2))
    else:
        print(format_history_table(rows))
    return 0


def _cmd_watch(args: argparse.Namespace) -> int:
    store = HistoryStore(args.db)
    if args.once:
        report = audit_incoming_file(
            Path(args.once),
            store,
            notify=not args.no_notify,
            query_apt=not args.no_apt,
        )
        if report is None:
            print(f"Skipped unsupported/temporary file: {args.once}")
            return 0
        print(format_report_text(report))
        return 0

    dirs = [Path(d) for d in args.dir] if args.dir else default_watch_dirs()
    print(f"DoorScan watching: {', '.join(str(d) for d in dirs)}", flush=True)
    try:
        watch_directories(
            dirs,
            store,
            notify=not args.no_notify,
            query_apt=not args.no_apt,
            on_report=lambda r: print(format_report_text(r) + "\n", flush=True),
        )
    except KeyboardInterrupt:
        return 0
    return 0


def _cmd_apt_hook(args: argparse.Namespace) -> int:
    """DPkg::Pre-Install-Pkgs hook. Warn-only by default; never prompts unless --interactive & isatty()."""
    raw_lines = sys.stdin.read().splitlines() if not sys.stdin.isatty() else []
    deb_paths = [Path(p) for p in args.files] if args.files else parse_dpkg_pre_install_stream(raw_lines)
    if not deb_paths:
        return 0

    store = HistoryStore(args.db)
    flagged_high = False

    for deb in deb_paths:
        if not deb.is_file():
            continue
        initial = inspect_archive(deb, query_apt=not args.no_apt)
        prev = store.get_latest_previous(
            initial.metadata.name,
            exclude_sha256=initial.metadata.sha256,
            archive_format=initial.metadata.archive_format,
        )
        report = (
            inspect_archive(deb, previous_report=prev, query_apt=not args.no_apt)
            if prev is not None
            else initial
        )
        if not args.no_save:
            store.save_report(report)

        sev = Severity(report.risk_level)
        if sev in (Severity.HIGH, Severity.CRITICAL):
            flagged_high = True
            print(format_report_text(report), file=sys.stderr)
        else:
            print(
                f"[DoorScan] {report.metadata.name} {report.metadata.version}: "
                f"{report.risk_level} (score={report.score})",
                file=sys.stderr,
            )

    # Strictly guard interactive prompting: only when explicitly requested AND stdin is a real TTY.
    if flagged_high and args.interactive and sys.stdin.isatty():
        try:
            answer = input("DoorScan flagged HIGH/CRITICAL risk package(s). Continue install? [y/N]: ")
        except EOFError:
            return 0
        if answer.strip().lower() not in ("y", "yes"):
            print("DoorScan: aborted installation at user request.", file=sys.stderr)
            return 1

    return 0


def _cmd_flatpak_check(args: argparse.Namespace) -> int:
    items = check_flatpak_updates(include_installed=args.installed)
    if args.json:
        print(json.dumps([i.to_dict() for i in items], indent=2))
        return 0

    if not items:
        print("No Flatpak updates found." if not args.installed else "No Flatpak applications found.")
        return 0

    for item in items:
        tag = "UPDATE" if item.is_update else "INSTALLED"
        ver = (
            f"{item.installed_version or '?'} -> {item.candidate_version or '?'}"
            if item.is_update
            else (item.installed_version or item.branch)
        )
        print(
            f"[{tag}] {item.app_id} ({ver}, {item.origin}/{item.installation}) | "
            f"{item.risk_level} (score={item.score})"
        )
        if item.permission_diff is not None:
            print(
                f"  Permissions delta: +{len(item.permission_diff.added)} added, "
                f"-{len(item.permission_diff.removed)} removed"
            )
            for p in item.permission_diff.added[:6]:
                print(f"    + {p}")
            for p in item.permission_diff.removed[:6]:
                print(f"    - {p}")
        for f in item.findings[:4]:
            print(f"  [{f.severity}] {f.rule_id} (+{f.score}): {f.title} ({f.evidence or ''})")
    return 0


def _cmd_downloads(args: argparse.Namespace) -> int:
    store = HistoryStore(args.db)
    dirs = [Path(d) for d in args.dir] if args.dir else None
    items = scan_download_directories(dirs, store=store)
    if args.json:
        print(json.dumps([it.to_dict() for it in items], indent=2))
        return 0
    if not items:
        print("No supported archives found in watched download folders.")
        return 0
    print(f"{'STATUS':<9}  {'RISK':<10}  {'INSTALLED':<28}  {'PACKAGE / VERSION':<28}  {'FILE'}")
    print("-" * 114)
    for it in items:
        risk_txt = f"{it.risk_level}({it.score})" if it.risk_level else "—"
        pkg_ver = f"{it.package_name} {it.version}".strip()
        print(
            f"{it.status.upper():<9}  {risk_txt:<10}  {it.install_label[:28]:<28}  "
            f"{pkg_ver[:28]:<28}  {it.filename}"
        )
    return 0


def _cmd_gui(args: argparse.Namespace) -> int:
    from doorscan.ui import launch_gui

    return launch_gui(initial_path=args.archive, db_path=args.db)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="doorscan",
        description="DoorScan — Trust-first Linux software auditor",
    )
    parser.add_argument("--version", action="version", version=f"doorscan {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    # inspect
    p_ins = sub.add_parser(
        "inspect",
        help="Inspect a .deb, .AppImage, .tar.*, .zip, .sh, or .run archive (read-only)",
    )
    p_ins.add_argument("archive", help="Path to archive file")
    p_ins.add_argument("--diff-against", help="Explicit previous archive path to diff against")
    p_ins.add_argument("--json", action="store_true", help="Output compact JSON report")
    p_ins.add_argument("--full-json", action="store_true", help="Include raw file & ASAR entries with --json")
    p_ins.add_argument("--no-save", action="store_true", help="Do not persist snapshot to history DB")
    p_ins.add_argument("--no-apt", action="store_true", help="Skip apt-cache provenance lookup")
    p_ins.add_argument("--db", help="Override SQLite history database path")
    p_ins.set_defaults(func=_cmd_inspect)

    # diff
    p_diff = sub.add_parser("diff", help="Diff two archive versions side-by-side")
    p_diff.add_argument("old_archive", help="Path to older archive")
    p_diff.add_argument("new_archive", help="Path to newer archive")
    p_diff.add_argument("--json", action="store_true", help="Output compact JSON report")
    p_diff.add_argument("--full-json", action="store_true", help="Include raw file & ASAR entries with --json")
    p_diff.add_argument("--no-apt", action="store_true", help="Skip apt-cache provenance lookup")
    p_diff.set_defaults(func=_cmd_diff)

    # apt-check
    p_apt = sub.add_parser("apt-check", help="Check pending APT upgrades and audit staged .debs")
    p_apt.add_argument("--download", action="store_true", help="Stage upgradable .debs via apt-get download")
    p_apt.add_argument("--cache-dir", help="Custom directory containing staged .deb files")
    p_apt.add_argument("--json", action="store_true", help="Output JSON report")
    p_apt.add_argument("--no-save", action="store_true", help="Do not persist snapshots to history DB")
    p_apt.add_argument("--db", help="Override SQLite history database path")
    p_apt.set_defaults(func=_cmd_apt_check)

    # flatpak-check
    p_fpk = sub.add_parser(
        "flatpak-check",
        help="Check pending Flatpak updates and audit sandbox permission diffs",
    )
    p_fpk.add_argument(
        "--installed",
        action="store_true",
        help="Also audit currently installed Flatpak applications",
    )
    p_fpk.add_argument("--json", action="store_true", help="Output JSON report")
    p_fpk.set_defaults(func=_cmd_flatpak_check)

    # history
    p_hist = sub.add_parser("history", help="View locally stored inspection history")
    p_hist.add_argument("package", nargs="?", help="Filter by package name")
    p_hist.add_argument("--limit", type=int, default=20, help="Max rows to display")
    p_hist.add_argument("--json", action="store_true", help="Output JSON")
    p_hist.add_argument("--db", help="Override SQLite history database path")
    p_hist.set_defaults(func=_cmd_history)

    # watch
    p_watch = sub.add_parser("watch", help="Watch download folders via Linux inotify and audit new archives")
    p_watch.add_argument("--dir", action="append", help="Directory to watch (repeatable)")
    p_watch.add_argument("--no-notify", action="store_true", help="Disable notify-send desktop alerts")
    p_watch.add_argument("--no-apt", action="store_true", help="Skip apt-cache provenance lookup")
    p_watch.add_argument("--once", help="Audit a single file using watcher logic and exit")
    p_watch.add_argument("--db", help="Override SQLite history database path")
    p_watch.set_defaults(func=_cmd_watch)

    # apt-hook
    p_hook = sub.add_parser(
        "apt-hook",
        help="DPkg::Pre-Install-Pkgs hook handler (warn-only by default)",
    )
    p_hook.add_argument("files", nargs="*", help="Optional .deb paths (otherwise reads Version 2 stdin)")
    p_hook.add_argument(
        "--interactive",
        action="store_true",
        help="Prompt before install on HIGH/CRITICAL findings (only active when stdin is a TTY)",
    )
    p_hook.add_argument("--no-save", action="store_true", help="Do not persist snapshots to history DB")
    p_hook.add_argument("--no-apt", action="store_true", help="Skip apt-cache provenance lookup")
    p_hook.add_argument("--db", help="Override SQLite history database path")
    p_hook.set_defaults(func=_cmd_apt_hook)

    # downloads
    p_dl = sub.add_parser(
        "downloads",
        help="List archives in ~/Downloads, deb_files, and gz_files with audit and dpkg install status",
    )
    p_dl.add_argument("--dir", action="append", help="Directory to scan (repeatable)")
    p_dl.add_argument("--json", action="store_true", help="Output JSON")
    p_dl.add_argument("--db", help="Override SQLite history database path")
    p_dl.set_defaults(func=_cmd_downloads)

    # gui
    p_gui = sub.add_parser("gui", help="Launch the native PyQt6 DoorScan desktop UI")
    p_gui.add_argument("archive", nargs="?", help="Optional archive file to inspect on startup")
    p_gui.add_argument("--db", help="Override SQLite history database path")
    p_gui.set_defaults(func=_cmd_gui)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
