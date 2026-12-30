"""Read-only Flatpak update discovery, permission parsing, diffing, and risk rules."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import os
import shutil
import subprocess
from typing import Any

from doorscan.models import Finding, Severity
from doorscan.risk import score_to_severity


@dataclass
class FlatpakPermissions:
    shared: list[str] = field(default_factory=list)
    sockets: list[str] = field(default_factory=list)
    devices: list[str] = field(default_factory=list)
    features: list[str] = field(default_factory=list)
    filesystems: list[str] = field(default_factory=list)
    session_bus: dict[str, str] = field(default_factory=dict)
    system_bus: dict[str, str] = field(default_factory=dict)
    raw_text: str = ""

    def to_tokens(self) -> list[str]:
        """Flatten permissions into sorted canonical `category=value` tokens."""
        tokens: set[str] = set()
        for v in self.shared:
            tokens.add(f"share={v}")
        for v in self.sockets:
            tokens.add(f"socket={v}")
        for v in self.devices:
            tokens.add(f"device={v}")
        for v in self.features:
            tokens.add(f"feature={v}")
        for v in self.filesystems:
            tokens.add(f"filesystem={v}")
        for name, policy in self.session_bus.items():
            if policy and policy != "none":
                tokens.add(f"{policy}-name={name}")
        for name, policy in self.system_bus.items():
            if policy and policy != "none":
                tokens.add(f"system-{policy}-name={name}")
        return sorted(tokens)

    def to_dict(self) -> dict[str, Any]:
        return {
            "shared": list(self.shared),
            "sockets": list(self.sockets),
            "devices": list(self.devices),
            "features": list(self.features),
            "filesystems": list(self.filesystems),
            "session_bus": dict(self.session_bus),
            "system_bus": dict(self.system_bus),
            "tokens": self.to_tokens(),
        }


@dataclass
class FlatpakPermissionDiff:
    added: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    unchanged_count: int = 0
    findings: list[Finding] = field(default_factory=list)
    score: int = 0
    risk_level: str = Severity.LOW.value

    def to_dict(self) -> dict[str, Any]:
        return {
            "added": list(self.added),
            "removed": list(self.removed),
            "unchanged_count": self.unchanged_count,
            "findings": [f.to_dict() for f in self.findings],
            "score": self.score,
            "risk_level": self.risk_level,
        }


@dataclass
class FlatpakAppAudit:
    app_id: str
    name: str = ""
    branch: str = "stable"
    origin: str = ""
    installation: str = "system"
    installed_version: str = ""
    candidate_version: str = ""
    commit: str = ""
    is_update: bool = False
    current_permissions: FlatpakPermissions | None = None
    incoming_permissions: FlatpakPermissions | None = None
    permission_diff: FlatpakPermissionDiff | None = None
    findings: list[Finding] = field(default_factory=list)
    score: int = 0
    risk_level: str = Severity.LOW.value

    def to_dict(self) -> dict[str, Any]:
        return {
            "app_id": self.app_id,
            "name": self.name,
            "branch": self.branch,
            "origin": self.origin,
            "installation": self.installation,
            "installed_version": self.installed_version,
            "candidate_version": self.candidate_version,
            "commit": self.commit,
            "is_update": self.is_update,
            "current_permissions": self.current_permissions.to_dict() if self.current_permissions else None,
            "incoming_permissions": self.incoming_permissions.to_dict() if self.incoming_permissions else None,
            "permission_diff": self.permission_diff.to_dict() if self.permission_diff else None,
            "findings": [f.to_dict() for f in self.findings],
            "score": self.score,
            "risk_level": self.risk_level,
        }


def is_flatpak_available() -> bool:
    return shutil.which("flatpak") is not None


def _split_semicolon(val: str) -> list[str]:
    """Parse Flatpak semicolon lists, dropping negated entries (e.g. `!host`)."""
    items: list[str] = []
    for raw in val.split(";"):
        tok = raw.strip()
        if not tok or tok.startswith("!"):
            continue
        items.append(tok)
    return sorted(set(items))


def parse_flatpak_permissions(ini_text: str) -> FlatpakPermissions:
    """Parse `flatpak info --show-permissions` or `flatpak remote-info --show-metadata` INI text."""
    perms = FlatpakPermissions(raw_text=ini_text)
    section = ""
    for raw_line in ini_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
            continue
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()

        if section == "Context":
            if key == "shared":
                perms.shared = _split_semicolon(val)
            elif key == "sockets":
                perms.sockets = _split_semicolon(val)
            elif key == "devices":
                perms.devices = _split_semicolon(val)
            elif key == "features":
                perms.features = _split_semicolon(val)
            elif key == "filesystems":
                perms.filesystems = _split_semicolon(val)
        elif section == "Session Bus Policy":
            perms.session_bus[key] = val
        elif section == "System Bus Policy":
            perms.system_bus[key] = val

    return perms


def _classify_permission_token(token: str) -> tuple[str, str, int, str] | None:
    """Return (rule_id, severity, score, title) if a canonical permission token is risky."""
    low = token.lower()

    # Broad host filesystem access
    if low in (
        "filesystem=host",
        "filesystem=host:rw",
        "filesystem=host:create",
        "filesystem=host-os",
        "filesystem=host-os:rw",
        "filesystem=host-etc",
        "filesystem=host-etc:rw",
        "filesystem=/",
        "filesystem=/:rw",
    ):
        return (
            "FPK-FS-001",
            Severity.HIGH.value,
            45,
            "Broad host filesystem access",
        )

    # Full home or sensitive credential/autostart directories
    if (
        low in ("filesystem=home", "filesystem=home:rw", "filesystem=home:create")
        or low.startswith(
            (
                "filesystem=~/.ssh",
                "filesystem=~/.gnupg",
                "filesystem=~/.config/autostart",
                "filesystem=xdg-config/autostart",
                "filesystem=~/.local/share/applications",
                "filesystem=~/.bashrc",
            )
        )
    ):
        return (
            "FPK-FS-002",
            Severity.MEDIUM.value,
            25,
            "Home directory or sensitive user config/credential access",
        )

    # Sandbox-escape D-Bus policies
    if low in (
        "socket=system-bus",
        "socket=session-bus",
        "talk-name=org.freedesktop.flatpak",
        "own-name=org.freedesktop.flatpak",
        "talk-name=org.freedesktop.systemd1",
        "system-talk-name=org.freedesktop.systemd1",
        "talk-name=*",
        "system-talk-name=*",
    ) or low.startswith(("talk-name=org.freedesktop.flatpak.", "system-talk-name=org.freedesktop.udisks2")):
        return (
            "FPK-BUS-001",
            Severity.HIGH.value,
            45,
            "Unrestricted or sandbox-escape D-Bus access",
        )

    # Broad device access
    if low in ("device=all", "device=kvm"):
        return (
            "FPK-DEV-001",
            Severity.MEDIUM.value,
            25,
            "Broad host device access",
        )

    # Sensitive sockets (SSH/GPG agents, smartcards, printers)
    if low in ("socket=ssh-auth", "socket=gpg-agent", "socket=pcsc"):
        return (
            "FPK-SOCK-001",
            Severity.MEDIUM.value,
            20,
            "Access to host authentication or credential agent socket",
        )

    # Network or legacy X11 socket
    if low in ("share=network", "socket=x11"):
        return (
            "FPK-NET-001",
            Severity.LOW.value,
            10,
            "Network or legacy X11 display socket access",
        )

    return None


def evaluate_flatpak_permissions(
    perms: FlatpakPermissions,
    *,
    app_id: str = "",
) -> tuple[list[Finding], int, str]:
    """Evaluate a single Flatpak permission set and return (findings, score, risk_level)."""
    grouped: dict[str, tuple[str, int, str, list[str]]] = {}
    for tok in perms.to_tokens():
        hit = _classify_permission_token(tok)
        if hit is None:
            continue
        rule_id, sev, pts, title = hit
        bucket = grouped.get(rule_id)
        if bucket is None:
            grouped[rule_id] = (sev, pts, title, [tok])
        else:
            bucket[3].append(tok)

    findings: list[Finding] = []
    total_score = 0
    for rule_id, (sev, pts, title, tokens) in grouped.items():
        total_score += pts
        findings.append(
            Finding(
                rule_id=rule_id,
                severity=sev,
                score=pts,
                title=title,
                detail=f"Flatpak '{app_id or 'app'}' requests {', '.join(tokens)}",
                category="flatpak_permission",
                path=app_id or None,
                evidence=", ".join(tokens),
            )
        )

    findings.sort(key=lambda f: (-Severity(f.severity).rank, -f.score, f.rule_id))
    return findings, total_score, score_to_severity(total_score).value


def diff_flatpak_permissions(
    current: FlatpakPermissions,
    incoming: FlatpakPermissions,
    *,
    app_id: str = "",
) -> FlatpakPermissionDiff:
    """Compare installed vs. incoming Flatpak permissions and flag newly added escalations."""
    cur_set = set(current.to_tokens())
    inc_set = set(incoming.to_tokens())
    added = sorted(inc_set - cur_set)
    removed = sorted(cur_set - inc_set)
    unchanged = len(cur_set & inc_set)

    grouped: dict[str, tuple[str, int, str, list[str]]] = {}
    escalated_tokens: list[str] = []

    for tok in added:
        hit = _classify_permission_token(tok)
        if hit is None:
            continue
        rule_id, sev, pts, title = hit
        bucket = grouped.get(rule_id)
        if bucket is None:
            grouped[rule_id] = (sev, pts, f"Update adds: {title}", [tok])
        else:
            bucket[3].append(tok)
        if rule_id in ("FPK-FS-001", "FPK-FS-002", "FPK-BUS-001", "FPK-DEV-001", "FPK-SOCK-001"):
            escalated_tokens.append(tok)

    findings: list[Finding] = []
    total_score = 0
    for rule_id, (sev, pts, title, tokens) in grouped.items():
        total_score += pts
        findings.append(
            Finding(
                rule_id=rule_id,
                severity=sev,
                score=pts,
                title=title,
                detail=f"Incoming update for '{app_id or 'app'}' adds {', '.join(tokens)}",
                category="flatpak_permission_diff",
                path=app_id or None,
                evidence=", ".join(tokens),
            )
        )

    if escalated_tokens:
        total_score += 35
        findings.append(
            Finding(
                rule_id="FPK-ESC-001",
                severity=Severity.HIGH.value,
                score=35,
                title="Flatpak update escalates sandbox permissions",
                detail=f"Newly added high-impact permissions: {', '.join(escalated_tokens)}",
                category="flatpak_permission_diff",
                path=app_id or None,
                evidence=", ".join(escalated_tokens),
            )
        )

    findings.sort(key=lambda f: (-Severity(f.severity).rank, -f.score, f.rule_id))
    return FlatpakPermissionDiff(
        added=added,
        removed=removed,
        unchanged_count=unchanged,
        findings=findings,
        score=total_score,
        risk_level=score_to_severity(total_score).value,
    )


def _run_flatpak(args: list[str], timeout: int = 20) -> str | None:
    if not is_flatpak_available():
        return None
    try:
        proc = subprocess.run(
            ["flatpak", *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env={**os.environ, "LC_ALL": "C"},
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout


def parse_flatpak_list_tsv(output: str) -> list[dict[str, str]]:
    """Parse tab-separated `flatpak list --app --columns=application,name,version,branch,origin,installation,commit`."""
    rows: list[dict[str, str]] = []
    for raw in output.splitlines():
        if not raw.strip():
            continue
        cols = raw.split("\t")
        if len(cols) < 5:
            continue
        rows.append(
            {
                "app_id": cols[0].strip(),
                "name": cols[1].strip() if len(cols) > 1 else cols[0].strip(),
                "version": cols[2].strip() if len(cols) > 2 else "",
                "branch": cols[3].strip() if len(cols) > 3 else "stable",
                "origin": cols[4].strip() if len(cols) > 4 else "",
                "installation": cols[5].strip() if len(cols) > 5 else "system",
                "commit": cols[6].strip() if len(cols) > 6 else "",
            }
        )
    return rows


def parse_flatpak_updates_tsv(output: str, installation: str = "system") -> list[dict[str, str]]:
    """Parse `flatpak remote-ls --updates --app --columns=application,name,version,branch,origin,commit`."""
    rows: list[dict[str, str]] = []
    for raw in output.splitlines():
        if not raw.strip():
            continue
        cols = raw.split("\t")
        if len(cols) < 4:
            continue
        rows.append(
            {
                "app_id": cols[0].strip(),
                "name": cols[1].strip() if len(cols) > 1 else cols[0].strip(),
                "candidate_version": cols[2].strip() if len(cols) > 2 else "",
                "branch": cols[3].strip() if len(cols) > 3 else "stable",
                "origin": cols[4].strip() if len(cols) > 4 else "",
                "commit": cols[5].strip() if len(cols) > 5 else "",
                "installation": installation,
            }
        )
    return rows


def get_installed_flatpak_permissions(
    app_id: str,
    branch: str = "stable",
    installation: str = "system",
) -> FlatpakPermissions | None:
    flag = "--user" if installation == "user" else "--system"
    ref = f"{app_id}//{branch}" if branch else app_id
    out = _run_flatpak(["info", "--show-permissions", flag, ref])
    if out is None:
        return None
    return parse_flatpak_permissions(out)


def get_remote_flatpak_permissions(
    origin: str,
    app_id: str,
    branch: str = "stable",
    installation: str = "system",
) -> FlatpakPermissions | None:
    if not origin:
        return None
    flag = "--user" if installation == "user" else "--system"
    ref = f"app/{app_id}/x86_64/{branch}" if "/" not in app_id else app_id
    out = _run_flatpak(["remote-info", "--show-metadata", flag, origin, ref], timeout=25)
    if out is None:
        # Fallback to short app_id//branch ref for non-x86_64 arches
        out = _run_flatpak(["remote-info", "--show-metadata", flag, origin, f"{app_id}//{branch}"], timeout=25)
    if out is None:
        return None
    return parse_flatpak_permissions(out)


def list_installed_flatpaks() -> list[dict[str, str]]:
    out = _run_flatpak(
        ["list", "--app", "--columns=application,name,version,branch,origin,installation,active"]
    )
    if not out:
        return []
    return parse_flatpak_list_tsv(out)


def check_flatpak_updates(*, include_installed: bool = False) -> list[FlatpakAppAudit]:
    """Discover pending Flatpak updates (with permission diffs) and optionally installed apps."""
    if not is_flatpak_available():
        return []

    installed_list = list_installed_flatpaks()
    installed_map = {
        (item["app_id"], item["branch"], item["installation"]): item for item in installed_list
    }

    results: list[FlatpakAppAudit] = []
    seen_keys: set[tuple[str, str, str]] = set()

    for installation in ("system", "user"):
        flag = "--user" if installation == "user" else "--system"
        base_args = [
            "remote-ls",
            "--updates",
            "--app",
            flag,
            "--columns=application,name,version,branch,origin,commit",
        ]
        out = _run_flatpak(base_args, timeout=30)
        if out is None:
            # Offline fallback to cached remote summary
            out = _run_flatpak(["remote-ls", "--cached", *base_args[1:]], timeout=15)
        if not out:
            continue
        for upd in parse_flatpak_updates_tsv(out, installation=installation):
            key = (upd["app_id"], upd["branch"], installation)
            if key in seen_keys:
                continue
            seen_keys.add(key)
            inst = installed_map.get(key)
            cur_perms = get_installed_flatpak_permissions(upd["app_id"], upd["branch"], installation)
            inc_perms = get_remote_flatpak_permissions(
                upd["origin"] or (inst["origin"] if inst else ""),
                upd["app_id"],
                upd["branch"],
                installation,
            )

            pdiff: FlatpakPermissionDiff | None = None
            findings: list[Finding] = []
            score = 0
            risk = Severity.LOW.value
            if cur_perms is not None and inc_perms is not None:
                pdiff = diff_flatpak_permissions(cur_perms, inc_perms, app_id=upd["app_id"])
                findings = pdiff.findings
                score = pdiff.score
                risk = pdiff.risk_level
            elif inc_perms is not None:
                findings, score, risk = evaluate_flatpak_permissions(inc_perms, app_id=upd["app_id"])
            elif cur_perms is not None:
                findings, score, risk = evaluate_flatpak_permissions(cur_perms, app_id=upd["app_id"])

            results.append(
                FlatpakAppAudit(
                    app_id=upd["app_id"],
                    name=upd["name"] or (inst["name"] if inst else upd["app_id"]),
                    branch=upd["branch"],
                    origin=upd["origin"] or (inst["origin"] if inst else ""),
                    installation=installation,
                    installed_version=inst["version"] if inst else "",
                    candidate_version=upd["candidate_version"] or upd["commit"][:10],
                    commit=upd["commit"],
                    is_update=True,
                    current_permissions=cur_perms,
                    incoming_permissions=inc_perms,
                    permission_diff=pdiff,
                    findings=findings,
                    score=score,
                    risk_level=risk,
                )
            )

    if include_installed:
        for item in installed_list:
            key = (item["app_id"], item["branch"], item["installation"])
            if key in seen_keys:
                continue
            cur_perms = get_installed_flatpak_permissions(
                item["app_id"], item["branch"], item["installation"]
            )
            findings, score, risk = (
                evaluate_flatpak_permissions(cur_perms, app_id=item["app_id"])
                if cur_perms is not None
                else ([], 0, Severity.LOW.value)
            )
            results.append(
                FlatpakAppAudit(
                    app_id=item["app_id"],
                    name=item["name"] or item["app_id"],
                    branch=item["branch"],
                    origin=item["origin"],
                    installation=item["installation"],
                    installed_version=item["version"],
                    candidate_version="",
                    commit=item["commit"],
                    is_update=False,
                    current_permissions=cur_perms,
                    incoming_permissions=None,
                    permission_diff=None,
                    findings=findings,
                    score=score,
                    risk_level=risk,
                )
            )

    results.sort(key=lambda a: (0 if a.is_update else 1, -a.score, a.app_id))
    return results
