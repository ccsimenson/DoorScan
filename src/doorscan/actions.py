"""Explicit user-confirmed install, hold/pin, Flatpak update, and quarantine actions."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import re
import shutil
import subprocess
from typing import Callable

_DEB_PKG_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]+$")
_FLATPAK_ID_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*(?:\.[A-Za-z_][A-Za-z0-9_-]*)+$")
_FLATPAK_BRANCH_RE = re.compile(r"^[A-Za-z0-9._-]+$")


@dataclass
class ActionResult:
    ok: bool
    action: str
    command: list[str]
    returncode: int
    output: str
    message: str


def validate_deb_package_name(name: str) -> str:
    cleaned = name.strip()
    if not _DEB_PKG_NAME_RE.match(cleaned):
        raise ValueError(f"Invalid Debian package name: {name!r}")
    return cleaned


def validate_flatpak_ref(app_id: str, branch: str = "stable") -> tuple[str, str]:
    aid = app_id.strip()
    br = branch.strip() or "stable"
    if not _FLATPAK_ID_RE.match(aid):
        raise ValueError(f"Invalid Flatpak application ID: {app_id!r}")
    if not _FLATPAK_BRANCH_RE.match(br):
        raise ValueError(f"Invalid Flatpak branch: {branch!r}")
    return aid, br


def build_apt_update_command() -> list[str]:
    """Build a safe argv list to refresh APT repository package lists via pkexec."""
    return ["pkexec", "apt-get", "update"]


def build_install_deb_command(deb_path: Path | str) -> list[str]:
    """Build a safe argv list to install a local .deb via pkexec + apt-get."""
    resolved = Path(deb_path).expanduser().resolve()
    if not resolved.is_file() or resolved.suffix.lower() != ".deb":
        raise ValueError(f"Expected an existing .deb file: {deb_path}")
    return ["pkexec", "apt-get", "install", "-y", str(resolved)]


def build_upgrade_apt_command(package_name: str) -> list[str]:
    """Build a safe argv list to upgrade a single APT package via pkexec."""
    pkg = validate_deb_package_name(package_name)
    return ["pkexec", "apt-get", "install", "--only-upgrade", "-y", pkg]


def build_hold_command(package_name: str, *, hold: bool = True) -> list[str]:
    """Build a safe argv list to hold or unhold an APT package via pkexec + apt-mark."""
    pkg = validate_deb_package_name(package_name)
    verb = "hold" if hold else "unhold"
    return ["pkexec", "apt-mark", verb, pkg]


def build_flatpak_update_command(
    app_id: str,
    *,
    branch: str = "stable",
    installation: str = "system",
) -> list[str]:
    """Build a safe argv list to update a single Flatpak app (uses Flatpak's native polkit)."""
    aid, br = validate_flatpak_ref(app_id, branch)
    scope_flag = "--user" if installation == "user" else "--system"
    return ["flatpak", "update", "-y", scope_flag, f"{aid}//{br}"]


def list_held_apt_packages() -> set[str]:
    """Read-only query of currently held APT packages via `apt-mark showhold`."""
    try:
        proc = subprocess.run(
            ["apt-mark", "showhold"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
            env={**os.environ, "LC_ALL": "C"},
        )
    except (OSError, subprocess.SubprocessError):
        return set()
    if proc.returncode != 0:
        return set()
    return {line.strip() for line in proc.stdout.splitlines() if line.strip()}


def quarantine_dir() -> Path:
    xdg_data = os.environ.get("XDG_DATA_HOME")
    base = Path(xdg_data) if xdg_data else Path.home() / ".local" / "share"
    return base / "doorscan" / "rejected"


def quarantine_archive(path: Path | str, *, dest_dir: Path | None = None) -> Path:
    """Move a rejected downloaded archive into ~/.local/share/doorscan/rejected/ safely."""
    src = Path(path).expanduser().resolve()
    if not src.is_file():
        raise FileNotFoundError(f"Archive not found: {src}")
    target_dir = Path(dest_dir) if dest_dir is not None else quarantine_dir()
    target_dir.mkdir(parents=True, exist_ok=True)

    dest = target_dir / src.name
    counter = 1
    while dest.exists():
        dest = target_dir / f"{src.stem}_{counter}{src.suffix}"
        counter += 1

    shutil.move(str(src), str(dest))
    return dest


_APT_LOCK_PATTERNS: tuple[str, ...] = (
    "could not get lock",
    "unable to acquire the dpkg frontend lock",
    "is locked by another process",
    "unable to lock directory",
    "could not open lock file",
)


def classify_command_error(command: list[str], returncode: int, output: str, action: str) -> str:
    """Map common pkexec and APT/dpkg failure states to clear, human-friendly messages."""
    if returncode == 0:
        return f"{action} succeeded."
    is_pkexec = bool(command) and Path(command[0]).name == "pkexec"
    if is_pkexec and returncode == 126:
        return "Authentication cancelled by user."
    if is_pkexec and returncode == 127:
        return "Authorization failed or denied by PolicyKit."
    lower_out = output.lower()
    if any(pat in lower_out for pat in _APT_LOCK_PATTERNS):
        return (
            "APT/dpkg is currently busy (another package manager or unattended-upgrades "
            "holds the lock). Wait a moment and retry."
        )
    return f"{action} exited with status {returncode}."


def run_streaming_command(
    action: str,
    command: list[str],
    *,
    on_line: Callable[[str], None] | None = None,
    timeout: int = 600,
) -> ActionResult:
    """Execute a validated argv command (never shell=True) and stream merged output lines."""
    collected: list[str] = []
    try:
        with subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
            env={**os.environ, "LC_ALL": "C"},
        ) as proc:
            assert proc.stdout is not None
            for line in proc.stdout:
                cleaned = line.rstrip("\r\n")
                collected.append(cleaned)
                if on_line is not None:
                    on_line(cleaned)
            proc.stdout.close()
            rc = proc.wait(timeout=timeout)
    except OSError as exc:
        return ActionResult(
            ok=False,
            action=action,
            command=list(command),
            returncode=-1,
            output=str(exc),
            message=f"Failed to launch {command[0]}: {exc}",
        )
    except subprocess.TimeoutExpired:
        return ActionResult(
            ok=False,
            action=action,
            command=list(command),
            returncode=-1,
            output="\n".join(collected),
            message=f"Command timed out after {timeout}s",
        )

    ok = rc == 0
    joined_output = "\n".join(collected)
    msg = classify_command_error(command, rc, joined_output, action)
    return ActionResult(
        ok=ok,
        action=action,
        command=list(command),
        returncode=rc,
        output=joined_output,
        message=msg,
    )
