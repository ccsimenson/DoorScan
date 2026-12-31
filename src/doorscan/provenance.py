"""APT provenance and repository/keyring classifier (.list + DEB822 .sources)."""

from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path
import re
import subprocess
from urllib.parse import urlparse

from doorscan.models import Provenance, RepoClass

OFFICIAL_HOST_SUFFIXES: tuple[str, ...] = (
    "archive.ubuntu.com",
    "security.ubuntu.com",
    "ports.ubuntu.com",
    "archive.canonical.com",
    "deb.debian.org",
    "security.debian.org",
    "ftp.debian.org",
    "cdn-fastly.deb.debian.org",
)


@dataclass
class AptSourceEntry:
    source_file: str
    uris: list[str] = field(default_factory=list)
    suites: list[str] = field(default_factory=list)
    components: list[str] = field(default_factory=list)
    signed_by: str = ""
    enabled: bool = True


@dataclass
class AptPolicyInfo:
    installed: str = ""
    candidate: str = ""
    repo_uri: str = ""
    suite: str = ""
    origin_line: str = ""


def is_official_repo_uri(uri: str) -> bool:
    """Return True if the URI host belongs to an official Ubuntu/Debian archive."""
    if not uri:
        return False
    parsed = urlparse(uri if "://" in uri else f"http://{uri}")
    host = (parsed.hostname or "").lower()
    if not host:
        return False
    for suffix in OFFICIAL_HOST_SUFFIXES:
        if host == suffix or host.endswith("." + suffix):
            return True
    return False


def parse_list_file(path: Path) -> list[AptSourceEntry]:
    """Parse a legacy APT .list file."""
    entries: list[AptSourceEntry] = []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return entries

    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or not line.startswith("deb"):
            continue
        if line.startswith("deb-src"):
            continue
        signed_by = ""
        rest = line[3:].strip()
        if rest.startswith("["):
            end_bracket = rest.find("]")
            if end_bracket != -1:
                opts = rest[1:end_bracket]
                m = re.search(r"signed-by=([^\s]+)", opts, re.IGNORECASE)
                if m:
                    signed_by = m.group(1)
                rest = rest[end_bracket + 1 :].strip()
        parts = rest.split()
        if len(parts) >= 2:
            entries.append(
                AptSourceEntry(
                    source_file=str(path),
                    uris=[parts[0].rstrip("/")],
                    suites=[parts[1]],
                    components=parts[2:],
                    signed_by=signed_by,
                )
            )
    return entries


def parse_deb822_sources_file(path: Path) -> list[AptSourceEntry]:
    """Parse an Ubuntu/Debian DEB822 .sources file (handling multiline Signed-By)."""
    entries: list[AptSourceEntry] = []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return entries

    stanzas = re.split(r"\n\s*\n", text.strip())
    for stanza in stanzas:
        fields: dict[str, str] = {}
        current_key: str | None = None
        for raw in stanza.splitlines():
            if raw.lstrip().startswith("#"):
                continue
            if raw.startswith((" ", "\t")) and current_key is not None:
                fields[current_key] = fields[current_key] + "\n" + raw.strip()
            elif ":" in raw:
                key, val = raw.split(":", 1)
                current_key = key.strip().lower()
                fields[current_key] = val.strip()
        if not fields:
            continue
        types = fields.get("types", "").split()
        if types and "deb" not in types:
            continue
        enabled = fields.get("enabled", "yes").strip().lower() not in ("no", "false", "0")
        if not enabled:
            continue
        uris = [u.rstrip("/") for u in fields.get("uris", "").split() if u]
        suites = fields.get("suites", "").split()
        components = fields.get("components", "").split()
        signed_by_raw = fields.get("signed-by", "").strip()
        if "BEGIN PGP PUBLIC KEY BLOCK" in signed_by_raw:
            signed_by = "<inline-pgp-key>"
        else:
            signed_by = " ".join(signed_by_raw.split())
        if uris:
            entries.append(
                AptSourceEntry(
                    source_file=str(path),
                    uris=uris,
                    suites=suites,
                    components=components,
                    signed_by=signed_by,
                    enabled=enabled,
                )
            )
    return entries


def load_apt_sources(
    sources_list: str | Path = "/etc/apt/sources.list",
    sources_dir: str | Path = "/etc/apt/sources.list.d",
) -> list[AptSourceEntry]:
    """Load all configured APT source entries from .list and DEB822 .sources files."""
    entries: list[AptSourceEntry] = []
    sl_path = Path(sources_list)
    if sl_path.is_file():
        entries.extend(parse_list_file(sl_path))

    sd_path = Path(sources_dir)
    if sd_path.is_dir():
        for child in sorted(sd_path.iterdir()):
            if not child.is_file():
                continue
            if child.suffix == ".list":
                entries.extend(parse_list_file(child))
            elif child.suffix == ".sources":
                entries.extend(parse_deb822_sources_file(child))
    return entries


def parse_apt_policy(output: str) -> AptPolicyInfo:
    """Parse `apt-cache policy <package>` stdout."""
    info = AptPolicyInfo()
    lines = output.splitlines()
    in_table = False
    for raw in lines:
        line = raw.strip()
        if line.startswith("Installed:"):
            val = line.split(":", 1)[1].strip()
            info.installed = "" if val == "(none)" else val
        elif line.startswith("Candidate:"):
            val = line.split(":", 1)[1].strip()
            info.candidate = "" if val == "(none)" else val
        elif line.startswith("Version table:"):
            in_table = True
        elif in_table and line:
            # Repo origin lines look like:
            #   500 http://archive.ubuntu.com/ubuntu noble/main amd64 Packages
            #   100 /var/lib/dpkg/status
            m = re.match(r"^\d+\s+(https?://\S+)\s+(\S+)", line)
            if m and not info.repo_uri:
                info.repo_uri = m.group(1).rstrip("/")
                info.suite = m.group(2)
                info.origin_line = line
    return info


def query_apt_policy(package_name: str) -> AptPolicyInfo:
    """Invoke `apt-cache policy <package>` safely (returns empty info on failure)."""
    if not package_name or not re.match(r"^[a-zA-Z0-9][a-zA-Z0-9.+\-:~]*$", package_name):
        return AptPolicyInfo()
    try:
        proc = subprocess.run(
            ["apt-cache", "policy", package_name],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
            env={**os.environ, "LC_ALL": "C"},
        )
    except (OSError, subprocess.SubprocessError):
        return AptPolicyInfo()
    if proc.returncode != 0:
        return AptPolicyInfo()
    return parse_apt_policy(proc.stdout)


def _match_source_entry(repo_uri: str, sources: list[AptSourceEntry]) -> AptSourceEntry | None:
    if not repo_uri:
        return None
    norm = repo_uri.rstrip("/")
    for entry in sources:
        for uri in entry.uris:
            u = uri.rstrip("/")
            if norm == u or norm.startswith(u + "/") or u.startswith(norm + "/"):
                return entry
    # Host fallback
    host = (urlparse(norm).hostname or "").lower()
    if host:
        for entry in sources:
            for uri in entry.uris:
                if (urlparse(uri).hostname or "").lower() == host:
                    return entry
    return None


def query_installed_deb_versions() -> dict[str, str]:
    """Return {package_name: installed_version} for all installed dpkg packages (~15ms, read-only)."""
    try:
        proc = subprocess.run(
            ["dpkg-query", "-W", "-f=${Package}\t${Status}\t${Version}\n"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
            env={**os.environ, "LC_ALL": "C"},
        )
    except (OSError, subprocess.SubprocessError):
        return {}
    if proc.returncode != 0:
        return {}
    return parse_dpkg_installed_tsv(proc.stdout)


def parse_dpkg_installed_tsv(output: str) -> dict[str, str]:
    """Parse `dpkg-query -W -f=${Package}\\t${Status}\\t${Version}\\n` stdout."""
    installed: dict[str, str] = {}
    for raw in output.splitlines():
        if not raw.strip():
            continue
        parts = raw.split("\t")
        if len(parts) < 3:
            continue
        pkg, status, ver = parts[0].strip(), parts[1].strip(), parts[2].strip()
        if "install ok installed" in status and pkg and ver:
            installed[pkg] = ver
    return installed


def classify_install_relation(archive_version: str, installed_version: str) -> str:
    """Compare a .deb version against the currently installed version via `dpkg --compare-versions`.

    Returns one of: 'not_installed', 'installed_same', 'upgrade', 'older', 'installed'.
    """
    if not installed_version:
        return "not_installed"
    if not archive_version or archive_version == "unknown":
        return "installed"
    if archive_version == installed_version:
        return "installed_same"
    try:
        gt = subprocess.run(
            ["dpkg", "--compare-versions", archive_version, "gt", installed_version],
            capture_output=True,
            timeout=5,
            check=False,
        )
        if gt.returncode == 0:
            return "upgrade"
        lt = subprocess.run(
            ["dpkg", "--compare-versions", archive_version, "lt", installed_version],
            capture_output=True,
            timeout=5,
            check=False,
        )
        if lt.returncode == 0:
            return "older"
        eq = subprocess.run(
            ["dpkg", "--compare-versions", archive_version, "eq", installed_version],
            capture_output=True,
            timeout=5,
            check=False,
        )
        if eq.returncode == 0:
            return "installed_same"
    except (OSError, subprocess.SubprocessError):
        pass
    return "installed"


def format_install_status(relation: str, installed_version: str = "") -> str:
    """Human-readable label for a package's local dpkg install state."""
    if relation == "installed_same":
        return "Installed (same)"
    if relation == "upgrade":
        return f"Upgrade (installed {installed_version})" if installed_version else "Upgrade"
    if relation == "older":
        return f"Older (installed {installed_version})" if installed_version else "Older"
    if relation == "installed":
        return f"Installed ({installed_version})" if installed_version else "Installed"
    return "Not installed"


def resolve_provenance(
    package_name: str,
    archive_format: str = "deb",
    policy: AptPolicyInfo | None = None,
    sources: list[AptSourceEntry] | None = None,
    query_system: bool = True,
) -> Provenance:
    """Determine Official Distro vs. Third-Party Vendor vs. Local provenance."""
    if archive_format != "deb":
        return Provenance(
            classification=RepoClass.LOCAL.value,
            notes=["Non-DEB archive; no APT repository provenance available"],
        )

    if policy is None and query_system:
        policy = query_apt_policy(package_name)
    if policy is None:
        policy = AptPolicyInfo()

    if sources is None and query_system:
        sources = load_apt_sources()
    if sources is None:
        sources = []

    prov = Provenance(
        installed_version=policy.installed,
        candidate_version=policy.candidate,
        repo_uri=policy.repo_uri,
        suite=policy.suite,
    )

    if not policy.repo_uri:
        prov.classification = RepoClass.LOCAL.value
        prov.notes.append("Package not backed by any configured APT repository")
        return prov

    matched = _match_source_entry(policy.repo_uri, sources)
    if matched:
        prov.source_file = matched.source_file
        prov.keyring = matched.signed_by

    if is_official_repo_uri(policy.repo_uri):
        prov.classification = RepoClass.OFFICIAL.value
        prov.origin = urlparse(policy.repo_uri).hostname or ""
    else:
        prov.classification = RepoClass.THIRD_PARTY.value
        prov.origin = urlparse(policy.repo_uri).hostname or ""
        if not prov.keyring:
            prov.notes.append("Third-party APT repository without explicit Signed-By keyring")

    return prov
