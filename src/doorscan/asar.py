"""Read-only Electron .asar stream parser, diff engine, and JS token scanner."""

from __future__ import annotations

import difflib
import json
import os
import posixpath
import re
import struct
from typing import BinaryIO

from doorscan.binary import (
    HIGH_ENTROPY_MIN_SIZE,
    HIGH_ENTROPY_SAMPLE_BYTES,
    HIGH_ENTROPY_THRESHOLD,
    detect_benign_magic,
    extract_suspicious_native_symbols,
    is_media_font_archive,
    is_native_module_path,
    is_opaque_blob_path,
    shannon_entropy,
)
from doorscan.models import (
    AsarChunkRollup,
    AsarDiff,
    AsarEntry,
    AsarEntryChange,
    AsarManifest,
)

# Max bytes to retain in memory for non-hashed JS files so we can diff added lines cleanly.
MAX_JS_TEXT_BYTES = 512 * 1024
MAX_NATIVE_SCAN_BYTES = 24 * 1024 * 1024
MAX_HEADER_JSON_BYTES = 64 * 1024 * 1024

# Native addon growth thresholds for ASAR-NAT-002
NATIVE_GROWTH_PCT_THRESHOLD = 20.0
NATIVE_GROWTH_BYTES_THRESHOLD = 50 * 1024

# Recognizes content-hashed renderer/bundler chunks like:
#   index.chunk-a1b2c3d4.js, chunk-9f8e7d6c.mjs, vendor.12ab34cd.css, main.abcdef1234.js.map,
#   compile-cache/index.chunk-cd9rah4i.js.x64.jsc (V8 bytecode cache chunks)
_HASHED_CHUNK_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"(?:^|/)[^/]*\.chunk[-.][A-Za-z0-9_-]{6,}\.(?:js|mjs|cjs|css|js\.map|css\.map|js\.(?:x64|arm64|ia32)\.jsc|jsc)$",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:^|/)chunk[-.][A-Za-z0-9_-]{6,}\.(?:js|mjs|cjs|css|js\.map|css\.map|js\.(?:x64|arm64|ia32)\.jsc|jsc)$",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:^|/)[A-Za-z0-9_-]+[.-][0-9a-f]{8,}\.(?:js|mjs|cjs|css|js\.map|css\.map|js\.(?:x64|arm64|ia32)\.jsc|jsc)$",
        re.IGNORECASE,
    ),
    re.compile(r"(?:^|/)[0-9]+\.[0-9a-f]{8,}\.(?:js|mjs|cjs|css|js\.map|css\.map)$", re.IGNORECASE),
    re.compile(r"(?:^|/)[^/]*[-.]v8[-.]chunk[-.][A-Za-z0-9_-]{6,}\.(?:js|mjs|bin|jsc)$", re.IGNORECASE),
    # Hex-prefixed Vite asset modules like assets/v1/c004d524b-DZLMBCIP.js
    re.compile(r"(?:^|/)assets/(?:.+/)?c[0-9a-f]{7,}-[A-Za-z0-9_-]{6,}\.(?:js|mjs|cjs|css|webp)$"),
)

# Vite / Rolldown base64url 8-char hashed renderer/asset bundles:
#   .vite/renderer/about_window/assets/main-B7-neo5c.js
#   .vite/renderer/about_window/assets/impl-yjivc55y.js
#   assets/v1/c7f2d0302-D5TJZDMn.js
#   assets/engine.worker-C19ma1t-.js
_VITE_ASSET_HASH_RE = re.compile(
    r"(?:^|/)(?:\.vite/renderer/[^/]+/)?assets/(?:.+/)?[^/]+-([A-Za-z0-9_-]{8})\.(?:js|mjs|cjs|css|js\.map|css\.map)$"
)
# Dot-separated 8-char base64url chunks like _runtime/_resident.B0ovv3kg.js, _transforms.CK-Dd7F7.js
_DOT_BASE64_CHUNK_RE = re.compile(
    r"(?:^|/)[^/]+\.([A-Za-z0-9_-]{8})\.(?:js|mjs|cjs|css|js\.map|css\.map)$"
)


def _looks_like_base64url_hash(token: str) -> bool:
    """Return True if an 8-char Vite/Rolldown suffix has mixed-case/alnum hash entropy."""
    has_upper = any("A" <= c <= "Z" for c in token)
    has_lower = any("a" <= c <= "z" for c in token)
    has_digit = any("0" <= c <= "9" for c in token)
    has_sym = any(c in "_-" for c in token)
    return (
        (has_upper and (has_lower or has_digit or has_sym))
        or (has_digit and (has_lower or has_upper))
    )

_ENTRYPOINT_BASENAMES: frozenset[str] = frozenset(
    {
        "package.json",
        "main.js",
        "main.cjs",
        "main.mjs",
        "preload.js",
        "preload.cjs",
        "preload.mjs",
        "index.js",
        "index.cjs",
        "index.mjs",
        "electron.js",
        "bootstrap.js",
    }
)

_JS_EXTS: frozenset[str] = frozenset({".js", ".mjs", ".cjs"})

# --- JS detection patterns (Umber Finch / telemetry / anti-analysis) ---

DECRYPT_OR_DYNAMIC_WASM_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("crypto.subtle.decrypt", re.compile(r"crypto\.subtle\.decrypt\b")),
    ("createDecipheriv", re.compile(r"\bcreateDecipheriv\b")),
    ("AES-GCM", re.compile(r"['\"`]AES-GCM['\"`]|AES-GCM")),
    (
        "WebAssembly.instantiate(dynamic buffer)",
        re.compile(
            r"WebAssembly\.instantiate\s*\(\s*(?!['\"])"
            r"(?:[A-Za-z_$][\w$.\[\]()]*|new\s+Uint8Array|Buffer\.from)",
        ),
    ),
)

JS_FP_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("machine-id", re.compile(r"machine-id", re.IGNORECASE)),
    ("dbus-send", re.compile(r"\bdbus-send\b")),
    ("dmidecode", re.compile(r"\bdmidecode\b")),
    ("tpm", re.compile(r"(?:/dev/tpm|\btpm2?_|\btpm\b)", re.IGNORECASE)),
    ("IOPlatformUUID", re.compile(r"\bIOPlatformUUID\b")),
    ("MachineGuid", re.compile(r"\bMachineGuid\b")),
    ("DeviceCheck", re.compile(r"\bDeviceCheck\b")),
)

JS_ANTI_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("isDevToolsOpened", re.compile(r"\bisDevToolsOpened\b")),
    ("inspector.url", re.compile(r"\binspector\.url\b")),
    ("node-inspector", re.compile(r"\bnode-inspector\b")),
    ("/etc/hosts", re.compile(r"/etc/hosts")),
    ("drivers/etc/hosts", re.compile(r"drivers[/\\]+etc[/\\]+hosts", re.IGNORECASE)),
)

JS_TLS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("NODE_TLS_REJECT_UNAUTHORIZED", re.compile(r"\bNODE_TLS_REJECT_UNAUTHORIZED\b")),
    ("rejectUnauthorized: false", re.compile(r"rejectUnauthorized\s*:\s*false\b")),
    ("ignore-certificate-errors", re.compile(r"ignore-certificate-errors")),
)

JS_INPUT_IDLE_RE = re.compile(r"powerMonitor\.getSystemIdleTime\b")
JS_KEYDOWN_RE = re.compile(r"['\"`]keydown['\"`]")
JS_MOUSEDOWN_RE = re.compile(r"['\"`]mousedown['\"`]")
JS_OUTBOUND_NET_RE = re.compile(
    r"(?:\bfetch\s*\(|\bXMLHttpRequest\b|\bhttps?\.request\s*\(|\bnet\.request\s*\(|\baxios\.(?:post|put|request)\s*\()"
)

JS_ENV_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("netstat", re.compile(r"\bnetstat\b")),
    ("/proc/net/tcp", re.compile(r"/proc/net/tcp")),
    ("lsof", re.compile(r"\blsof\b")),
    ("safeStorage.isEncryptionAvailable", re.compile(r"safeStorage\.isEncryptionAvailable\b")),
    (
        "process.env exfiltration",
        re.compile(
            r"(?:JSON\.stringify\s*\(\s*process\.env\b|"
            r"Object\.(?:entries|keys)\s*\(\s*process\.env\b|"
            r"(?:body|data|payload)\s*:\s*.*process\.env\b)"
        ),
    ),
)


def is_hashed_chunk_path(path: str) -> bool:
    norm = path.lstrip("/")
    if any(pat.search(norm) for pat in _HASHED_CHUNK_PATTERNS):
        return True
    m = _VITE_ASSET_HASH_RE.search(norm)
    if m and _looks_like_base64url_hash(m.group(1)):
        return True
    m_dot = _DOT_BASE64_CHUNK_RE.search(norm)
    if m_dot and _looks_like_base64url_hash(m_dot.group(1)):
        return True
    return False


def _is_in_node_modules(path: str) -> bool:
    norm = path.lstrip("/").lower()
    return norm.startswith("node_modules/") or "/node_modules/" in norm


def classify_asar_entry(path: str, entrypoint_main: str = "") -> tuple[str, bool]:
    """Return (category, is_hashed_chunk) for a path inside an .asar archive."""
    norm = posixpath.normpath(path.lstrip("/"))
    base = posixpath.basename(norm).lower()
    _, ext = os.path.splitext(base)

    if entrypoint_main and norm == posixpath.normpath(entrypoint_main.lstrip("/")):
        return "entrypoint", False
    if (
        not _is_in_node_modules(norm)
        and (base in _ENTRYPOINT_BASENAMES or base.startswith("preload.") or base.startswith("main."))
    ):
        if ext in _JS_EXTS or base == "package.json":
            return "entrypoint", False
    if is_native_module_path(norm):
        return "native", False
    if ext == ".wasm":
        return "wasm", False
    if is_hashed_chunk_path(norm):
        return "hashed_chunk", True
    if ext in _JS_EXTS:
        return "js", False
    if is_opaque_blob_path(norm):
        return "opaque_blob", False
    if is_media_font_archive(norm):
        return "asset", False
    return "other", False


def _read_exact(stream: BinaryIO, n: int) -> bytes:
    chunks: list[bytes] = []
    remaining = n
    while remaining > 0:
        buf = stream.read(remaining)
        if not buf:
            break
        chunks.append(buf)
        remaining -= len(buf)
    return b"".join(chunks)


def _skip_bytes(stream: BinaryIO, n: int) -> int:
    skipped = 0
    while skipped < n:
        chunk = stream.read(min(65536, n - skipped))
        if not chunk:
            break
        skipped += len(chunk)
    return skipped


def _flatten_asar_tree(
    node: dict,
    prefix: str,
    out: dict[str, AsarEntry],
) -> None:
    files_map = node.get("files")
    if not isinstance(files_map, dict):
        return
    for name, meta in files_map.items():
        rel = f"{prefix}/{name}" if prefix else name
        if not isinstance(meta, dict):
            continue
        if "files" in meta:
            _flatten_asar_tree(meta, rel, out)
            continue
        if "link" in meta:
            continue
        size = int(meta.get("size", 0))
        unpacked = bool(meta.get("unpacked", False))
        executable = bool(meta.get("executable", False))
        offset_raw = meta.get("offset")
        offset = int(offset_raw) if (offset_raw is not None and not unpacked) else None
        integrity = meta.get("integrity")
        has_integrity = isinstance(integrity, dict) and bool(integrity.get("hash") or integrity.get("blocks"))
        integrity_hash = str(integrity.get("hash", "")) if isinstance(integrity, dict) else ""

        category, is_hashed = classify_asar_entry(rel)
        out[rel] = AsarEntry(
            path=rel,
            size=size,
            offset=offset,
            unpacked=unpacked,
            executable=executable,
            has_integrity=has_integrity,
            integrity_hash=integrity_hash,
            is_hashed_chunk=is_hashed,
            category=category,
        )


def _should_read_entry_bytes(entry: AsarEntry, *, skip_js: bool = False) -> int:
    """Decide how many leading bytes of a packed ASAR entry to inspect (0 = skip)."""
    if entry.unpacked or entry.offset is None or entry.size <= 0:
        return 0
    if entry.category == "native":
        return min(entry.size, MAX_NATIVE_SCAN_BYTES)
    if not skip_js:
        if entry.path == "package.json":
            return min(entry.size, MAX_JS_TEXT_BYTES)
        if entry.category == "entrypoint":
            return min(entry.size, MAX_JS_TEXT_BYTES)
        if entry.category == "js":
            # Skip third-party npm library JS inside node_modules/ (native .node & opaque blobs
            # inside node_modules/ are still inspected by the branches above/below).
            if entry.size <= MAX_JS_TEXT_BYTES and not _is_in_node_modules(entry.path):
                return entry.size
            return 0
    if not is_media_font_archive(entry.path) and entry.size >= HIGH_ENTROPY_MIN_SIZE:
        # Read up to 64 KB for entropy + magic header analysis on opaque/non-media blobs.
        if entry.category in ("opaque_blob", "other", "wasm"):
            return min(entry.size, HIGH_ENTROPY_SAMPLE_BYTES)
    return 0


def parse_asar_stream(
    stream: BinaryIO,
    archive_path: str,
    total_size: int = 0,
) -> AsarManifest:
    """Parse an .asar archive strictly read-only from a sequential binary stream."""
    manifest = AsarManifest(archive_path=archive_path, total_size=total_size)

    head16 = _read_exact(stream, 16)
    if len(head16) < 16:
        manifest.parse_error = "Truncated ASAR header (< 16 bytes)"
        return manifest

    size_pickle_payload, header_pickle_size, _header_payload_size, json_len = struct.unpack("<IIII", head16)
    if size_pickle_payload != 4 or json_len == 0 or json_len > MAX_HEADER_JSON_BYTES:
        manifest.parse_error = (
            f"Invalid ASAR Chromium Pickle header (size_payload={size_pickle_payload}, json_len={json_len})"
        )
        return manifest

    json_bytes = _read_exact(stream, json_len)
    if len(json_bytes) < json_len:
        manifest.parse_error = "Truncated ASAR JSON header"
        return manifest

    try:
        header_obj = json.loads(json_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        manifest.parse_error = f"Failed to decode ASAR JSON header: {exc}"
        return manifest

    data_start = 8 + header_pickle_size
    bytes_read_so_far = 16 + json_len
    if data_start > bytes_read_so_far:
        _skip_bytes(stream, data_start - bytes_read_so_far)
    manifest.header_size = data_start

    entries: dict[str, AsarEntry] = {}
    _flatten_asar_tree(header_obj, "", entries)

    # Walk packed entries sequentially by offset to read samples without seeking or extracting.
    is_node_modules_asar = posixpath.basename(archive_path).lower() == "node_modules.asar"
    to_read: list[tuple[int, int, AsarEntry]] = []
    for entry in entries.values():
        if entry.unpacked:
            manifest.unpacked_paths.append(entry.path)
        else:
            if entry.has_integrity:
                manifest.entries_with_integrity += 1
            else:
                manifest.entries_without_integrity += 1
        read_len = _should_read_entry_bytes(entry, skip_js=is_node_modules_asar)
        if read_len > 0 and entry.offset is not None:
            to_read.append((entry.offset, read_len, entry))

    manifest.unpacked_paths.sort()
    manifest.has_integrity_blocks = manifest.entries_with_integrity > 0

    to_read.sort(key=lambda item: item[0])
    cur_offset = 0
    for target_offset, read_len, entry in to_read:
        if target_offset < cur_offset:
            # Overlapping offsets (rare/malformed); cannot seek backward on non-seekable streams.
            continue
        if target_offset > cur_offset:
            skipped = _skip_bytes(stream, target_offset - cur_offset)
            cur_offset += skipped
            if cur_offset < target_offset:
                break
        sample = _read_exact(stream, read_len)
        cur_offset += len(sample)

        benign_magic, magic_label = detect_benign_magic(sample[:16])
        entry.has_benign_magic = benign_magic
        entry.magic_label = magic_label

        if entry.category == "native":
            entry.suspicious_symbols = extract_suspicious_native_symbols(sample)
        elif entry.path == "package.json" or entry.category in ("entrypoint", "js"):
            # Skip binary files mistakenly ending in .js
            if not benign_magic and b"\x00" not in sample[:256]:
                entry.js_text = sample.decode("utf-8", errors="replace")
        elif (
            entry.size >= HIGH_ENTROPY_MIN_SIZE
            and not is_media_font_archive(entry.path)
            and not benign_magic
        ):
            entry.entropy = shannon_entropy(sample)

    # Check package.json "main" entrypoint so custom entrypoint paths are tagged.
    pkg_entry = entries.get("package.json")
    if pkg_entry and pkg_entry.js_text:
        try:
            pkg_json = json.loads(pkg_entry.js_text)
            main_rel = pkg_json.get("main")
            if isinstance(main_rel, str) and main_rel.strip():
                norm_main = posixpath.normpath(main_rel.strip().lstrip("./"))
                manifest.entrypoint_main = norm_main
                if norm_main in entries:
                    entries[norm_main].category = "entrypoint"
                    entries[norm_main].is_hashed_chunk = False
        except json.JSONDecodeError:
            pass

    manifest.entries = entries
    return manifest


def _chunk_group_name(path: str) -> str:
    lower = path.lower()
    if lower.endswith(".jsc"):
        return "V8 bytecode chunks"
    if lower.endswith(".map"):
        return "Source maps"
    if lower.endswith(".css"):
        return "CSS chunks"
    if lower.endswith((".js", ".mjs", ".cjs")):
        return "JS chunks"
    return "Hashed chunks"


def _extract_added_lines(old_text: str | None, new_text: str | None) -> list[str]:
    if not new_text:
        return []
    if old_text is None:
        return new_text.splitlines()
    if old_text == new_text:
        return []
    added: list[str] = []
    for line in difflib.unified_diff(
        old_text.splitlines(),
        new_text.splitlines(),
        lineterm="",
        n=0,
    ):
        if line.startswith("+") and not line.startswith("+++"):
            added.append(line[1:])
    return added


def diff_asar_manifests(old: AsarManifest, new: AsarManifest) -> AsarDiff:
    """Compare two ASAR manifests, rolling up hashed chunk rotations cleanly."""
    diff = AsarDiff(archive_path=new.archive_path or old.archive_path)

    old_keys = set(old.entries.keys())
    new_keys = set(new.entries.keys())

    added_keys = sorted(new_keys - old_keys)
    removed_keys = sorted(old_keys - new_keys)
    common_keys = sorted(old_keys & new_keys)

    # Track integrity regressions
    if old.has_integrity_blocks and not new.has_integrity_blocks:
        diff.integrity_removed = True

    chunk_groups: dict[str, dict[str, object]] = {}

    for path in added_keys:
        entry = new.entries[path]
        if old.has_integrity_blocks and not entry.unpacked and not entry.has_integrity:
            diff.new_entries_missing_integrity.append(path)

        if entry.is_hashed_chunk or is_hashed_chunk_path(path):
            grp = _chunk_group_name(path)
            bucket = chunk_groups.setdefault(
                grp, {"added": [], "removed": [], "net_bytes": 0}
            )
            bucket["added"].append(path)  # type: ignore[union-attr]
            bucket["net_bytes"] = int(bucket["net_bytes"]) + entry.size
            continue

        diff.added_entries.append(path)
        if entry.category == "native":
            diff.new_native_entries.append(path)
        elif entry.category == "wasm":
            diff.new_wasm_entries.append(path)
        elif (
            entry.category == "opaque_blob"
            and entry.size >= HIGH_ENTROPY_MIN_SIZE
            and not entry.has_benign_magic
            and entry.entropy is not None
            and entry.entropy >= HIGH_ENTROPY_THRESHOLD
        ):
            diff.new_or_modified_high_entropy.append(path)

        if entry.category in ("entrypoint", "js") and entry.js_text:
            diff.js_added_lines[path] = entry.js_text.splitlines()

    for path in removed_keys:
        entry = old.entries[path]
        if entry.is_hashed_chunk or is_hashed_chunk_path(path):
            grp = _chunk_group_name(path)
            bucket = chunk_groups.setdefault(
                grp, {"added": [], "removed": [], "net_bytes": 0}
            )
            bucket["removed"].append(path)  # type: ignore[union-attr]
            bucket["net_bytes"] = int(bucket["net_bytes"]) - entry.size
            continue
        diff.removed_entries.append(path)

    for path in common_keys:
        old_e = old.entries[path]
        new_e = new.entries[path]
        size_delta = new_e.size - old_e.size
        pct_delta = (size_delta / old_e.size * 100.0) if old_e.size > 0 else (100.0 if size_delta > 0 else 0.0)
        new_symbols = sorted(set(new_e.suspicious_symbols) - set(old_e.suspicious_symbols))

        changed = (
            size_delta != 0
            or bool(new_symbols)
            or (old_e.integrity_hash and new_e.integrity_hash and old_e.integrity_hash != new_e.integrity_hash)
            or (old_e.js_text is not None and new_e.js_text is not None and old_e.js_text != new_e.js_text)
            or (old_e.entropy != new_e.entropy)
        )
        if not changed:
            continue

        if new_e.is_hashed_chunk or is_hashed_chunk_path(path):
            grp = _chunk_group_name(path)
            bucket = chunk_groups.setdefault(
                grp, {"added": [], "removed": [], "net_bytes": 0}
            )
            bucket["net_bytes"] = int(bucket["net_bytes"]) + size_delta
            continue

        change = AsarEntryChange(
            path=path,
            old_size=old_e.size,
            new_size=new_e.size,
            size_delta=size_delta,
            pct_delta=round(pct_delta, 2),
            new_symbols=new_symbols,
            entropy_old=old_e.entropy,
            entropy_new=new_e.entropy,
        )
        diff.modified_entries.append(change)

        if new_e.category == "native" and path.lower().endswith(".node"):
            if (
                size_delta >= NATIVE_GROWTH_BYTES_THRESHOLD
                or pct_delta >= NATIVE_GROWTH_PCT_THRESHOLD
                or bool(new_symbols)
            ):
                diff.grown_native_entries.append(change)

        if (
            new_e.category == "opaque_blob"
            and new_e.size >= HIGH_ENTROPY_MIN_SIZE
            and not new_e.has_benign_magic
            and new_e.entropy is not None
            and new_e.entropy >= HIGH_ENTROPY_THRESHOLD
        ):
            diff.new_or_modified_high_entropy.append(path)

        if new_e.category in ("entrypoint", "js") and new_e.js_text is not None:
            added_lines = _extract_added_lines(old_e.js_text, new_e.js_text)
            if added_lines:
                diff.js_added_lines[path] = added_lines

    for grp, bucket in sorted(chunk_groups.items()):
        added_list = list(bucket["added"])  # type: ignore[arg-type]
        removed_list = list(bucket["removed"])  # type: ignore[arg-type]
        diff.chunk_rollups.append(
            AsarChunkRollup(
                group=grp,
                added_count=len(added_list),
                removed_count=len(removed_list),
                net_bytes=int(bucket["net_bytes"]),
                added_files=added_list[:10],
                removed_files=removed_list[:10],
            )
        )

    return diff


def scan_js_sources(
    js_blobs: dict[str, str],
) -> dict[str, list[tuple[str, str, str]]]:
    """Scan selected JS texts (path -> code) and return rule_id -> [(path, label, snippet)].

    Only scan package.json, main/preload entrypoints, and newly added or diff-added
    non-hashed JS chunks (caller controls which texts are passed).
    """
    hits: dict[str, list[tuple[str, str, str]]] = {}

    def record(rule_id: str, path: str, label: str, snippet: str) -> None:
        hits.setdefault(rule_id, []).append((path, label, snippet.strip()[:160]))

    for path, text in js_blobs.items():
        if not text:
            continue
        lines = text.splitlines()

        # Check decryption / dynamic WASM indicators (used for ASAR-ENC-002 co-occurrence)
        for label, pat in DECRYPT_OR_DYNAMIC_WASM_PATTERNS:
            for line in lines:
                if pat.search(line):
                    record("_DECRYPT_WASM", path, label, line)
                    break

        # JS-FP-001: Persistent hardware/OS identity probes
        for label, pat in JS_FP_PATTERNS:
            for line in lines:
                if pat.search(line):
                    record("JS-FP-001", path, label, line)
                    break

        # JS-ANTI-001: Anti-inspection checks
        for label, pat in JS_ANTI_PATTERNS:
            for line in lines:
                if pat.search(line):
                    record("JS-ANTI-001", path, label, line)
                    break

        # JS-TLS-001: TLS/certificate bypasses
        for label, pat in JS_TLS_PATTERNS:
            for line in lines:
                if pat.search(line):
                    record("JS-TLS-001", path, label, line)
                    break

        # JS-INPUT-001: Input activity counting paired with outbound network calls
        has_idle = bool(JS_INPUT_IDLE_RE.search(text))
        has_key_mouse = bool(JS_KEYDOWN_RE.search(text) and JS_MOUSEDOWN_RE.search(text))
        has_outbound = bool(JS_OUTBOUND_NET_RE.search(text))
        if (has_idle or has_key_mouse) and has_outbound:
            trigger = "powerMonitor.getSystemIdleTime + outbound network" if has_idle else "keydown+mousedown + outbound network"
            snippet_line = next(
                (ln for ln in lines if JS_INPUT_IDLE_RE.search(ln) or JS_KEYDOWN_RE.search(ln)),
                trigger,
            )
            record("JS-INPUT-001", path, trigger, snippet_line)

        # JS-ENV-001: Security posture or process/port probing
        for label, pat in JS_ENV_PATTERNS:
            for line in lines:
                if pat.search(line):
                    record("JS-ENV-001", path, label, line)
                    break

    return hits
