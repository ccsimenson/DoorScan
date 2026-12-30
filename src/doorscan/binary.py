"""Binary inspection helpers: Shannon entropy, magic headers, and ELF symbol scanning."""

from __future__ import annotations

from collections import Counter
import math
import os
import re
import struct

HIGH_ENTROPY_MIN_SIZE = 16 * 1024  # 16 KB
HIGH_ENTROPY_SAMPLE_BYTES = 64 * 1024  # 64 KB
HIGH_ENTROPY_THRESHOLD = 7.8

# Benign magic headers explicitly exempt from high-entropy opaque payload flags.
BENIGN_MAGIC_PREFIXES: tuple[tuple[bytes, str], ...] = (
    (b"\x89PNG", "PNG"),
    (b"\xff\xd8\xff", "JPEG"),
    (b"\x00asm", "WASM"),
    (b"\x7fELF", "ELF"),
    (b"PK\x03\x04", "ZIP"),
    (b"\x1f\x8b", "GZIP"),
    (b"GIF87a", "GIF"),
    (b"GIF89a", "GIF"),
    (b"wOF2", "WOFF2"),
    (b"wOFF", "WOFF"),
    (b"OTTO", "OTF"),
    (b"OggS", "OGG"),
    (b"ID3", "MP3"),
    (b"RIFF", "RIFF"),
    (b"\xfd7zXZ\x00", "XZ"),
    (b"\x28\xb5\x2f\xfd", "ZSTD"),
    (b"BZh", "BZIP2"),
    (b"icns", "ICNS"),
)

MEDIA_FONT_ARCHIVE_EXTS: frozenset[str] = frozenset(
    {
        # Images / media
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".ico",
        ".icns",
        ".svg",
        ".bmp",
        ".tiff",
        ".tif",
        ".avif",
        ".mp3",
        ".mp4",
        ".m4a",
        ".m4v",
        ".mov",
        ".ogg",
        ".oga",
        ".ogv",
        ".wav",
        ".webm",
        ".flac",
        ".opus",
        # Fonts
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".eot",
        # Standard archives
        ".zip",
        ".gz",
        ".tgz",
        ".xz",
        ".zst",
        ".bz2",
        ".7z",
        ".rar",
        ".tar",
        ".asar",
        ".pak",
        ".pdf",
    }
)

OPAQUE_BLOB_EXTS: frozenset[str] = frozenset({".bin", ".dat", ".enc"})

# Standard TensorFlow.js quantized model weight shards (e.g. group1-shard1of1.bin)
# naturally exhibit ~7.9 bits/byte entropy and are not encrypted payloads.
_TFJS_WEIGHT_SHARD_RE = re.compile(r"^group\d+-shard\d+of\d+\.bin$", re.IGNORECASE)

KNOWN_BENIGN_EXTENSIONLESS: frozenset[str] = frozenset(
    {
        "license",
        "licence",
        "readme",
        "changelog",
        "authors",
        "contributors",
        "copying",
        "notice",
        "makefile",
        "dockerfile",
        "procfile",
        "gemfile",
        "rakefile",
    }
)

NATIVE_EXTS: frozenset[str] = frozenset({".node", ".so", ".dylib", ".dll"})

SUSPICIOUS_NATIVE_TOKENS: frozenset[str] = frozenset(
    {
        "ask",
        "probe",
        "fingerprint",
        "attest",
        "attestation",
        "tpm",
        "tpm2",
        "serial",
        "devicecheck",
        "sync",
    }
)
_CAMEL_SPLIT_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z]|\b)|[A-Z]?[a-z]+[0-9]*|[A-Z]+[0-9]*|[0-9]+")
_IDENT_RE = re.compile(rb"(?:^|\x00)([A-Za-z_][A-Za-z0-9_]{2,63})\x00")

# Standard graphics, media, and C++ stdlib symbol prefixes excluded from suspicious-symbol hits
_BENIGN_SYMBOL_PREFIXES: tuple[str, ...] = (
    "av_",
    "avcodec_",
    "avformat_",
    "avutil_",
    "ff_",
    "ffio_",
    "_ZNSt",
    "_ZNKSt",
    "_ZSt",
)
_BENIGN_GRAPHICS_PREFIX_RE = re.compile(r"^(?:egl|gl)(?:[A-Z]|_)")


def is_suspicious_native_symbol(symbol: str) -> bool:
    """Match suspicious native symbol names on identifier/CamelCase boundaries.

    Excludes standard media/graphics/C++ stdlib symbols (`av_`, `ff_`, `ffio_`, `_ZNSt`, `egl*`, `gl*`)
    and avoids substring false positives such as `Serializer`, `async`, `vsync`, or `asked`.
    """
    if not symbol or len(symbol) > 96:
        return False
    if symbol.startswith(_BENIGN_SYMBOL_PREFIXES) or _BENIGN_GRAPHICS_PREFIX_RE.match(symbol):
        return False
    raw_parts = re.split(r"[^A-Za-z0-9]+", symbol)
    tokens: list[str] = []
    for part in raw_parts:
        if not part:
            continue
        sub = _CAMEL_SPLIT_RE.findall(part)
        if sub:
            tokens.extend(t.lower() for t in sub)
        else:
            tokens.append(part.lower())

    for tok in tokens:
        if tok in SUSPICIOUS_NATIVE_TOKENS:
            return True
    # Check adjacent pairs for compound names like deviceCheck -> devicecheck
    for i in range(len(tokens) - 1):
        if (tokens[i] + tokens[i + 1]) in SUSPICIOUS_NATIVE_TOKENS:
            return True
    return False


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits per byte (0.0 to 8.0) using stdlib only."""
    length = len(data)
    if length == 0:
        return 0.0
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def detect_benign_magic(header: bytes) -> tuple[bool, str]:
    """Check whether the leading bytes match a known benign media/font/archive/ELF/WASM magic."""
    for prefix, label in BENIGN_MAGIC_PREFIXES:
        if header.startswith(prefix):
            return True, label
    return False, ""


def is_elf_bytes(header: bytes) -> bool:
    return header.startswith(b"\x7fELF")


def is_tfjs_weight_shard(path: str) -> bool:
    """True for standard TensorFlow.js weight shards such as `group1-shard1of1.bin`."""
    return bool(_TFJS_WEIGHT_SHARD_RE.match(os.path.basename(path)))


def is_media_font_archive(path: str) -> bool:
    if is_tfjs_weight_shard(path):
        return True
    ext = os.path.splitext(path.lower())[1]
    return ext in MEDIA_FONT_ARCHIVE_EXTS


def is_opaque_blob_path(path: str) -> bool:
    """True for .bin, .dat, .enc, or extensionless files (excluding common text docs & TF.js shards)."""
    base = os.path.basename(path)
    if not base or is_tfjs_weight_shard(base):
        return False
    lower = base.lower()
    _, ext = os.path.splitext(lower)
    if ext in OPAQUE_BLOB_EXTS:
        return True
    if ext == "" and not lower.startswith(".") and lower not in KNOWN_BENIGN_EXTENSIONLESS:
        return True
    return False


def is_native_module_path(path: str) -> bool:
    lower = os.path.basename(path).lower()
    _, ext = os.path.splitext(lower)
    if ext in NATIVE_EXTS:
        return True
    # Versioned shared objects like libfoo.so.1 or libfoo.so.1.2.3
    if ".so." in lower:
        return True
    return False


def _parse_elf_symbols(data: bytes) -> tuple[bool, list[str]]:
    """Best-effort pure-Python parser for ELF32/ELF64 .dynsym and .symtab symbol names.

    Returns (parsed_ok, symbols). When parsed_ok is True, callers should NOT fall back
    to scraping arbitrary `.rodata` strings.
    """
    if len(data) < 64 or not data.startswith(b"\x7fELF"):
        return False, []
    ei_class = data[4]  # 1 = 32-bit, 2 = 64-bit
    ei_data = data[5]  # 1 = little endian, 2 = big endian
    endian = "<" if ei_data == 1 else ">"

    try:
        if ei_class == 2:
            e_shoff = struct.unpack_from(f"{endian}Q", data, 40)[0]
            e_shentsize, e_shnum = struct.unpack_from(f"{endian}HH", data, 58)
            if e_shoff == 0 or e_shnum == 0 or e_shentsize < 64:
                return False, []
            if e_shoff + e_shentsize * e_shnum > len(data):
                return False, []
            sections = []
            for idx in range(e_shnum):
                off = e_shoff + idx * e_shentsize
                sh_type = struct.unpack_from(f"{endian}I", data, off + 4)[0]
                sh_offset, sh_size = struct.unpack_from(f"{endian}QQ", data, off + 24)
                sh_link = struct.unpack_from(f"{endian}I", data, off + 40)[0]
                sh_entsize = struct.unpack_from(f"{endian}Q", data, off + 56)[0]
                sections.append((sh_type, sh_offset, sh_size, sh_link, sh_entsize))
            sym_struct = f"{endian}IBBHQQ"
            sym_min_size = 24
        elif ei_class == 1:
            e_shoff = struct.unpack_from(f"{endian}I", data, 32)[0]
            e_shentsize, e_shnum = struct.unpack_from(f"{endian}HH", data, 46)
            if e_shoff == 0 or e_shnum == 0 or e_shentsize < 40:
                return False, []
            if e_shoff + e_shentsize * e_shnum > len(data):
                return False, []
            sections = []
            for idx in range(e_shnum):
                off = e_shoff + idx * e_shentsize
                sh_type = struct.unpack_from(f"{endian}I", data, off + 4)[0]
                sh_offset, sh_size = struct.unpack_from(f"{endian}II", data, off + 16)
                sh_link = struct.unpack_from(f"{endian}I", data, off + 24)[0]
                sh_entsize = struct.unpack_from(f"{endian}I", data, off + 36)[0]
                sections.append((sh_type, sh_offset, sh_size, sh_link, sh_entsize))
            sym_struct = f"{endian}IIIBBH"
            sym_min_size = 16
        else:
            return False, []
    except struct.error:
        return False, []

    found_sym_section = False
    symbols: set[str] = set()
    # SHT_SYMTAB = 2, SHT_DYNSYM = 11
    for sh_type, sh_offset, sh_size, sh_link, sh_entsize in sections:
        if sh_type not in (2, 11):
            continue
        if sh_link >= len(sections) or sh_entsize < sym_min_size:
            continue
        _, str_off, str_size, _, _ = sections[sh_link]
        if str_off + str_size > len(data) or sh_offset + sh_size > len(data):
            continue
        found_sym_section = True
        strtab = data[str_off : str_off + str_size]
        count = sh_size // sh_entsize
        for i in range(count):
            entry_off = sh_offset + i * sh_entsize
            fields = struct.unpack_from(sym_struct, data, entry_off)
            if ei_class == 2:
                st_name, _st_info, _st_other, st_shndx, _st_val, _st_size = fields
            else:
                st_name, _st_val, _st_size, _st_info, _st_other, st_shndx = fields
            if st_name == 0 or st_name >= len(strtab):
                continue
            # Only consider defined/exported symbols (st_shndx != 0)
            if st_shndx == 0:
                continue
            end = strtab.find(b"\x00", st_name)
            if end == -1:
                end = len(strtab)
            name = strtab[st_name:end].decode("utf-8", errors="ignore")
            if name:
                symbols.add(name)
    return found_sym_section, sorted(symbols)


def extract_suspicious_native_symbols(data: bytes) -> list[str]:
    """Return sorted exported symbol names matching suspicious native patterns."""
    if not data:
        return []
    parsed_ok, symbols = _parse_elf_symbols(data)
    if parsed_ok:
        matched = {s for s in symbols if is_suspicious_native_symbol(s)}
        return sorted(matched)

    # Fallback for non-ELF or truncated/headerless binaries: scan NUL-delimited C identifiers only.
    matched_fallback: set[str] = set()
    for m in _IDENT_RE.finditer(data):
        tok = m.group(1).decode("ascii", errors="ignore")
        if is_suspicious_native_symbol(tok):
            matched_fallback.add(tok)
    return sorted(matched_fallback)
