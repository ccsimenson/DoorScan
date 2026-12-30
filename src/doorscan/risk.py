"""Deterministic risk rules, scoring, and compound escalation floors."""

from __future__ import annotations

import posixpath

from doorscan.asar import scan_js_sources
from doorscan.binary import HIGH_ENTROPY_MIN_SIZE, HIGH_ENTROPY_THRESHOLD, is_opaque_blob_path
from doorscan.models import AuditReport, FileEntry, Finding, RepoClass, Severity

SIZE_JUMP_MIN_BYTES = 5 * 1024 * 1024  # 5 MB
SIZE_JUMP_MIN_PCT = 25.0
CHROME_SANDBOX_MAX_BYTES = 512 * 1024  # Standard Chromium/Electron SUID helper is ~15-50 KB


def _is_standard_chrome_sandbox(fe: FileEntry) -> bool:
    """True for standard Electron/Chromium chrome-sandbox SUID helper (0o4755, < 512 KB)."""
    return (
        posixpath.basename(fe.path) == "chrome-sandbox"
        and fe.is_suid
        and not fe.is_sgid
        and (fe.mode & 0o7777) == 0o4755
        and 0 < fe.size < CHROME_SANDBOX_MAX_BYTES
    )


def score_to_severity(score: int) -> Severity:
    """Map numeric risk score to Severity: LOW (<20), MEDIUM (20-44), HIGH (45-74), CRITICAL (>=75)."""
    if score >= 75:
        return Severity.CRITICAL
    if score >= 45:
        return Severity.HIGH
    if score >= 20:
        return Severity.MEDIUM
    return Severity.LOW


def _collect_js_sources_for_scan(report: AuditReport) -> tuple[dict[str, str], dict[str, str]]:
    """Return (primary_js_blobs, decrypt_context_blobs).

    - In diff mode: primary_js_blobs contains diff-added lines for modified/added non-hashed
      JS & entrypoint files (never scanning unchanged minified vendor bundles).
      decrypt_context_blobs additionally includes main/preload entrypoints so ASAR-ENC-002
      catches a new encrypted blob paired with an existing decryption loader.
    - In single-inspect mode: primary_js_blobs contains package.json, main/preload entrypoints,
      and non-hashed JS files captured by the ASAR parser.
    """
    primary: dict[str, str] = {}
    decrypt_ctx: dict[str, str] = {}

    if report.diff is not None and report.diff.asar_diffs:
        for adiff in report.diff.asar_diffs:
            for rel_path, added_lines in adiff.js_added_lines.items():
                key = f"{adiff.archive_path}:{rel_path}"
                text = "\n".join(added_lines)
                primary[key] = text
                decrypt_ctx[key] = text
        # Also include entrypoint scripts in decrypt context for ASAR-ENC-002 co-occurrence
        for manifest in report.asar_manifests:
            for rel_path, entry in manifest.entries.items():
                if entry.category == "entrypoint" and entry.js_text:
                    key = f"{manifest.archive_path}:{rel_path}"
                    decrypt_ctx.setdefault(key, entry.js_text)
    else:
        for manifest in report.asar_manifests:
            for rel_path, entry in manifest.entries.items():
                if entry.category in ("entrypoint", "js") and entry.js_text:
                    key = f"{manifest.archive_path}:{rel_path}"
                    primary[key] = entry.js_text
                    decrypt_ctx[key] = entry.js_text

    return primary, decrypt_ctx


def evaluate_risk(report: AuditReport) -> AuditReport:
    """Run all deterministic Stage 1 + Electron/Umber-Finch rules and populate findings/score/risk_level."""
    findings: list[Finding] = []
    fired_rules: set[str] = set()
    severity_floor: Severity = Severity.LOW

    def add(finding: Finding) -> None:
        findings.append(finding)
        fired_rules.add(finding.rule_id)

    diff = report.diff

    # ------------------------------------------------------------------
    # 1. Archive safety & privilege rules
    # ------------------------------------------------------------------
    unsafe_paths = [f.path for f in report.files if f.is_unsafe_path]
    if unsafe_paths:
        add(
            Finding(
                rule_id="PKG-TRAV-001",
                severity=Severity.CRITICAL.value,
                score=80,
                title="Archive contains path traversal entries",
                detail=f"Detected {len(unsafe_paths)} unsafe member path(s) containing '..'",
                category="archive_safety",
                path=unsafe_paths[0],
                evidence=", ".join(unsafe_paths[:5]),
            )
        )

    suid_entries = [f for f in report.files if f.is_suid or f.is_sgid]
    chrome_sandboxes = [f.path for f in suid_entries if _is_standard_chrome_sandbox(f)]
    other_suid_paths = [f.path for f in suid_entries if not _is_standard_chrome_sandbox(f)]
    if other_suid_paths:
        add(
            Finding(
                rule_id="PKG-SUID-001",
                severity=Severity.HIGH.value,
                score=35,
                title="Archive contains SUID/SGID executable(s)",
                detail=f"Found {len(other_suid_paths)} file(s) with SUID/SGID bit set",
                category="privilege",
                path=other_suid_paths[0],
                evidence=", ".join(other_suid_paths[:5]),
            )
        )
    if chrome_sandboxes:
        add(
            Finding(
                rule_id="PKG-SUID-002",
                severity=Severity.INFO.value,
                score=0,
                title="Standard Electron/Chromium chrome-sandbox SUID helper",
                detail="Found standard 04755 chrome-sandbox binary (< 512 KB); downgraded from HIGH",
                category="privilege",
                path=chrome_sandboxes[0],
                evidence=", ".join(chrome_sandboxes[:3]),
            )
        )

    if diff is not None:
        if diff.new_persistence_files:
            add(
                Finding(
                    rule_id="PKG-PERSIST-001",
                    severity=Severity.MEDIUM.value,
                    score=20,
                    title="New persistence or privilege hook file(s) added",
                    detail=f"Added {len(diff.new_persistence_files)} persistence/privilege path(s)",
                    category="persistence",
                    path=diff.new_persistence_files[0],
                    evidence=", ".join(diff.new_persistence_files[:5]),
                )
            )
        if (
            diff.unpacked_size_delta >= SIZE_JUMP_MIN_BYTES
            and diff.unpacked_size_pct >= SIZE_JUMP_MIN_PCT
        ):
            mb = diff.unpacked_size_delta / (1024 * 1024)
            add(
                Finding(
                    rule_id="PKG-SIZE-001",
                    severity=Severity.MEDIUM.value,
                    score=20,
                    title="Significant unpacked size increase",
                    detail=f"Unpacked size grew by +{mb:.2f} MB (+{diff.unpacked_size_pct:.1f}%)",
                    category="size_delta",
                )
            )
    else:
        persist_files = [f for f in report.files if f.persistence_tags]
        if persist_files:
            tags = sorted({t for f in persist_files for t in f.persistence_tags})
            add(
                Finding(
                    rule_id="PKG-PERSIST-001",
                    severity=Severity.MEDIUM.value,
                    score=20,
                    title="Package installs persistence or privilege hooks",
                    detail=f"Found {len(persist_files)} file(s) in sensitive paths ({', '.join(tags)})",
                    category="persistence",
                    path=persist_files[0].path,
                    evidence=", ".join(f.path for f in persist_files[:5]),
                )
            )

    # ------------------------------------------------------------------
    # 2. Maintainer script findings
    # ------------------------------------------------------------------
    for script in report.scripts.values():
        for sf in script.findings:
            add(sf)

    # ------------------------------------------------------------------
    # 3. Provenance notices
    # ------------------------------------------------------------------
    if report.provenance.classification == RepoClass.THIRD_PARTY.value and not report.provenance.keyring:
        add(
            Finding(
                rule_id="PROV-KEY-001",
                severity=Severity.LOW.value,
                score=10,
                title="Third-party repository lacks explicit Signed-By keyring",
                detail=f"Repository {report.provenance.repo_uri} has no Signed-By restriction",
                category="provenance",
                path=report.provenance.source_file or None,
            )
        )

    # ------------------------------------------------------------------
    # 4. Electron .asar & High-Entropy Payload Rules
    # ------------------------------------------------------------------
    high_entropy_targets: list[tuple[str, float, int]] = []
    wasm_targets: list[tuple[str, bool]] = []
    unpacked_resource_targets: list[str] = []
    new_native_targets: list[str] = []
    grown_native_details: list[tuple[str, str]] = []
    integrity_issues: list[str] = []

    if diff is not None:
        # From ASAR diffs
        asar_map = {m.archive_path: m for m in report.asar_manifests}
        for adiff in diff.asar_diffs:
            manifest = asar_map.get(adiff.archive_path)
            for rel in adiff.new_or_modified_high_entropy:
                entry = manifest.entries.get(rel) if manifest else None
                ent = entry.entropy if (entry and entry.entropy is not None) else HIGH_ENTROPY_THRESHOLD
                sz = entry.size if entry else HIGH_ENTROPY_MIN_SIZE
                high_entropy_targets.append((f"{adiff.archive_path}:{rel}", ent, sz))
            for rel in adiff.new_wasm_entries:
                entry = manifest.entries.get(rel) if manifest else None
                wasm_targets.append((f"{adiff.archive_path}:{rel}", bool(entry and entry.unpacked)))
            for rel in adiff.new_native_entries:
                new_native_targets.append(f"{adiff.archive_path}:{rel}")
            for ch in adiff.grown_native_entries:
                reasons = []
                if ch.size_delta >= 50 * 1024 or ch.pct_delta >= 20.0:
                    reasons.append(f"+{ch.size_delta} B (+{ch.pct_delta:.1f}%)")
                if ch.new_symbols:
                    reasons.append(f"new symbols: {', '.join(ch.new_symbols[:6])}")
                grown_native_details.append((f"{adiff.archive_path}:{ch.path}", "; ".join(reasons)))
            if adiff.integrity_removed:
                integrity_issues.append(f"{adiff.archive_path}: integrity blocks removed from header")
            elif adiff.new_entries_missing_integrity:
                integrity_issues.append(
                    f"{adiff.archive_path}: new entries omit integrity hashes "
                    f"({', '.join(adiff.new_entries_missing_integrity[:4])})"
                )

        # From archive-level diff (resources/ & app.asar.unpacked/ & native binaries)
        file_map = {f.path: f for f in report.files}
        for p in diff.new_or_modified_high_entropy_files:
            fe = file_map.get(p)
            ent = fe.entropy if (fe and fe.entropy is not None) else HIGH_ENTROPY_THRESHOLD
            sz = fe.size if fe else HIGH_ENTROPY_MIN_SIZE
            high_entropy_targets.append((p, ent, sz))
        for p in diff.new_wasm_files:
            wasm_targets.append((p, ".asar.unpacked/" in p))
        for p in diff.new_resource_files:
            unpacked_resource_targets.append(p)
        for p in diff.new_native_binaries:
            new_native_targets.append(p)
        for ch in diff.grown_native_binaries:
            reasons = []
            if ch.size_delta >= 50 * 1024 or ch.pct_delta >= 20.0:
                reasons.append(f"+{ch.size_delta} B (+{ch.pct_delta:.1f}%)")
            if ch.new_symbols:
                reasons.append(f"new symbols: {', '.join(ch.new_symbols[:6])}")
            grown_native_details.append((ch.path, "; ".join(reasons)))
    else:
        # Single-archive inspection mode
        for manifest in report.asar_manifests:
            for rel, entry in manifest.entries.items():
                if (
                    entry.category == "opaque_blob"
                    and entry.size >= HIGH_ENTROPY_MIN_SIZE
                    and not entry.has_benign_magic
                    and entry.entropy is not None
                    and entry.entropy >= HIGH_ENTROPY_THRESHOLD
                ):
                    high_entropy_targets.append((f"{manifest.archive_path}:{rel}", entry.entropy, entry.size))
                if entry.category == "wasm":
                    wasm_targets.append((f"{manifest.archive_path}:{rel}", entry.unpacked))
        for fe in report.files:
            if (
                fe.entry_type == "file"
                and fe.size >= HIGH_ENTROPY_MIN_SIZE
                and not fe.has_benign_magic
                and fe.entropy is not None
                and fe.entropy >= HIGH_ENTROPY_THRESHOLD
                and (is_opaque_blob_path(fe.path) or fe.in_resources or fe.in_asar_unpacked)
            ):
                high_entropy_targets.append((fe.path, fe.entropy, fe.size))
            if fe.path.lower().endswith(".wasm") and (fe.in_resources or fe.in_asar_unpacked):
                wasm_targets.append((fe.path, fe.in_asar_unpacked))
        unpacked_resource_targets.extend(report.undeclared_resource_files)

    # Emit ASAR-ENC-001
    if high_entropy_targets:
        first_path, first_ent, first_sz = high_entropy_targets[0]
        evidence = "; ".join(f"{p} (H={e:.2f}, {s} B)" for p, e, s in high_entropy_targets[:4])
        add(
            Finding(
                rule_id="ASAR-ENC-001",
                severity=Severity.HIGH.value,
                score=40,
                title="High-entropy opaque binary payload detected",
                detail=(
                    f"Found {len(high_entropy_targets)} opaque blob(s) >= 16 KB with Shannon "
                    f"entropy >= 7.8 and no benign media/font/archive header"
                ),
                category="asar_payload",
                path=first_path,
                evidence=evidence,
            )
        )

    # Emit ASAR-WASM-001
    if wasm_targets:
        unpacked_flag = any(u for _, u in wasm_targets)
        first_wasm = wasm_targets[0][0]
        extra = " (unpacked: true)" if unpacked_flag else ""
        add(
            Finding(
                rule_id="ASAR-WASM-001",
                severity=Severity.MEDIUM.value,
                score=20,
                title=f"WebAssembly (.wasm) module added in app/resources{extra}",
                detail=f"Detected {len(wasm_targets)} .wasm module(s){extra}",
                category="asar_payload",
                path=first_wasm,
                evidence=", ".join(p for p, _ in wasm_targets[:5]),
            )
        )

    # Emit ASAR-UNP-001
    if unpacked_resource_targets:
        dedup_unp = sorted(set(unpacked_resource_targets))
        add(
            Finding(
                rule_id="ASAR-UNP-001",
                severity=Severity.MEDIUM.value,
                score=15,
                title="New/undeclared file placed in resources/ or app.asar.unpacked/",
                detail=f"Detected {len(dedup_unp)} non-locale/non-icon file(s) outside standard assets",
                category="asar_unpacked",
                path=dedup_unp[0],
                evidence=", ".join(dedup_unp[:5]),
            )
        )

    # Emit ASAR-NAT-001
    if new_native_targets:
        dedup_nat = sorted(set(new_native_targets))
        add(
            Finding(
                rule_id="ASAR-NAT-001",
                severity=Severity.HIGH.value,
                score=35,
                title="New native module (.node/.so/ELF) added between versions",
                detail=f"Added {len(dedup_nat)} native binary/addon file(s)",
                category="native_code",
                path=dedup_nat[0],
                evidence=", ".join(dedup_nat[:5]),
            )
        )

    # Emit ASAR-NAT-002
    if grown_native_details:
        first_nat, _ = grown_native_details[0]
        evidence = "; ".join(f"{p} ({r})" for p, r in grown_native_details[:4])
        add(
            Finding(
                rule_id="ASAR-NAT-002",
                severity=Severity.HIGH.value,
                score=30,
                title="Existing .node native addon grew significantly or exported suspicious symbols",
                detail=f"Flagged {len(grown_native_details)} modified .node native module(s)",
                category="native_code",
                path=first_nat,
                evidence=evidence,
            )
        )

    # Emit ASAR-HASH-001
    if integrity_issues:
        add(
            Finding(
                rule_id="ASAR-HASH-001",
                severity=Severity.MEDIUM.value,
                score=20,
                title="ASAR header integrity hashes removed or omitted",
                detail="; ".join(integrity_issues),
                category="asar_integrity",
                evidence="; ".join(integrity_issues[:3]),
            )
        )

    # ------------------------------------------------------------------
    # 5. JS Telemetry, Fingerprinting, Anti-Analysis & ASAR-ENC-002
    # ------------------------------------------------------------------
    primary_js, decrypt_ctx_js = _collect_js_sources_for_scan(report)
    js_hits = scan_js_sources(primary_js)
    decrypt_hits = scan_js_sources(decrypt_ctx_js).get("_DECRYPT_WASM", [])

    if "ASAR-ENC-001" in fired_rules and decrypt_hits:
        first_p, first_lbl, first_snip = decrypt_hits[0]
        add(
            Finding(
                rule_id="ASAR-ENC-002",
                severity=Severity.CRITICAL.value,
                score=50,
                title="High-entropy opaque blob co-occurs with JS decryption or dynamic WASM loader",
                detail=f"Co-occurrence of ASAR-ENC-001 with {first_lbl} in {first_p}",
                category="asar_payload",
                path=first_p,
                evidence=f"{first_lbl}: {first_snip}",
            )
        )

    js_rule_meta: tuple[tuple[str, str, int, str], ...] = (
        ("JS-FP-001", Severity.HIGH.value, 30, "Persistent hardware/OS identity fingerprinting probe"),
        ("JS-ANTI-001", Severity.HIGH.value, 30, "Anti-inspection or hosts-file tampering check"),
        ("JS-TLS-001", Severity.HIGH.value, 35, "TLS/certificate validation bypass"),
        ("JS-INPUT-001", Severity.MEDIUM.value, 20, "Input activity monitoring paired with outbound network calls"),
        ("JS-ENV-001", Severity.MEDIUM.value, 20, "Security posture, process/port, or environment probing"),
    )
    for rule_id, sev, pts, title in js_rule_meta:
        matches = js_hits.get(rule_id, [])
        if matches:
            first_p, _, _ = matches[0]
            labels = sorted({lbl for _, lbl, _ in matches})
            ev = "; ".join(f"{p} [{lbl}]" for p, lbl, _ in matches[:4])
            add(
                Finding(
                    rule_id=rule_id,
                    severity=sev,
                    score=pts,
                    title=title,
                    detail=f"Matched JS indicators: {', '.join(labels)}",
                    category="js_behavior",
                    path=first_p,
                    evidence=ev,
                )
            )

    # ------------------------------------------------------------------
    # 6. Compound Escalation Floors (COMP-001, COMP-002)
    # ------------------------------------------------------------------
    if "ASAR-ENC-001" in fired_rules and diff is not None and not diff.is_major_bump:
        severity_floor = Severity.CRITICAL
        add(
            Finding(
                rule_id="COMP-001",
                severity=Severity.CRITICAL.value,
                score=0,
                title="Compound escalation: high-entropy opaque payload added in patch/minor update",
                detail=(
                    f"ASAR-ENC-001 fired on non-major update "
                    f"({diff.previous_version} -> {diff.current_version}); severity forced to CRITICAL"
                ),
                category="compound_escalation",
            )
        )

    if ({"ASAR-NAT-001", "ASAR-NAT-002"} & fired_rules) and ({"JS-FP-001", "JS-ANTI-001"} & fired_rules):
        severity_floor = Severity.CRITICAL
        nat_ids = sorted({"ASAR-NAT-001", "ASAR-NAT-002"} & fired_rules)
        js_ids = sorted({"JS-FP-001", "JS-ANTI-001"} & fired_rules)
        add(
            Finding(
                rule_id="COMP-002",
                severity=Severity.CRITICAL.value,
                score=0,
                title="Compound escalation: native addon anomaly paired with JS fingerprinting/anti-analysis",
                detail=(
                    f"Co-occurrence of {', '.join(nat_ids)} with {', '.join(js_ids)}; "
                    "severity forced to CRITICAL"
                ),
                category="compound_escalation",
            )
        )

    # ------------------------------------------------------------------
    # 7. Total score (each unique rule_id contributes its score once)
    # ------------------------------------------------------------------
    score_by_rule: dict[str, int] = {}
    for f in findings:
        if f.rule_id not in score_by_rule or f.score > score_by_rule[f.rule_id]:
            score_by_rule[f.rule_id] = f.score

    total_score = sum(score_by_rule.values())
    computed_sev = score_to_severity(total_score)
    final_sev = max(computed_sev, severity_floor)

    report.findings = sorted(
        findings,
        key=lambda f: (-Severity(f.severity).rank, -f.score, f.rule_id),
    )
    report.score = total_score
    report.risk_level = final_sev.value
    return report
