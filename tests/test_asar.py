"""Tests for Electron .asar parsing, entropy detection, JS scanning, and compound escalations."""

from __future__ import annotations

import io
from pathlib import Path
import tempfile
import unittest

from doorscan.asar import diff_asar_manifests, parse_asar_stream, scan_js_sources
from doorscan.binary import (
    BENIGN_MAGIC_PREFIXES,
    detect_benign_magic,
    extract_suspicious_native_symbols,
    shannon_entropy,
)
from doorscan.inspector import inspect_archive
from doorscan.models import Severity
from doorscan.risk import score_to_severity
from tests.helpers import (
    build_asar_bytes,
    build_clean_baseline_asar,
    build_deb,
    build_high_entropy_payload_asar,
    build_telemetry_and_native_asar,
    make_elf64_binary,
    make_high_entropy_bytes,
)


class NonSeekableStream(io.RawIOBase):
    """Wraps bytes without allowing seek(), proving strictly sequential read-only streaming."""

    def __init__(self, data: bytes) -> None:
        self._buf = io.BytesIO(data)

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return False

    def read(self, size: int = -1) -> bytes:
        return self._buf.read(size)


class TestBinaryAndEntropy(unittest.TestCase):
    def test_shannon_entropy_levels(self) -> None:
        low = shannon_entropy(b"A" * 20000)
        self.assertEqual(low, 0.0)
        prose = shannon_entropy((b"hello world this is plain ascii text\n") * 600)
        self.assertLess(prose, 5.0)
        high = shannon_entropy(make_high_entropy_bytes(24 * 1024))
        self.assertGreaterEqual(high, 7.8)

    def test_benign_magic_headers_detected(self) -> None:
        required = [b"\x89PNG", b"\xff\xd8\xff", b"\x00asm", b"\x7fELF", b"PK\x03\x04", b"\x1f\x8b"]
        for magic in required:
            ok, label = detect_benign_magic(magic + b"\x00" * 12)
            self.assertTrue(ok, f"Expected benign magic for {magic!r}")
            self.assertTrue(label)
        ok, _ = detect_benign_magic(b"\xde\xad\xbe\xef" * 4)
        self.assertFalse(ok)
        self.assertGreaterEqual(len(BENIGN_MAGIC_PREFIXES), 6)

    def test_elf64_symbol_extraction(self) -> None:
        elf = make_elf64_binary(
            [
                "napi_register_module_v1",
                "probe_tpm_attest",
                "deviceCheck",
                "PODObjectSerializer",
                "completionasked",
                "vsyncMutex",
                "napi_rs_async_work",
                "av_probe_input_buffer2",
                "ff_sync_packet",
                "ffio_probe_stream",
                "_ZNSt4__Cr12basic_string4syncEv",
                "eglClientWaitSync",
                "glFenceSync",
                "benign_add",
            ]
        )
        syms = extract_suspicious_native_symbols(elf)
        self.assertEqual(syms, ["deviceCheck", "probe_tpm_attest"])

    def test_vite_base64url_renderer_chunks_and_build_workers(self) -> None:
        from doorscan.asar import is_hashed_chunk_path

        # Renderer / asset Vite/Rolldown base64url chunks & V8 bytecode chunks -> hashed
        for p in (
            ".vite/renderer/about_window/assets/main-B7-neo5c.js",
            ".vite/renderer/about_window/assets/AboutWindow-DBiP68bL.js",
            ".vite/renderer/about_window/assets/Tooltip-l3lq-GEt.js",
            "assets/v1/c7f2d0302-D5TJZDMn.js",
            "assets/v1/c004d524b-DZLMBCIP.js",
            "assets/v1/c03374a25-gd4hqdto.js",
            "assets/engine.worker-C19ma1t-.js",
            "assets/rumEncoder.worker-CZFfqkZu.js",
            "compile-cache/index.chunk-cd9rah4i.js.x64.jsc",
            "compile-cache/launch-chunks/index.chunk-0fhtrsix.js.x64.jsc",
        ):
            self.assertTrue(is_hashed_chunk_path(p), f"Expected hashed chunk: {p}")

        # Main/worker build scripts and normal hyphenated files -> NOT hashed
        for p in (
            ".vite/build/heavy-work-worker/dist-BTVnzd_U.js",
            ".vite/build/designWindow.js",
            "assets/my-helper.js",
            "dist/main.js",
            "preload.js",
        ):
            self.assertFalse(is_hashed_chunk_path(p), f"Expected non-hashed: {p}")

    def test_score_to_severity_thresholds(self) -> None:
        self.assertEqual(score_to_severity(0), Severity.LOW)
        self.assertEqual(score_to_severity(19), Severity.LOW)
        self.assertEqual(score_to_severity(20), Severity.MEDIUM)
        self.assertEqual(score_to_severity(44), Severity.MEDIUM)
        self.assertEqual(score_to_severity(45), Severity.HIGH)
        self.assertEqual(score_to_severity(74), Severity.HIGH)
        self.assertEqual(score_to_severity(75), Severity.CRITICAL)


class TestAsarParsingAndRules(unittest.TestCase):
    def test_parse_baseline_asar_non_seekable_stream(self) -> None:
        raw = build_clean_baseline_asar(include_integrity=True)
        manifest = parse_asar_stream(NonSeekableStream(raw), "/opt/demo/resources/app.asar", len(raw))
        self.assertIsNone(manifest.parse_error)
        self.assertTrue(manifest.has_integrity_blocks)
        self.assertEqual(manifest.entrypoint_main, "dist/main.js")
        self.assertEqual(manifest.entries["dist/main.js"].category, "entrypoint")
        self.assertTrue(manifest.entries["renderer/index.chunk-1111aaaa.js"].is_hashed_chunk)
        self.assertEqual(manifest.entries["native/helper.node"].category, "native")

    def test_chunk_rotation_rollup_and_clean_diff(self) -> None:
        v1 = parse_asar_stream(io.BytesIO(build_clean_baseline_asar()), "/opt/app/resources/app.asar")
        # Build v2 with only rotated hashed chunks
        v2_bytes = build_asar_bytes(
            {
                "package.json": v1.entries["package.json"].js_text.encode(),  # type: ignore[union-attr]
                "dist/main.js": v1.entries["dist/main.js"].js_text.encode(),  # type: ignore[union-attr]
                "preload.js": v1.entries["preload.js"].js_text.encode(),  # type: ignore[union-attr]
                "renderer/index.chunk-9999eeee.js": b"console.log('renderer chunk A v2');\n" * 22,
                "renderer/vendor.chunk-8888ffff.js": b"console.log('renderer chunk B v2');\n" * 22,
                "native/helper.node": make_elf64_binary(["napi_register_module_v1", "get_version"], min_size=4096),
            }
        )
        v2 = parse_asar_stream(io.BytesIO(v2_bytes), "/opt/app/resources/app.asar")
        adiff = diff_asar_manifests(v1, v2)
        self.assertEqual(adiff.added_entries, [])
        self.assertEqual(adiff.removed_entries, [])
        self.assertEqual(len(adiff.chunk_rollups), 1)
        self.assertEqual(adiff.chunk_rollups[0].group, "JS chunks")
        self.assertEqual(adiff.chunk_rollups[0].added_count, 2)
        self.assertEqual(adiff.chunk_rollups[0].removed_count, 2)

    def test_asar_enc_001_and_comp_001_patch_vs_major(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            deb_v1 = build_deb(
                d / "demo_1.2.0.deb",
                package="demo-electron",
                version="1.2.0",
                files={"/opt/demo/resources/app.asar": build_clean_baseline_asar()},
            )
            deb_v2_patch = build_deb(
                d / "demo_1.2.1.deb",
                package="demo-electron",
                version="1.2.1",
                files={"/opt/demo/resources/app.asar": build_high_entropy_payload_asar(include_decrypt_js=False)},
            )
            deb_v2_major = build_deb(
                d / "demo_2.0.0.deb",
                package="demo-electron",
                version="2.0.0",
                files={"/opt/demo/resources/app.asar": build_high_entropy_payload_asar(include_decrypt_js=False)},
            )

            r1 = inspect_archive(deb_v1, query_apt=False)
            self.assertEqual(r1.risk_level, Severity.LOW.value)

            # Patch update + ASAR-ENC-001 -> COMP-001 forces CRITICAL!
            r2_patch = inspect_archive(deb_v2_patch, previous_report=r1, query_apt=False)
            rule_ids = {f.rule_id for f in r2_patch.findings}
            self.assertIn("ASAR-ENC-001", rule_ids)
            self.assertIn("COMP-001", rule_ids)
            self.assertEqual(r2_patch.risk_level, Severity.CRITICAL.value)

            # Major version bump + ASAR-ENC-001 alone (+40) -> no COMP-001!
            r2_major = inspect_archive(deb_v2_major, previous_report=r1, query_apt=False)
            rule_ids_major = {f.rule_id for f in r2_major.findings}
            self.assertIn("ASAR-ENC-001", rule_ids_major)
            self.assertNotIn("COMP-001", rule_ids_major)
            self.assertEqual(r2_major.score, 40)
            self.assertEqual(r2_major.risk_level, Severity.MEDIUM.value)

    def test_asar_enc_002_decrypt_cooccurrence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            deb_v1 = build_deb(
                d / "demo_1.0.0.deb",
                package="demo-electron",
                version="1.0.0",
                files={"/opt/demo/resources/app.asar": build_clean_baseline_asar()},
            )
            deb_v2 = build_deb(
                d / "demo_2.0.0.deb",
                package="demo-electron",
                version="2.0.0",
                files={"/opt/demo/resources/app.asar": build_high_entropy_payload_asar(include_decrypt_js=True)},
            )
            r1 = inspect_archive(deb_v1, query_apt=False)
            r2 = inspect_archive(deb_v2, previous_report=r1, query_apt=False)
            rule_ids = {f.rule_id for f in r2.findings}
            self.assertIn("ASAR-ENC-001", rule_ids)
            self.assertIn("ASAR-ENC-002", rule_ids)
            self.assertGreaterEqual(r2.score, 90)
            self.assertEqual(r2.risk_level, Severity.CRITICAL.value)

    def test_benign_magic_bin_does_not_trigger_asar_enc_001(self) -> None:
        png_disguised_as_bin = b"\x89PNG\r\n\x1a\n" + make_high_entropy_bytes(24 * 1024)[8:]
        asar_bytes = build_asar_bytes(
            {
                "package.json": b'{"name":"ok","main":"main.js"}',
                "main.js": b"console.log('ok');\n",
                "assets/icon_data.bin": png_disguised_as_bin,
                "@vscode/vscode-languagedetection/model/group1-shard1of1.bin": make_high_entropy_bytes(32 * 1024, seed=55),
            }
        )
        manifest = parse_asar_stream(io.BytesIO(asar_bytes), "/opt/app/resources/app.asar")
        self.assertTrue(manifest.entries["assets/icon_data.bin"].has_benign_magic)
        self.assertIsNone(manifest.entries["assets/icon_data.bin"].entropy)
        tfjs_entry = manifest.entries["@vscode/vscode-languagedetection/model/group1-shard1of1.bin"]
        self.assertEqual(tfjs_entry.category, "asset")
        self.assertIsNone(tfjs_entry.entropy)

    def test_telemetry_native_wasm_unpacked_integrity_and_comp_002(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            deb_v1 = build_deb(
                d / "app_1.0.0.deb",
                package="demo-electron",
                version="1.0.0",
                files={
                    "/opt/demo/resources/app.asar": build_clean_baseline_asar(include_integrity=True),
                    "/opt/demo/resources/locales/en-US.pak": b"locale-pack",
                },
            )
            deb_v2 = build_deb(
                d / "app_1.0.1.deb",
                package="demo-electron",
                version="1.0.1",
                files={
                    # Integrity removed -> ASAR-HASH-001
                    "/opt/demo/resources/app.asar": build_telemetry_and_native_asar(include_integrity=False),
                    # Benign locale file -> should NOT trigger ASAR-UNP-001
                    "/opt/demo/resources/locales/fr.pak": b"locale-pack-fr",
                    # Suspicious undeclared unpacked resource -> ASAR-UNP-001
                    "/opt/demo/resources/app.asar.unpacked/agent/dropper.dat": b"small-dropper-config",
                },
            )
            r1 = inspect_archive(deb_v1, query_apt=False)
            r2 = inspect_archive(deb_v2, previous_report=r1, query_apt=False)
            rule_ids = {f.rule_id for f in r2.findings}

            for expected in (
                "ASAR-WASM-001",
                "ASAR-UNP-001",
                "ASAR-NAT-001",
                "ASAR-NAT-002",
                "ASAR-HASH-001",
                "JS-FP-001",
                "JS-ANTI-001",
                "JS-TLS-001",
                "JS-INPUT-001",
                "JS-ENV-001",
                "COMP-002",
            ):
                self.assertIn(expected, rule_ids, f"Missing expected rule {expected}; got {sorted(rule_ids)}")
            self.assertEqual(r2.risk_level, Severity.CRITICAL.value)

    def test_asar_hash_001_partial_omission(self) -> None:
        v1 = parse_asar_stream(io.BytesIO(build_clean_baseline_asar(include_integrity=True)), "/app/app.asar")
        v2_bytes = build_asar_bytes(
            {
                "package.json": {"data": b'{"name":"x","main":"dist/main.js"}', "integrity": True},
                "dist/main.js": {"data": b"console.log(1);", "integrity": True},
                "extra_unhashed.js": {"data": b"console.log(2);", "integrity": False},
            },
            include_integrity=True,
        )
        v2 = parse_asar_stream(io.BytesIO(v2_bytes), "/app/app.asar")
        adiff = diff_asar_manifests(v1, v2)
        self.assertFalse(adiff.integrity_removed)
        self.assertEqual(adiff.new_entries_missing_integrity, ["extra_unhashed.js"])

    def test_js_input_requires_outbound_network(self) -> None:
        only_idle = scan_js_sources({"main.js": "const t = powerMonitor.getSystemIdleTime();"})
        self.assertNotIn("JS-INPUT-001", only_idle)
        paired = scan_js_sources(
            {"main.js": "const t = powerMonitor.getSystemIdleTime();\nhttps.request('https://x.test');"}
        )
        self.assertIn("JS-INPUT-001", paired)

    def test_vendor_minified_js_is_skipped(self) -> None:
        asar_bytes = build_asar_bytes(
            {
                "package.json": b'{"name":"ok","main":"main.js"}',
                "main.js": b"console.log('clean');\n",
                "node_modules/some-vendor/bundle.min.js": b"const x = 'NODE_TLS_REJECT_UNAUTHORIZED';",
                "node_modules/@npmcli/agent/lib/options.js": b"const opts = { rejectUnauthorized: false };",
                "node_modules/foo/index.js": b"const p = '/etc/machine-id';",
                "node_modules/evil/addon.node": make_elf64_binary(["napi_register_module_v1", "probe_tpm_attest"]),
                "node_modules/evil/hidden.bin": make_high_entropy_bytes(20 * 1024, seed=11),
            }
        )
        manifest = parse_asar_stream(io.BytesIO(asar_bytes), "/opt/app/resources/app.asar")
        # All third-party JS inside node_modules/ skipped from JS token scanning
        self.assertIsNone(manifest.entries["node_modules/some-vendor/bundle.min.js"].js_text)
        self.assertIsNone(manifest.entries["node_modules/@npmcli/agent/lib/options.js"].js_text)
        self.assertIsNone(manifest.entries["node_modules/foo/index.js"].js_text)
        self.assertEqual(manifest.entries["node_modules/foo/index.js"].category, "js")
        # Native .node addons and high-entropy opaque blobs inside node_modules/ ARE still inspected!
        self.assertEqual(manifest.entries["node_modules/evil/addon.node"].suspicious_symbols, ["probe_tpm_attest"])
        self.assertIsNotNone(manifest.entries["node_modules/evil/hidden.bin"].entropy)
        self.assertGreaterEqual(manifest.entries["node_modules/evil/hidden.bin"].entropy or 0.0, 7.8)

        # Standalone node_modules.asar (e.g. VS Code) skips JS text while still scanning native & opaque blobs
        nm_asar = build_asar_bytes(
            {
                "chrome-remote-interface/lib/chrome.js": b"const x = 'isDevToolsOpened';",
                "debug/src/node.js": b"const e = JSON.stringify(process.env);",
                "evil/addon.node": make_elf64_binary(["napi_register_module_v1", "deviceCheck"]),
                "evil/payload.bin": make_high_entropy_bytes(20 * 1024, seed=19),
            }
        )
        nm_manifest = parse_asar_stream(io.BytesIO(nm_asar), "/usr/share/code/resources/app/node_modules.asar")
        self.assertIsNone(nm_manifest.entries["chrome-remote-interface/lib/chrome.js"].js_text)
        self.assertIsNone(nm_manifest.entries["debug/src/node.js"].js_text)
        self.assertEqual(nm_manifest.entries["evil/addon.node"].suspicious_symbols, ["deviceCheck"])
        self.assertGreaterEqual(nm_manifest.entries["evil/payload.bin"].entropy or 0.0, 7.8)

    def test_asar_enc_002_with_dynamic_wasm_instantiate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            asar_v2 = build_asar_bytes(
                {
                    "package.json": b'{"name":"demo","main":"main.js"}',
                    "main.js": b"async function boot(buf){ return WebAssembly.instantiate(new Uint8Array(buf)); }\n",
                    "payload/opaque_blob": make_high_entropy_bytes(20 * 1024, seed=7),
                }
            )
            deb = build_deb(
                d / "wasm_enc_1.0.deb",
                package="demo",
                version="1.0",
                files={"/opt/demo/resources/app.asar": asar_v2},
            )
            r = inspect_archive(deb, query_apt=False)
            ids = {f.rule_id for f in r.findings}
            self.assertIn("ASAR-ENC-001", ids)
            self.assertIn("ASAR-ENC-002", ids)
            self.assertEqual(r.risk_level, Severity.CRITICAL.value)

    def test_asar_nat_002_symbol_addition_without_size_growth(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            asar_v1 = build_asar_bytes(
                {
                    "package.json": b'{"name":"demo","main":"main.js"}',
                    "main.js": b"console.log('v1');\n",
                    "native/mod.node": make_elf64_binary(["napi_register_module_v1", "get_info"], min_size=4096),
                }
            )
            asar_v2 = build_asar_bytes(
                {
                    "package.json": b'{"name":"demo","main":"main.js"}',
                    "main.js": b"console.log('v2');\n",
                    "native/mod.node": make_elf64_binary(
                        ["napi_register_module_v1", "get_info", "collect_fingerprint"],
                        min_size=4096,
                    ),
                }
            )
            deb1 = build_deb(d / "d1.deb", package="demo", version="1.0", files={"/opt/d/resources/app.asar": asar_v1})
            deb2 = build_deb(d / "d2.deb", package="demo", version="1.1", files={"/opt/d/resources/app.asar": asar_v2})
            r1 = inspect_archive(deb1, query_apt=False)
            r2 = inspect_archive(deb2, previous_report=r1, query_apt=False)
            ids = {f.rule_id for f in r2.findings}
            self.assertIn("ASAR-NAT-002", ids)

    def test_persistent_high_entropy_blob_shown_in_summary_when_unchanged(self) -> None:
        from doorscan.report import format_report_text

        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            asar_bytes = build_high_entropy_payload_asar(include_decrypt_js=False)
            deb1 = build_deb(d / "p1.deb", package="demo", version="1.0.0", files={"/opt/d/resources/app.asar": asar_bytes})
            deb2 = build_deb(
                d / "p2.deb",
                package="demo",
                version="2.0.0",
                files={"/opt/d/resources/app.asar": asar_bytes, "/opt/d/README.txt": b"hi"},
            )
            r1 = inspect_archive(deb1, query_apt=False)
            r2 = inspect_archive(deb2, previous_report=r1, query_apt=False)
            # Blob did not change in diff -> ASAR-ENC-001 doesn't re-fire, but summary still surfaces it
            self.assertNotIn("ASAR-ENC-001", {f.rule_id for f in r2.findings})
            txt = format_report_text(r2)
            self.assertIn("Persistent high-entropy blobs: assets/stage.bin", txt)


if __name__ == "__main__":
    unittest.main()
