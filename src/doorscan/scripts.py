"""Maintainer script extractor, risk pattern scanner, and diff utility."""

from __future__ import annotations

import difflib
import hashlib
import re

from doorscan.models import Finding, ScriptDiff, ScriptInfo, Severity

MAINTAINER_SCRIPT_NAMES: frozenset[str] = frozenset({"preinst", "postinst", "prerm", "postrm"})

# (rule_id, severity, score, title, compiled_regex)
SCRIPT_RULES: tuple[tuple[str, str, int, str, re.Pattern[str]], ...] = (
    (
        "SCR-APT-001",
        Severity.HIGH.value,
        35,
        "Modifies APT repositories or trusted keyrings",
        re.compile(
            r"(?:/etc/apt/sources\.list(?:\.d)?|/etc/apt/trusted\.gpg|"
            r"/usr/share/keyrings/|\bapt-key\b|\badd-apt-repository\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "SCR-NET-001",
        Severity.HIGH.value,
        35,
        "Performs network download in maintainer script",
        re.compile(
            r"(?:\bcurl\b|\bwget\b|\bfetch\b|\bncat?\b|python3?\s+.*urllib|http\.client)",
            re.IGNORECASE,
        ),
    ),
    (
        "SCR-SUID-001",
        Severity.HIGH.value,
        40,
        "Sets SUID/SGID permissions or Linux capabilities",
        re.compile(
            r"(?:\bchmod\b[^\n;|&]*(?:[ug]?\+s|\b[2467][0-7]{3}\b)|\bsetcap\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "SCR-SUDO-001",
        Severity.HIGH.value,
        40,
        "Modifies sudoers configuration",
        re.compile(r"/etc/sudoers(?:\.d)?\b"),
    ),
    (
        "SCR-EXEC-001",
        Severity.HIGH.value,
        35,
        "Uses piped shell execution or obfuscated eval",
        re.compile(
            r"(?:\|\s*(?:ba|da|z)?sh\b|\bbase64\s+(?:-d|--decode)\b|\beval\s+[\"'\$\(])",
            re.IGNORECASE,
        ),
    ),
    (
        "SCR-PERSIST-001",
        Severity.MEDIUM.value,
        20,
        "Configures persistence service or scheduled task",
        re.compile(
            r"(?:\bsystemctl\b[^\n;|&]*\b(?:enable|unmask|start|daemon-reload)\b|"
            r"\bcrontab\b|/etc/cron(?:\.|tab)|/etc/xdg/autostart|\bupdate-rc\.d\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "SCR-USER-001",
        Severity.MEDIUM.value,
        15,
        "Creates or modifies system users or groups",
        re.compile(
            r"(?:\buseradd\b|\badduser\b|\busermod\b|\bgroupadd\b|\baddgroup\b|\bchpasswd\b|\bpasswd\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "SCR-PERM-001",
        Severity.MEDIUM.value,
        15,
        "Grants world-writable permissions",
        re.compile(r"\bchmod\b[^\n;|&]*(?:\b0?777\b|[ao]\+w)"),
    ),
)


def _format_line_ranges(line_numbers: list[int]) -> str:
    """Format sorted line numbers into compact ranges, e.g. [93, 94, 195, 196, 197] -> '93-94, 195-197'."""
    if not line_numbers:
        return ""
    nums = sorted(set(line_numbers))
    ranges: list[str] = []
    start = prev = nums[0]
    for n in nums[1:]:
        if n == prev + 1:
            prev = n
        else:
            ranges.append(f"{start}-{prev}" if start != prev else str(start))
            start = prev = n
    ranges.append(f"{start}-{prev}" if start != prev else str(start))
    return ", ".join(ranges)


_CHROME_SANDBOX_CHMOD_RE = re.compile(
    r"^\s*(?:sudo\s+)?chmod\b(?:\s+-[A-Za-z]+)*\s+0?4755\s+"
    r"(?:'[^'\n;|&]*chrome-sandbox'|\"[^\"\n;|&]*chrome-sandbox\"|[^\s\"';|&]*chrome-sandbox)\s*$"
)


def _is_standard_chrome_sandbox_chmod(line: str) -> bool:
    """True only if every SUID-matching sub-command on the line is `chmod 4755 ...chrome-sandbox`."""
    segments = [seg.strip() for seg in re.split(r"(?:&&|\|\||[;|&])", line) if seg.strip()]
    suid_pat = SCRIPT_RULES[2][4]  # SCR-SUID-001 regex
    matched_any = False
    for seg in segments:
        if suid_pat.search(seg):
            matched_any = True
            if not _CHROME_SANDBOX_CHMOD_RE.match(seg):
                return False
    return matched_any


def analyze_script(name: str, content: str) -> ScriptInfo:
    """Inspect a maintainer script and group findings cleanly per (rule_id, script)."""
    sha = hashlib.sha256(content.encode("utf-8", errors="replace")).hexdigest()
    lines = content.splitlines()
    matches_by_rule: dict[str, tuple[str, int, str, list[tuple[int, str]]]] = {}

    for idx, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        for rule_id, severity, score, title, pattern in SCRIPT_RULES:
            if pattern.search(stripped):
                eff_rule = rule_id
                eff_sev = severity
                eff_score = score
                eff_title = title
                if rule_id == "SCR-SUID-001" and _is_standard_chrome_sandbox_chmod(stripped):
                    eff_rule = "SCR-SUID-002"
                    eff_sev = Severity.INFO.value
                    eff_score = 0
                    eff_title = "Sets 4755 permissions on standard Electron/Chromium chrome-sandbox"
                bucket = matches_by_rule.get(eff_rule)
                if bucket is None:
                    matches_by_rule[eff_rule] = (eff_sev, eff_score, eff_title, [(idx, stripped)])
                else:
                    bucket[3].append((idx, stripped))

    findings: list[Finding] = []
    for rule_id, (severity, score, title, hits) in matches_by_rule.items():
        line_nums = [ln for ln, _ in hits]
        first_line, first_text = hits[0]
        if len(hits) == 1:
            detail = f"Maintainer script '{name}' matched {rule_id} on line {first_line}"
            evidence = first_text[:160]
        else:
            line_summary = _format_line_ranges(line_nums)
            detail = f"Maintainer script '{name}' matched {rule_id} on {len(hits)} lines ({line_summary})"
            evidence = f"{first_text[:140]} (+{len(hits) - 1} more: lines {line_summary})"
        findings.append(
            Finding(
                rule_id=rule_id,
                severity=severity,
                score=score,
                title=title,
                detail=detail,
                category="maintainer_script",
                path=name,
                line=first_line,
                evidence=evidence,
            )
        )

    return ScriptInfo(
        name=name,
        content=content,
        sha256=sha,
        line_count=len(lines),
        findings=findings,
    )


def diff_scripts(
    old_scripts: dict[str, ScriptInfo],
    new_scripts: dict[str, ScriptInfo],
) -> list[ScriptDiff]:
    """Compute unified diffs for all maintainer scripts between two versions."""
    diffs: list[ScriptDiff] = []
    all_names = sorted(set(old_scripts.keys()) | set(new_scripts.keys()))
    for name in all_names:
        old_s = old_scripts.get(name)
        new_s = new_scripts.get(name)
        if old_s is None and new_s is not None:
            udiff = "\n".join(
                difflib.unified_diff(
                    [],
                    new_s.content.splitlines(),
                    fromfile=f"a/{name} (absent)",
                    tofile=f"b/{name}",
                    lineterm="",
                )
            )
            diffs.append(
                ScriptDiff(
                    name=name,
                    status="added",
                    unified_diff=udiff,
                    added_lines=new_s.content.splitlines(),
                )
            )
        elif old_s is not None and new_s is None:
            udiff = "\n".join(
                difflib.unified_diff(
                    old_s.content.splitlines(),
                    [],
                    fromfile=f"a/{name}",
                    tofile=f"b/{name} (removed)",
                    lineterm="",
                )
            )
            diffs.append(ScriptDiff(name=name, status="removed", unified_diff=udiff))
        elif old_s is not None and new_s is not None:
            if old_s.sha256 == new_s.sha256:
                diffs.append(ScriptDiff(name=name, status="unchanged"))
                continue
            udiff_lines = list(
                difflib.unified_diff(
                    old_s.content.splitlines(),
                    new_s.content.splitlines(),
                    fromfile=f"a/{name}",
                    tofile=f"b/{name}",
                    lineterm="",
                )
            )
            added = [
                ln[1:]
                for ln in udiff_lines
                if ln.startswith("+") and not ln.startswith("+++")
            ]
            diffs.append(
                ScriptDiff(
                    name=name,
                    status="modified",
                    unified_diff="\n".join(udiff_lines),
                    added_lines=added,
                )
            )
    return diffs
