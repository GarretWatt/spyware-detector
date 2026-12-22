"""Command-line entry point and scan orchestration."""
from __future__ import annotations

import argparse
import getpass
import json
import platform
import socket
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from . import __version__
from .allowlist import Allowlist
from .models import REPORT_THRESHOLD, Finding
from .windows import file_info, is_admin, verify_signatures

LIMITED_WITHOUT_ADMIN = [
    "Processes/Network: paths and command lines of other users' processes are hidden",
    "Scheduled Tasks: some system and other-user tasks are not listed",
    "Services: some binary paths are unreadable",
    "WMI Subscriptions: root\\subscription may be inaccessible",
    "Defender Exclusions: not readable",
    "BITS Jobs: current user's jobs only",
    "Temp Executables: protected folders such as Windows\\Temp are skipped",
    "Offline NTUSER.DAT hives: not loaded; offline profile registry data is skipped",
]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="spyware-detector",
                                     description="Triage a Windows PC for spyware, RATs and stealers.")
    parser.add_argument("--output", type=Path, default=Path("spyware_scan_report.json"))
    parser.add_argument("--fast", action="store_true",
                        help="skip services, BITS, browser extensions and temp files")
    parser.add_argument("--allowlist", type=Path, help="default: ./allowlist.json if present")
    parser.add_argument("--vt-key", metavar="KEY",
                        help="enable VirusTotal hash lookups; use - to be prompted")
    parser.add_argument("--redact", action="store_true",
                        help="mask likely secrets in command lines in the report")
    parser.add_argument("--format", choices=("json", "md", "html"), default="json",
                        help="report format (default: json)")
    parser.add_argument("--diff", type=Path, metavar="BASELINE.json",
                        help="report only findings that are new or changed from a prior JSON report")
    parser.add_argument("--vt-max", type=int, default=20,
                        help="maximum SHA-256 hashes to submit to VirusTotal (default: 20)")
    parser.add_argument("--version", action="version", version=__version__)
    return parser


def build_checks(fast: bool, admin: bool, allowlist: Allowlist) -> list[tuple[str, Callable[[], list[Finding]]]]:
    from .checks import extensions, persistence as p, processes, system  # needs psutil

    checks: list[tuple[str, Callable[[], list[Finding]]]] = [
        ("Processes and Network", processes.check_processes),
        ("Registry Autoruns", lambda: p.check_registry_autoruns(admin)),
        ("Winlogon", p.check_winlogon),
        ("Startup Folders", lambda: p.check_startup_folders(admin)),
        ("Scheduled Tasks", p.check_scheduled_tasks),
        ("WMI Subscriptions", p.check_wmi_subscriptions),
        ("IFEO Hijacks", p.check_ifeo),
        ("AppInit DLLs", p.check_appinit_dlls),
        ("Defender Exclusions", p.check_defender_exclusions),
        ("PowerShell Profiles", lambda: p.check_powershell_profiles(admin)),
        ("Hosts File", system.check_hosts_file),
        ("COM Hijacking", p.check_com_hijacking),
        ("DNS/Proxy Settings", system.check_network_settings),
        ("DNS Client Cache", system.check_dns_cache),
    ]
    if not fast:
        checks += [
            ("Services", p.check_services),
            ("BITS Jobs", lambda: p.check_bits_jobs(allowlist, admin)),
            ("Browser Extensions", lambda: extensions.check_browser_extensions(admin)),
            ("Temp Executables", system.check_temp_executables),
            ("Windows Event Logs", system.check_event_logs),
        ]
    return checks


def enrich_files(findings: list[Finding]) -> list[str]:
    """Hash and signature-check every candidate file once."""
    cache: dict[str, dict] = {}
    for finding in findings:
        if finding.path:
            if finding.path not in cache:
                cache[finding.path] = file_info(finding.path)
            finding.file = dict(cache[finding.path])
    existing = [path for path, info in cache.items() if info]
    try:
        signatures = verify_signatures(existing)
    except Exception as error:  # keep scanning; report the gap
        return [f"Signature verification failed: {error}"]
    for finding in findings:
        if finding.file and finding.path in signatures:
            finding.file.update(signatures[finding.path])
    return []


def correlate(findings: list[Finding]) -> None:
    """Raise the score when a suspicious file is both persistent and running."""
    running = {f.path.lower() for f in findings if f.category == "process" and f.path and f.indicators}
    for finding in findings:
        if (finding.category != "process" and finding.path and finding.indicators
                and finding.path.lower() in running):
            finding.add("correlate.persistent_and_running", 20, "Also running right now")


def finalise(findings: list[Finding], allowlist: Allowlist) -> tuple[list[Finding], int]:
    """Score, filter and sort. Returns (reported findings, allowlisted count)."""
    reported, suppressed = [], 0
    for finding in findings:
        if finding.compute_score() < REPORT_THRESHOLD:
            continue
        if allowlist.suppresses(finding):
            suppressed += 1
            continue
        reported.append(finding)
    return sorted(reported, key=lambda f: (-f.score, f.category, f.title)), suppressed


def main(argv: list[str] | None = None) -> int:
    """Exit codes: 0 no high-risk findings, 1 high-risk found, 2 could not run or incomplete."""
    args = build_parser().parse_args(argv)
    if sys.platform != "win32":
        print("This tool only runs on Windows.", file=sys.stderr)
        return 2

    path = args.allowlist or (Path("allowlist.json") if Path("allowlist.json").is_file() else None)
    try:
        allowlist = Allowlist.load(path) if path else Allowlist()
    except (OSError, ValueError) as error:
        print(f"Cannot load allowlist: {error}", file=sys.stderr)
        return 2
    for warning in allowlist.validation_warnings():
        print(f"WARNING: {warning}")
    key = getpass.getpass("VirusTotal API key: ") if args.vt_key == "-" else args.vt_key

    from .report import console_table
    admin = is_admin()
    print(f"Windows Spyware Detector {__version__}")
    print(f"Allowlist: {path.resolve() if path else 'none'}")
    if path:
        print(f"Allowlist loaded: {path.resolve()} ({len(allowlist.data['rules'])} rule(s))")
    else:
        print("Allowlist loaded: none")
    if not admin:
        print("\nWARNING: not running as administrator. Limited visibility:")
        for line in LIMITED_WITHOUT_ADMIN:
            print(f"  - {line}")

    findings: list[Finding] = []
    errors: dict[str, str] = {}
    for name, check in build_checks(args.fast, admin, allowlist):
        print(f"[*] {name}")
        try:
            findings += check()
        except Exception as error:  # one failed check must not stop the scan
            errors[name] = str(error)
            print(f"    INCOMPLETE: {error}")

    warnings = enrich_files(findings)
    correlate(findings)
    for finding in findings:
        finding.compute_score()
    if key:
        from .virustotal import enrich
        print("[*] VirusTotal lookups (rate limited)")
        warnings += enrich([f for f in findings if f.score >= REPORT_THRESHOLD], key,
                           limit=max(0, args.vt_max))
    reported, suppressed = finalise(findings, allowlist)
    if args.diff:
        try:
            baseline = json.loads(args.diff.read_text(encoding="utf-8-sig"))
            if not isinstance(baseline, dict):
                raise ValueError("baseline must be a JSON report object")
            from .report import diff_findings
            reported = diff_findings(baseline, reported)
            print(f"Diff: showing findings new or changed from {args.diff.resolve()}")
        except (OSError, ValueError, json.JSONDecodeError) as error:
            print(f"Cannot load baseline: {error}", file=sys.stderr)
            return 2
    if args.redact:
        from .report import redact_command
        for finding in reported:
            finding.command = redact_command(finding.command)
            if "command" in finding.details:
                finding.details["command"] = redact_command(str(finding.details["command"]))

    metadata = {
        "tool_version": __version__,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "hostname": socket.gethostname(),
        "os_version": platform.platform(),
        "admin": admin,
        "fast_mode": args.fast,
        "virustotal_enabled": bool(key),
        "allowlisted_count": suppressed,
        "incomplete_checks": errors,
        "warnings": warnings,
        "offline_profile_hives": "Not loaded read-only; unloaded NTUSER.DAT registry hives are skipped",
    }
    print("\n" + console_table(reported))
    for warning in warnings:
        print(f"WARNING: {warning}")
    if errors:
        print(f"\n{len(errors)} check(s) incomplete; a short report does not mean the PC is clean.")
    try:
        from .report import write_report
        write_report(args.output, args.format, metadata, reported)
    except (OSError, ValueError) as error:
        print(f"Cannot write report: {error}", file=sys.stderr)
        return 2
    print(f"Report: {args.output.resolve()}")
    if any(f.severity == "high" for f in reported):
        return 1
    return 2 if errors or warnings else 0
