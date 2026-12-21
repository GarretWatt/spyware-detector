"""Hosts file and executables dropped in temp folders."""
from __future__ import annotations

import os
import time
from pathlib import Path

from .. import rules
from ..models import LOCATION, Finding
from ..windows import SYSTEM_ROOT

SECURITY_DOMAINS = (
    "microsoft.com", "windows.com", "windowsupdate.com", "avast.com", "kaspersky.com",
    "mcafee.com", "symantec.com", "bitdefender.com", "eset.com", "malwarebytes.com",
    "virustotal.com",
)


def analyse_hosts(content: str) -> list[Finding]:
    """Flag entries for security domains, matching whole domain labels only."""
    findings = []
    for line in content.splitlines():
        parts = line.split("#", 1)[0].split()
        for host in parts[1:]:
            host = host.lower().rstrip(".")
            if any(host == d or host.endswith("." + d) for d in SECURITY_DOMAINS):
                finding = Finding("hosts_file", host, details={"line": line.strip()})
                blocking = parts[0] in ("0.0.0.0", "127.0.0.1", "::", "::1")
                # Privacy tools often block telemetry, so blocking scores lower than redirecting.
                finding.add("hosts.blocked" if blocking else "hosts.redirect",
                            40 if blocking else 75,
                            f"Security domain {'blocked' if blocking else 'redirected'} to {parts[0]}")
                findings.append(finding)
    return findings


def check_hosts_file() -> list[Finding]:
    path = Path(SYSTEM_ROOT) / "System32" / "drivers" / "etc" / "hosts"
    return analyse_hosts(path.read_text(errors="ignore")) if path.is_file() else []


def check_temp_executables(max_depth: int = 3, max_age_days: int = 30,
                           limit: int = 500) -> list[Finding]:
    """Recently written executables in temp folders (bounded walk)."""
    roots = {os.path.normcase(os.path.realpath(p)) for p in (
        os.environ.get("TEMP"), os.environ.get("TMP"),
        os.path.join(SYSTEM_ROOT, "Temp")) if p and os.path.isdir(p)}
    cutoff = time.time() - max_age_days * 86400
    findings: list[Finding] = []
    for root in roots:
        for current, directories, files in os.walk(root):
            if current[len(root):].count(os.sep) >= max_depth:
                directories.clear()
            for name in files:
                path = os.path.join(current, name)
                if os.path.splitext(name)[1].lower() not in rules.EXECUTABLE_EXTENSIONS:
                    continue
                try:
                    stat = os.stat(path)
                except OSError:
                    continue
                if max(stat.st_mtime, stat.st_ctime) < cutoff:
                    continue
                finding = Finding("temp_executable", name, path=path)
                finding.add("temp.recent_executable", 10, "Recent executable in a temp folder", LOCATION)
                finding.indicators += rules.name_indicators(path)
                findings.append(finding)
                if len(findings) >= limit:
                    raise RuntimeError(f"more than {limit} temp executables; clean temp and rescan")
    return findings
