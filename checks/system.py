"""Hosts file and executables dropped in temp folders."""
from __future__ import annotations

import os
import re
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


def analyse_event_rows(rows: list[dict]) -> list[Finding]:
    findings = []
    suspicious_ps = re.compile(
        r"(?:downloadstring|downloadfile|invoke-expression|frombase64string|"
        r"amsiutils|bypass|encodedcommand|iex\s*\()", re.I)
    for row in rows:
        if not isinstance(row, dict):
            continue
        source = str(row.get("source") or "")
        message = str(row.get("message") or "")
        event_id = str(row.get("event_id") or row.get("Id") or "")
        finding = None
        if "Defender" in source or "Windows Defender" in source:
            if re.search(r"threat|malware|trojan|virus|pua|ransom", message, re.I):
                finding = Finding("event_log", f"Defender detection: {message[:120]}",
                                  details={"source": source, "event_id": event_id})
                finding.add("event.defender_detection", 80, "Windows Defender reported a threat")
        elif event_id in ("4104", "4103") and suspicious_ps.search(message):
            finding = Finding("event_log", "Suspicious PowerShell ScriptBlock",
                              command=message[:4000], details={"source": source, "event_id": event_id})
            finding.indicators += rules.command_indicators(message)
            finding.add("event.powershell_suspicious", 60, "PowerShell ScriptBlock matched suspicious execution")
        elif event_id == "7045" or ("Service Control Manager" in source and "service" in message.lower()):
            finding = Finding("event_log", f"New service installed: {message[:120]}",
                              command=message[:4000], details={"source": source, "event_id": event_id})
            finding.add("event.service_installed", 35, "System event logged a newly installed service")
        if finding:
            findings.append(finding)
    return findings


def check_event_logs() -> list[Finding]:
    from ..windows import powershell_json
    script = (
        "$since=(Get-Date).AddDays(-7);"
        "$logs=@('Microsoft-Windows-Windows Defender/Operational',"
        "'Microsoft-Windows-PowerShell/Operational','System');"
        "@(foreach($log in $logs){try{Get-WinEvent -FilterHashtable @{LogName=$log;StartTime=$since}"
        " -ErrorAction Stop | Where-Object {$_.Id -in 1116,1117,4103,4104,7045} "
        "| Select-Object -First 500 | ForEach-Object {[pscustomobject]@{"
        "source=$_.ProviderName;event_id=[string]$_.Id;message=$_.Message}}}catch{}})"
        "| ConvertTo-Json -Compress"
    )
    return analyse_event_rows(powershell_json(script))


def analyse_network_settings(wininet: dict, winhttp: dict | None = None) -> list[Finding]:
    findings = []
    proxy = str(wininet.get("proxy_server") or wininet.get("ProxyServer") or "").strip()
    proxy_enable = wininet.get("proxy_enable")
    if proxy_enable in (1, "1", True) or proxy:
        finding = Finding("network_settings", "System proxy is configured",
                          details={"proxy_server": proxy, "source": "WinINET"})
        if proxy:
            finding.add("network.proxy", 25, "WinINET proxy may redirect or inspect traffic")
        findings.append(finding)
    if winhttp:
        wproxy = str(winhttp.get("proxy") or winhttp.get("ProxyServer") or "").strip()
        if wproxy:
            finding = Finding("network_settings", "WinHTTP proxy is configured",
                              details={"proxy_server": wproxy, "source": "WinHTTP"})
            finding.add("network.winhttp_proxy", 25, "WinHTTP proxy differs from a direct network path")
            findings.append(finding)
    return findings


def check_network_settings() -> list[Finding]:
    script = (
        "$inet=Get-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings' "
        "-ErrorAction SilentlyContinue;"
        "[pscustomobject]@{proxy_server=$inet.ProxyServer;proxy_enable=$inet.ProxyEnable}|ConvertTo-Json -Compress"
    )
    from ..windows import powershell_json
    rows = powershell_json(script)
    winhttp = {}
    try:
        from ..windows import run, SYSTEM_ROOT
        text = run([os.path.join(SYSTEM_ROOT, r"System32\netsh.exe"), "winhttp", "show", "proxy"],
                   timeout=30)
        match = re.search(r"Proxy Server\(s\)\s*:\s*(.+)", text, re.I)
        if match:
            winhttp["proxy"] = match.group(1).strip()
    except Exception:
        winhttp = {}
    return analyse_network_settings(rows[0] if rows else {}, winhttp)


def analyse_dns_cache(entries: list[dict]) -> list[Finding]:
    """Report broad or suspicious DNS cache names as context, not as standalone malware proof."""
    findings = []
    suspicious = re.compile(r"(?:pastebin|discord|ngrok|tunnel|duckdns|dyndns|no-ip)", re.I)
    for entry in entries:
        name = str(entry.get("name") or entry.get("Entry") or "")
        if suspicious.search(name):
            finding = Finding("dns_cache", f"Suspicious DNS cache entry: {name}",
                              details={"entry": name, "data": entry.get("data") or entry.get("Data")})
            finding.add("network.dns_cache_suspicious", 30,
                        "DNS cache contains a tunneling or dynamic-DNS service name")
            findings.append(finding)
    return findings


def check_dns_cache() -> list[Finding]:
    from ..windows import powershell_json
    script = ("@(Get-DnsClientCache -ErrorAction SilentlyContinue | "
              "Select-Object -First 1000 | ForEach-Object {[pscustomobject]@{"
              "name=$_.Entry;data=$_.Data}})|ConvertTo-Json -Compress")
    return analyse_dns_cache(powershell_json(script))
